using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Principal;
using System.Text;

using Divert.Windows;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed class VbanPacketCapture : IDisposable
{
    private const string LocalDiscoveryStreamName = "ELKA Stream Scan";

    private static readonly int[] SampleRates =
    [
        6000, 12000, 24000, 48000, 96000, 192000, 384000,
        8000, 16000, 32000, 64000, 128000, 256000, 512000,
        11025, 22050, 44100, 88200, 176400, 352800, 705600
    ];

    private readonly ConcurrentDictionary<string, ObservedVbanPacket> _observed = new();
    private CancellationTokenSource? _cancellation;
    private DivertService? _service;

    public bool IsAdministrator { get; } = IsProcessAdministrator();
    public bool IsRunning { get; private set; }
    public string Status { get; private set; } = "Deep scan has not started";

    public event EventHandler? PacketsChanged;

    public void Start()
    {
        if (IsRunning) return;
        if (!IsAdministrator)
        {
            Status = "Administrator permission is needed for incoming and outgoing packet capture";
            return;
        }

        try
        {
            _cancellation = new CancellationTokenSource();
            var filter = new DivertFilter("udp and udp.PayloadLength >= 28 and udp.Payload32[0] == 0x5642414E");
            _service = new DivertService(filter, flags: DivertFlags.Sniff | DivertFlags.ReceiveOnly);
            IsRunning = true;
            Status = "Generic VBAN capture active — monitoring IN and OUT traffic";
            _ = Task.Run(() => CaptureLoopAsync(_service, _cancellation.Token));
        }
        catch (Exception ex)
        {
            Status = $"WinDivert packet capture could not start: {ex.Message}";
            IsRunning = false;
            _service?.Dispose();
            _service = null;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    public void Clear()
    {
        _observed.Clear();
        PacketsChanged?.Invoke(this, EventArgs.Empty);
    }

    public IReadOnlyList<ObservedVbanPacket> Snapshot()
    {
        DateTimeOffset cutoff = DateTimeOffset.Now - TimeSpan.FromSeconds(5);
        foreach (KeyValuePair<string, ObservedVbanPacket> entry in _observed)
        {
            if (entry.Value.LastSeen < cutoff) _observed.TryRemove(entry.Key, out _);
        }

        return _observed.Values
            .OrderBy(packet => packet.StreamName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.ProtocolLabel, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.IsOutbound)
            .ThenBy(packet => packet.SourceIp, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.DestinationIp, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.DestinationPort)
            .Select(Clone)
            .ToArray();
    }

    private async Task CaptureLoopAsync(DivertService service, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[65_535];
        var addresses = new DivertAddress[1];
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                DivertReceiveResult result = await service.ReceiveAsync(buffer, addresses, cancellationToken);
                if (result.DataLength > 0 && TryParsePacket(buffer.AsSpan(0, result.DataLength), addresses[0].IsOutbound, out ObservedVbanPacket packet))
                {
                    _observed.AddOrUpdate(packet.Key, packet, (_, existing) =>
                    {
                        existing.LastSeen = packet.LastSeen;
                        existing.PacketCount++;
                        existing.FrameCounter = packet.FrameCounter;
                        existing.PayloadBytes = packet.PayloadBytes;
                        if (packet.DeviceIdentity is not null) existing.DeviceIdentity = packet.DeviceIdentity;
                        return existing;
                    });
                    PacketsChanged?.Invoke(this, EventArgs.Empty);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                Status = $"Packet inspection stopped: {ex.Message}";
                IsRunning = false;
                break;
            }
        }
    }

    private static bool TryParsePacket(ReadOnlySpan<byte> data, bool isOutbound, out ObservedVbanPacket packet)
    {
        packet = null!;
        if (data.Length < 56 || (data[0] >> 4) != 4) return false;

        int ipHeaderLength = (data[0] & 0x0F) * 4;
        if (ipHeaderLength < 20 || data.Length < ipHeaderLength + 36 || data[9] != 17) return false;

        int udp = ipHeaderLength;
        int payload = udp + 8;
        if (!data.Slice(payload, 4).SequenceEqual("VBAN"u8)) return false;

        ReadOnlySpan<byte> nameBytes = data.Slice(payload + 8, 16);
        int terminator = nameBytes.IndexOf((byte)0);
        byte formatSr = data[payload + 4];
        byte serviceFunction = data[payload + 5];
        byte serviceType = data[payload + 6];
        byte formatChannels = data[payload + 6];
        byte formatBit = data[payload + 7];
        int rateIndex = formatSr & 0x1F;
        string protocol = ProtocolName(formatSr & 0xE0);
        string sourceIp = new IPAddress(data.Slice(12, 4)).ToString();
        DateTimeOffset observedAt = DateTimeOffset.Now;
        ReadOnlySpan<byte> vbanPacket = data[payload..];

        string streamName = Encoding.ASCII.GetString(nameBytes[..(terminator < 0 ? 16 : terminator)]);

        // Device discovery is control traffic generated by this application. Keep
        // real replies, but never present our own outbound queries as VBAN streams
        // or device evidence.
        if (isOutbound && (formatSr & 0xE0) == 0x60 && serviceFunction == 0 && serviceType == 0 &&
            string.Equals(streamName, LocalDiscoveryStreamName, StringComparison.Ordinal))
        {
            return false;
        }

        packet = new ObservedVbanPacket
        {
            IsOutbound = isOutbound,
            SourceIp = sourceIp,
            DestinationIp = new IPAddress(data.Slice(16, 4)).ToString(),
            SourcePort = ReadNetworkUInt16(data.Slice(udp, 2)),
            DestinationPort = ReadNetworkUInt16(data.Slice(udp + 2, 2)),
            StreamName = streamName,
            ProtocolLabel = protocol,
            SampleRate = rateIndex < SampleRates.Length ? SampleRates[rateIndex] : 0,
            Channels = formatChannels + 1,
            SampleFormat = FormatName(formatBit & 0x07),
            DeviceIdentity = VbanServiceIdentityParser.TryParse(vbanPacket, sourceIp, observedAt),
            PayloadBytes = data.Length - payload - 28,
            FrameCounter = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(payload + 24, 4)),
            LastSeen = observedAt,
            PacketCount = 1
        };
        return true;
    }

    private static string ProtocolName(int value) => value switch
    {
        0x00 => "Audio",
        0x20 => "Serial",
        0x40 => "Text",
        0x60 => "Service",
        0x80 => "Frame",
        _ => "User"
    };

    private static string FormatName(int value) => value switch
    {
        0 => "PCM 8-bit",
        1 => "PCM 16-bit",
        2 => "PCM 24-bit",
        3 => "PCM 32-bit",
        4 => "Float 32-bit",
        5 => "Float 64-bit",
        6 => "PCM 12-bit",
        7 => "PCM 10-bit",
        _ => "Unknown"
    };

    private static int ReadNetworkUInt16(ReadOnlySpan<byte> value) => (value[0] << 8) | value[1];

    private static ObservedVbanPacket Clone(ObservedVbanPacket source) => new()
    {
        IsOutbound = source.IsOutbound,
        SourceIp = source.SourceIp,
        DestinationIp = source.DestinationIp,
        SourcePort = source.SourcePort,
        DestinationPort = source.DestinationPort,
        StreamName = source.StreamName,
        ProtocolLabel = source.ProtocolLabel,
        SampleRate = source.SampleRate,
        Channels = source.Channels,
        SampleFormat = source.SampleFormat,
        DeviceIdentity = source.DeviceIdentity,
        PayloadBytes = source.PayloadBytes,
        FrameCounter = source.FrameCounter,
        LastSeen = source.LastSeen,
        PacketCount = source.PacketCount
    };

    private static bool IsProcessAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public void Dispose()
    {
        _cancellation?.Cancel();
        _service?.Dispose();
        _service = null;
        _cancellation?.Dispose();
        _cancellation = null;
        IsRunning = false;
    }
}

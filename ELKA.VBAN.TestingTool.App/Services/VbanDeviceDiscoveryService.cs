using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed class VbanDeviceDiscoveryService : IDisposable
{
    private readonly UdpClient _client = new(AddressFamily.InterNetwork);
    private readonly object _sendSync = new();
    private int _frame;
    private bool _disposed;

    public string Status { get; private set; } = "Waiting for configured or observed VBAN stream endpoints";

    public void Scan(IReadOnlyList<VbanStream> streams, IReadOnlyList<ObservedVbanPacket> packets)
    {
        if (_disposed) return;
        IPEndPoint[] endpoints = BuildEndpoints(streams, packets);
        if (endpoints.Length == 0)
        {
            Status = "No remote VBAN stream endpoints are configured or currently observed";
            return;
        }

        Status = $"Scanning {endpoints.Length} configured/observed VBAN endpoints…";

        _ = Task.Run(async () =>
        {
            int sent = 0;
            foreach (IPEndPoint endpoint in endpoints)
            {
                if (_disposed) return;
                if (SendPing(endpoint)) sent++;
                await Task.Delay(35).ConfigureAwait(false);
            }

            Status = $"Queried {sent}/{endpoints.Length} actual VBAN stream endpoints · no fixed discovery port";
        });
    }

    private bool SendPing(IPEndPoint endpoint)
    {
        try
        {
            byte[] packet = new byte[28 + 676];
            "VBAN"u8.CopyTo(packet);
            packet[4] = 0x60;
            packet[5] = 0x00;
            packet[6] = 0x00;
            Encoding.ASCII.GetBytes("ELKA Stream Scan").CopyTo(packet, 8);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(24, 4), unchecked((uint)Interlocked.Increment(ref _frame)));
            lock (_sendSync) _client.Send(packet, packet.Length, endpoint);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static IPEndPoint[] BuildEndpoints(
        IReadOnlyList<VbanStream> streams,
        IReadOnlyList<ObservedVbanPacket> packets)
    {
        var values = new Dictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);

        foreach (VbanStream stream in streams.Where(stream => stream.IsEnabled))
        {
            Add(values, stream.IpAddress, stream.Port);
        }

        foreach (ObservedVbanPacket packet in packets)
        {
            if (packet.IsOutbound)
            {
                Add(values, packet.DestinationIp, packet.DestinationPort);
            }
            else
            {
                // Query both the sender's observed UDP source socket and the
                // stream's destination/configured port. They are often different.
                Add(values, packet.SourceIp, packet.SourcePort);
                Add(values, packet.SourceIp, packet.DestinationPort);
            }
        }

        return values.Values
            .OrderBy(endpoint => endpoint.Address.ToString(), StringComparer.OrdinalIgnoreCase)
            .ThenBy(endpoint => endpoint.Port)
            .ToArray();
    }

    private static void Add(Dictionary<string, IPEndPoint> values, string address, int port)
    {
        if (port is < 1 or > 65535 || !IPAddress.TryParse(address?.Trim(), out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.Any.Equals(ip) ||
            IPAddress.Broadcast.Equals(ip)) return;
        values[$"{ip}:{port}"] = new IPEndPoint(ip, port);
    }

    public void Dispose()
    {
        _disposed = true;
        _client.Dispose();
    }
}
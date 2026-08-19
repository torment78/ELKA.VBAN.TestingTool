using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace ELKA.VBAN.TestingTool.App.Models;

public sealed class ObservedVbanPacket : INotifyPropertyChanged
{
    private int _payloadBytes;
    private uint _frameCounter;
    private DateTimeOffset _lastSeen;
    private long _packetCount;

    public required bool IsOutbound { get; init; }
    public required string SourceIp { get; init; }
    public required string DestinationIp { get; init; }
    public required int SourcePort { get; init; }
    public required int DestinationPort { get; init; }
    public required string StreamName { get; init; }
    public required string ProtocolLabel { get; init; }
    public required int SampleRate { get; init; }
    public required int Channels { get; init; }
    public required string SampleFormat { get; init; }
    public VbanDeviceIdentity? DeviceIdentity { get; set; }

    public required int PayloadBytes
    {
        get => _payloadBytes;
        set
        {
            if (!Set(ref _payloadBytes, value)) return;
            OnPropertyChanged(nameof(FormatLabel));
        }
    }

    public required uint FrameCounter
    {
        get => _frameCounter;
        set
        {
            if (!Set(ref _frameCounter, value)) return;
            OnPropertyChanged(nameof(FrameCounterLabel));
        }
    }

    public required DateTimeOffset LastSeen
    {
        get => _lastSeen;
        set
        {
            if (!Set(ref _lastSeen, value)) return;
            OnPropertyChanged(nameof(LastSeenLabel));
        }
    }

    public long PacketCount
    {
        get => _packetCount;
        set => Set(ref _packetCount, value);
    }

    public string DirectionLabel => IsOutbound ? "OUT" : "IN";
    public string VisibleName => VbanStream.ShowWhitespace(StreamName);
    public string SourceEndpoint => $"{SourceIp}:{SourcePort}";
    public string DestinationEndpoint => $"{DestinationIp}:{DestinationPort}";
    public string NetworkRoute => $"{DirectionLabel}   {SourceEndpoint}  →  {DestinationEndpoint}";
    public string LastSeenLabel => LastSeen.LocalDateTime.ToString("HH:mm:ss.fff");
    public string FrameCounterLabel => FrameCounter.ToString("N0");
    public string FormatLabel => ProtocolLabel == "Audio"
        ? $"{FormatRate(SampleRate)} · {Channels} ch · {SampleFormat}"
        : $"{PayloadBytes} bytes";
    public string Key => $"{DirectionLabel}|{SourceIp}|{DestinationIp}|{DestinationPort}|{ProtocolLabel}|{StreamName}";

    public event PropertyChangedEventHandler? PropertyChanged;

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    private static string FormatRate(int sampleRate) => sampleRate >= 1000
        ? $"{sampleRate / 1000d:0.###} kHz"
        : sampleRate > 0 ? $"{sampleRate} Hz" : "Unknown rate";
}

namespace ELKA.VBAN.TestingTool.App.Models;

public sealed record PeerStreamState(
    bool IsOutbound,
    string Name,
    string IpAddress,
    int Port,
    bool PacketObserved,
    int ObservedSourcePort = 0,
    int ObservedDestinationPort = 0)
{
    public string PortEvidence => ObservedSourcePort > 0
        ? $"{ObservedSourcePort} → {ObservedDestinationPort}"
        : $"configured {Port}";
}

public sealed record PeerTelemetry(
    string MachineName,
    string[] LocalIpAddresses,
    PeerStreamState[] Streams,
    DateTimeOffset SentAtUtc);

public sealed record PeerView(
    string DeviceId,
    string DisplayName,
    string IpAddress,
    string State,
    string VerificationCode,
    string StreamSummary,
    string Comparison,
    string TestResult,
    DateTimeOffset LastSeen)
{
    public string LastSeenDisplay => LastSeen.LocalDateTime.ToString("HH:mm:ss");
    public bool CanTest => State == "PAIRED";
    public string Accent => State switch
    {
        "PAIRED" => "#34D399",
        "VERIFY CODE" => "#60A5FA",
        "PAIRING" => "#FBBF24",
        _ => "#94A3B8"
    };
}

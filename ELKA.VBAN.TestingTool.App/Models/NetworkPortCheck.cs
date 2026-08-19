namespace ELKA.VBAN.TestingTool.App.Models;

public enum NetworkCheckLevel
{
    Healthy,
    Information,
    Warning,
    Error
}

public sealed record NetworkPortCheck(
    VbanDirection Direction,
    int StreamIndex,
    string StreamName,
    string IpAddress,
    int Port,
    bool PacketObserved,
    bool UdpListenerPresent,
    string FirewallState,
    NetworkCheckLevel Level,
    string Explanation)
{
    public string Slot => $"{(Direction == VbanDirection.Incoming ? "IN" : "OUT")} {StreamIndex + 1}";
    public string DirectionLabel => Direction == VbanDirection.Incoming ? "INBOUND" : "OUTBOUND";
    public string VisibleName => VbanStream.ShowWhitespace(StreamName);
    public string Endpoint => string.IsNullOrWhiteSpace(IpAddress) ? $"UDP {Port}" : $"{IpAddress}:{Port}";
    public string Activity => PacketObserved ? "PACKETS SEEN" : "NOT OBSERVED";
    public string Listener => Direction == VbanDirection.Incoming
        ? UdpListenerPresent ? "LISTENING" : "NO UDP LISTENER"
        : "N/A";
    public string Accent => Level switch
    {
        NetworkCheckLevel.Healthy => "#34D399",
        NetworkCheckLevel.Information => "#60A5FA",
        NetworkCheckLevel.Warning => "#FBBF24",
        _ => "#F87171"
    };
    public string Key => $"{Direction}|{StreamIndex}|{Port}|{IpAddress}|{StreamName}";
}

namespace ELKA.VBAN.TestingTool.App.Models;

public sealed record VbanApplicationCheck(
    string DisplayName,
    string ExecutablePath,
    bool IsInstalled,
    bool IsRunning,
    bool InboundAllowed,
    bool OutboundAllowed)
{
    public string InstallState => IsInstalled ? "INSTALLED" : "NOT FOUND";
    public string RunState => IsRunning ? "RUNNING" : "NOT RUNNING";
    public string FirewallState => InboundAllowed && OutboundAllowed
        ? "IN + OUT ALLOWED"
        : InboundAllowed ? "IN ONLY" : OutboundAllowed ? "OUT ONLY" : "NO APP ALLOW";
    public bool CanAllow => IsInstalled && !string.IsNullOrWhiteSpace(ExecutablePath);
    public string Key => ExecutablePath;
}

namespace ELKA.VBAN.TestingTool.App.Models;

public sealed record VbanDeviceIdentity(
    string SourceIp,
    string IpVersion,
    string HostName,
    string DeviceName,
    string ManufacturerName,
    string ApplicationName,
    string ApplicationVersion,
    string Language,
    string UserName,
    string UserComment,
    string DeviceType,
    string Features,
    int PreferredSampleRate,
    int MinimumSampleRate,
    int MaximumSampleRate,
    string DistantIp,
    int DistantPort,
    DateTimeOffset LastSeen,
    string StreamEvidence = "",
    string PortEvidence = "",
    bool IdentityReported = true)
{
    public string DisplayName => FirstNonEmpty(HostName, DeviceName, ApplicationName, SourceIp);
    public string ApplicationDisplay => string.IsNullOrWhiteSpace(ApplicationVersion)
        ? ApplicationName
        : $"{ApplicationName} {ApplicationVersion}".Trim();
    public string SourceDisplay => $"{IpVersion} · {SourceIp}";
    public string SampleRatesDisplay => PreferredSampleRate > 0
        ? $"Preferred {FormatRate(PreferredSampleRate)} · {FormatRate(MinimumSampleRate)}–{FormatRate(MaximumSampleRate)}"
        : "Not reported";
    public string LastSeenDisplay => LastSeen.LocalDateTime.ToString("HH:mm:ss");
    public string IdentityStatus => IdentityReported ? "IDENTITY REPLY" : "STREAM EVIDENCE";
    public string Key => $"{SourceIp}|{HostName}|{DeviceName}|{ApplicationName}";

    private static string FirstNonEmpty(params string[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)) ?? "Unknown VBAN device";

    private static string FormatRate(int rate) => rate >= 1000 ? $"{rate / 1000d:0.###} kHz" : $"{rate} Hz";
}

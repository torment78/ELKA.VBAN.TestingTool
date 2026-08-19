namespace ELKA.VBAN.TestingTool.App.Models;

public enum VbanDirection
{
    Incoming,
    Outgoing
}

public sealed record VbanStream(
    VbanDirection Direction,
    int Index,
    bool IsEnabled,
    string Name,
    string IpAddress,
    int Port,
    int SampleRate,
    int Channels,
    int BitFormat,
    int Route)
{
    public string Slot => $"{(Direction == VbanDirection.Incoming ? "IN" : "OUT")} {Index + 1}";
    public string Status => IsEnabled ? "ON" : "OFF";
    public string VisibleName => ShowWhitespace(Name);
    public string ParameterPrefix => Direction == VbanDirection.Incoming
        ? $"vban.instream[{Index}]"
        : $"vban.outstream[{Index}]";

    public static string ShowWhitespace(string value) =>
        value.Replace(" ", "·").Replace("\t", "→");
}

namespace ELKA.VBAN.TestingTool.App.Models;

public enum StreamDiagnosticState
{
    Running,
    Pass,
    Fail,
    Warning,
    Inconclusive
}

public sealed record StreamDiagnosticStage(
    string Key,
    string Name,
    StreamDiagnosticState State,
    string Summary,
    string Detail = "")
{
    public string StateText => State.ToString().ToUpperInvariant();
    public string Accent => State switch
    {
        StreamDiagnosticState.Pass => "#34D399",
        StreamDiagnosticState.Fail => "#F87171",
        StreamDiagnosticState.Warning => "#FBBF24",
        StreamDiagnosticState.Running => "#60A5FA",
        _ => "#94A3B8"
    };
}

public sealed record StreamDiagnosticOutcome(
    VbanStream Stream,
    string ResolvedDestination,
    IReadOnlyList<StreamDiagnosticStage> Stages,
    string Diagnosis,
    string Report);

public sealed record CoordinatedStreamTestResult(
    StreamDiagnosticState State,
    string Summary,
    string Detail,
    bool Confirmed);
public sealed record FirewallDiagnosticEvidence(
    StreamDiagnosticState State,
    string Summary,
    string Detail);

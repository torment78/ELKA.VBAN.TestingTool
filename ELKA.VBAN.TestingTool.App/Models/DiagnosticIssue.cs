namespace ELKA.VBAN.TestingTool.App.Models;

public enum IssueSeverity
{
    Healthy,
    Information,
    Warning,
    Error
}

public sealed record DiagnosticIssue(
    IssueSeverity Severity,
    string Title,
    string Detail,
    string? ParameterName = null,
    string? SuggestedString = null,
    float? SuggestedNumber = null)
{
    public bool CanFix => ParameterName is not null && (SuggestedString is not null || SuggestedNumber.HasValue);
    public string FixText => CanFix ? "FIX THIS" : "";
    public string SeverityText => Severity.ToString().ToUpperInvariant();
    public string Accent => Severity switch
    {
        IssueSeverity.Healthy => "#34D399",
        IssueSeverity.Information => "#60A5FA",
        IssueSeverity.Warning => "#FBBF24",
        _ => "#F87171"
    };
}

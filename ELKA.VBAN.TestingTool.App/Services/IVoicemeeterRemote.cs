using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public interface IVoicemeeterRemote : IDisposable
{
    bool IsConnected { get; }
    bool IsVbanEnabled { get; }
    string Status { get; }
    void Reconnect();
    IReadOnlyList<VbanStream> ReadStreams();
    void SetString(string parameterName, string value);
    void SetFloat(string parameterName, float value);
}

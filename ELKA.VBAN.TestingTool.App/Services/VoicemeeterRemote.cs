using System.Runtime.InteropServices;
using System.Text;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed class VoicemeeterRemote : IVoicemeeterRemote
{
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int LoginDelegate();

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int LogoutDelegate();

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    private delegate int GetFloatDelegate(string parameterName, out float value);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    private delegate int GetStringDelegate(string parameterName, [Out] byte[] value);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    private delegate int SetFloatDelegate(string parameterName, float value);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    private delegate int SetStringDelegate(string parameterName, string value);

    private IntPtr _library;
    private LoginDelegate? _login;
    private LogoutDelegate? _logout;
    private GetFloatDelegate? _getFloat;
    private GetStringDelegate? _getString;
    private SetFloatDelegate? _setFloat;
    private SetStringDelegate? _setString;
    private bool _loggedIn;

    public bool IsConnected { get; private set; }
    public string Status { get; private set; } = "Not checked";
    public bool IsVbanEnabled => IsConnected && ReadFloat("vban.Enable") > 0.5f;

    public VoicemeeterRemote() => Reconnect();

    public void Reconnect()
    {
        if (_library == IntPtr.Zero && !LoadApi())
        {
            return;
        }

        if (_loggedIn)
        {
            _logout?.Invoke();
            _loggedIn = false;
        }

        int result = _login!();
        _loggedIn = result >= 0;
        IsConnected = result == 0;
        Status = result switch
        {
            0 => "Connected to VoiceMeeter",
            1 => "VoiceMeeter is installed but is not running",
            -2 => "An older VoiceMeeter Remote API is installed",
            _ => $"VoiceMeeter connection failed ({result})"
        };
    }

    private bool LoadApi()
    {
        string? path = FindRemoteDll();
        if (path is null)
        {
            Status = "VoiceMeeter Remote API was not found";
            return false;
        }

        try
        {
            _library = NativeLibrary.Load(path);
            _login = Load<LoginDelegate>("VBVMR_Login");
            _logout = Load<LogoutDelegate>("VBVMR_Logout");
            _getFloat = Load<GetFloatDelegate>("VBVMR_GetParameterFloat");
            _getString = Load<GetStringDelegate>("VBVMR_GetParameterStringA");
            _setFloat = Load<SetFloatDelegate>("VBVMR_SetParameterFloat");
            _setString = Load<SetStringDelegate>("VBVMR_SetParameterStringA");
            return true;
        }
        catch (Exception ex)
        {
            Status = $"Could not load VoiceMeeter API: {ex.Message}";
            DisposeLibrary();
            return false;
        }
    }

    public IReadOnlyList<VbanStream> ReadStreams()
    {
        if (!IsConnected)
        {
            return [];
        }

        var result = new List<VbanStream>(16);
        for (int i = 0; i < 8; i++)
        {
            result.Add(ReadStream(VbanDirection.Incoming, i));
        }

        for (int i = 0; i < 8; i++)
        {
            result.Add(ReadStream(VbanDirection.Outgoing, i));
        }

        return result;
    }

    private VbanStream ReadStream(VbanDirection direction, int index)
    {
        string prefix = direction == VbanDirection.Incoming
            ? $"vban.instream[{index}]"
            : $"vban.outstream[{index}]";

        return new VbanStream(
            direction,
            index,
            ReadFloat($"{prefix}.on") > 0.5f,
            ReadString($"{prefix}.name"),
            ReadString($"{prefix}.ip"),
            (int)ReadFloat($"{prefix}.port"),
            (int)ReadFloat($"{prefix}.sr"),
            (int)ReadFloat($"{prefix}.channel"),
            (int)ReadFloat($"{prefix}.bit"),
            (int)ReadFloat($"{prefix}.route"));
    }

    private float ReadFloat(string parameterName)
    {
        if (_getFloat is null || _getFloat(parameterName, out float value) < 0)
        {
            return 0;
        }

        return value;
    }

    private string ReadString(string parameterName)
    {
        if (_getString is null)
        {
            return string.Empty;
        }

        byte[] buffer = new byte[512];
        if (_getString(parameterName, buffer) < 0)
        {
            return string.Empty;
        }

        int terminator = Array.IndexOf(buffer, (byte)0);
        return Encoding.Default.GetString(buffer, 0, terminator < 0 ? buffer.Length : terminator);
    }

    public void SetString(string parameterName, string value)
    {
        EnsureConnected();
        int result = _setString!(parameterName, value);
        if (result < 0)
        {
            throw new InvalidOperationException($"VoiceMeeter rejected {parameterName} ({result}).");
        }
    }

    public void SetFloat(string parameterName, float value)
    {
        EnsureConnected();
        int result = _setFloat!(parameterName, value);
        if (result < 0)
        {
            throw new InvalidOperationException($"VoiceMeeter rejected {parameterName} ({result}).");
        }
    }

    private void EnsureConnected()
    {
        if (!IsConnected)
        {
            throw new InvalidOperationException(Status);
        }
    }

    private T Load<T>(string exportName) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(_library, exportName));

    private static string? FindRemoteDll()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "VB", "Voicemeeter", "VoicemeeterRemote64.dll"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VB", "Voicemeeter", "VoicemeeterRemote64.dll"),
            Path.Combine(AppContext.BaseDirectory, "VoicemeeterRemote64.dll")
        ];

        return candidates.FirstOrDefault(File.Exists);
    }

    public void Dispose()
    {
        if (_loggedIn)
        {
            _logout?.Invoke();
            _loggedIn = false;
        }

        IsConnected = false;
        DisposeLibrary();
    }

    private void DisposeLibrary()
    {
        if (_library != IntPtr.Zero)
        {
            NativeLibrary.Free(_library);
            _library = IntPtr.Zero;
        }
    }
}

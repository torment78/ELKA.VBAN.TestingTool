using System.Diagnostics;
using System.Runtime.InteropServices;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class WindowsNetworkInspector
{
    public IReadOnlyList<VbanApplicationCheck> InspectApplications()
    {
        var runningPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Process process in Process.GetProcesses())
        {
            try
            {
                string? path = process.MainModule?.FileName;
                if (path is not null && IsVbanApplication(path)) runningPaths.Add(Path.GetFullPath(path));
            }
            catch { }
            finally { process.Dispose(); }
        }

        var paths = new HashSet<string>(runningPaths, StringComparer.OrdinalIgnoreCase);
        foreach (string root in CandidateRoots())
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (string path in Directory.EnumerateFiles(root, "*.exe", SearchOption.AllDirectories))
                {
                    if (IsVbanApplication(path)) paths.Add(Path.GetFullPath(path));
                }
            }
            catch { }
        }

        IReadOnlyList<FirewallRuleInfo> rules = ReadFirewallRules();
        return paths
            .Select(path => new VbanApplicationCheck(
                FriendlyName(path), path, File.Exists(path), runningPaths.Contains(path),
                HasApplicationAllow(rules, path, InboundDirection),
                HasApplicationAllow(rules, path, OutboundDirection)))
            .OrderBy(app => app.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(app => app.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public void AddBidirectionalPortRules(NetworkPortCheck check)
    {
        AddScopedAllowRules(check with { Direction = VbanDirection.Incoming });
        AddScopedAllowRules(check with { Direction = VbanDirection.Outgoing });
    }

    public void AddManualBidirectionalPortRules(int port, string? remoteAddress)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port), "Enter a UDP port from 1 through 65535.");
        var check = new NetworkPortCheck(
            VbanDirection.Incoming, -1, "Manual port", remoteAddress?.Trim() ?? string.Empty,
            port, false, false, "MANUAL", NetworkCheckLevel.Information, "Manually entered UDP port.");
        AddBidirectionalPortRules(check);
    }
    public void AddApplicationBidirectionalRules(VbanApplicationCheck application)
    {
        if (!application.CanAllow || !File.Exists(application.ExecutablePath))
            throw new InvalidOperationException("The selected application executable no longer exists.");

        string token = Path.GetFileNameWithoutExtension(application.ExecutablePath);
        AddWholeUdpApplicationRule($"ELKA VBAN TestingTool - {token} inbound UDP", InboundDirection, application.ExecutablePath);
        AddWholeUdpApplicationRule($"ELKA VBAN TestingTool - {token} outbound UDP", OutboundDirection, application.ExecutablePath);
    }

    private static void AddWholeUdpApplicationRule(string name, int direction, string program)
    {
        Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("Windows Firewall policy is unavailable.");
        Type ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new InvalidOperationException("Windows Firewall rule service is unavailable.");
        object policyObject = Activator.CreateInstance(policyType)!;
        object ruleObject = Activator.CreateInstance(ruleType)!;
        try
        {
            dynamic policy = policyObject;
            dynamic rule = ruleObject;
            rule.Name = name;
            rule.Description = "Application-specific VBAN UDP allowance created by ELKA VBAN TestingTool.";
            rule.Grouping = "ELKA VBAN TestingTool";
            rule.Protocol = UdpProtocol;
            rule.Direction = direction;
            rule.Action = AllowAction;
            rule.Enabled = true;
            rule.Profiles = (int)policy.CurrentProfileTypes;
            rule.ApplicationName = program;
            try { policy.Rules.Remove((string)rule.Name); } catch { }
            policy.Rules.Add(rule);
        }
        finally
        {
            if (Marshal.IsComObject(ruleObject)) Marshal.FinalReleaseComObject(ruleObject);
            if (Marshal.IsComObject(policyObject)) Marshal.FinalReleaseComObject(policyObject);
        }
    }

    private static bool HasApplicationAllow(IReadOnlyList<FirewallRuleInfo> rules, string path, int direction) =>
        rules.Any(rule => rule.Direction == direction && rule.Action == AllowAction &&
            string.Equals(rule.ApplicationName, path, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> CandidateRoots()
    {
        string? programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string? x86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrEmpty(programFiles)) yield return Path.Combine(programFiles, "VB");
        if (!string.IsNullOrEmpty(x86) && !string.Equals(x86, programFiles, StringComparison.OrdinalIgnoreCase)) yield return Path.Combine(x86, "VB");
    }

    private static bool IsVbanApplication(string path)
    {
        string name = Path.GetFileNameWithoutExtension(path);
        string[] excludedTokens = ["setup", "install", "uninstall", "updater", "update", "crashreport"];
        if (excludedTokens.Any(token => name.Contains(token, StringComparison.OrdinalIgnoreCase))) return false;

        return name.StartsWith("voicemeeter", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("vbmatrix", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("matrix", StringComparison.OrdinalIgnoreCase) ||
               name.Contains("coconut", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("macrobuttons", StringComparison.OrdinalIgnoreCase);
    }

    private static string FriendlyName(string path)
    {
        string name = Path.GetFileNameWithoutExtension(path);
        if (name.Contains("macrobutton", StringComparison.OrdinalIgnoreCase)) return $"MacroButtons ({name})";
        if (name.Contains("matrix", StringComparison.OrdinalIgnoreCase)) return $"VB-Audio Matrix ({name})";
        return $"VoiceMeeter ({name})";
    }
}

using System.Collections;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class WindowsNetworkInspector
{
    private const int UdpProtocol = 17;
    private const int InboundDirection = 1;
    private const int OutboundDirection = 2;
    private const int AllowAction = 1;
    private const int BlockAction = 0;

    public IReadOnlyList<NetworkPortCheck> Inspect(
        IReadOnlyList<VbanStream> streams,
        IReadOnlyList<ObservedVbanPacket> packets)
    {
        HashSet<int> listeners = GetUdpListeners();
        IReadOnlyList<FirewallRuleInfo> rules = ReadFirewallRules();
        var checks = new List<NetworkPortCheck>();

        foreach (VbanStream stream in streams.Where(value => value.IsEnabled && value.Port is >= 1 and <= 65535))
        {
            bool incoming = stream.Direction == VbanDirection.Incoming;
            bool observed = packets.Any(packet =>
                packet.IsOutbound != incoming &&
                string.Equals(packet.StreamName, stream.Name, StringComparison.Ordinal) &&
                (incoming ? packet.DestinationPort : packet.DestinationPort) == stream.Port);
            bool listening = !incoming || listeners.Contains(stream.Port);
            int direction = incoming ? InboundDirection : OutboundDirection;
            bool explicitBlock = rules.Any(rule => rule.AppliesToVbanSoftware && rule.Direction == direction && rule.Action == BlockAction && rule.Matches(stream.Port));
            bool explicitAllow = rules.Any(rule => rule.AppliesToVbanSoftware && rule.Direction == direction && rule.Action == AllowAction && rule.Matches(stream.Port));
            string firewall = explicitBlock ? "EXPLICIT BLOCK RULE" : explicitAllow ? "EXPLICIT ALLOW RULE" : "NO EXPLICIT PORT RULE";

            NetworkCheckLevel level;
            string explanation;
            if (observed)
            {
                level = NetworkCheckLevel.Healthy;
                explanation = incoming
                    ? "A packet reached this PC on the configured VBAN port. The network path is proven for this stream."
                    : "This PC emitted a packet for the configured VBAN stream and destination port.";
            }
            else if (explicitBlock)
            {
                level = NetworkCheckLevel.Error;
                explanation = "An enabled Windows Firewall block rule covers this UDP port.";
            }
            else if (incoming && !listening)
            {
                level = NetworkCheckLevel.Error;
                explanation = "No local process currently reports a UDP listener on this configured incoming port.";
            }
            else if (!explicitAllow)
            {
                level = NetworkCheckLevel.Warning;
                explanation = "No packets are active and no explicit Windows Firewall allow rule was found for this UDP port.";
            }
            else
            {
                level = NetworkCheckLevel.Information;
                explanation = "The firewall has an allow rule, but no matching packet is active at this moment.";
            }

            checks.Add(new NetworkPortCheck(
                stream.Direction,
                stream.Index,
                stream.Name,
                stream.IpAddress,
                stream.Port,
                observed,
                listening,
                firewall,
                level,
                explanation));
        }

        return checks
            .OrderBy(check => check.Direction)
            .ThenBy(check => check.StreamIndex)
            .ToArray();
    }

    public void AddScopedAllowRules(NetworkPortCheck check)
    {
        Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("Windows Firewall policy is unavailable.");
        Type ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new InvalidOperationException("Windows Firewall rule service is unavailable.");
        object policyObject = Activator.CreateInstance(policyType)
            ?? throw new InvalidOperationException("Windows Firewall policy could not be opened.");
        object ruleObject = Activator.CreateInstance(ruleType)
            ?? throw new InvalidOperationException("A Windows Firewall rule could not be created.");

        try
        {
            dynamic policy = policyObject;
            dynamic rule = ruleObject;
            bool incoming = check.Direction == VbanDirection.Incoming;
            string direction = incoming ? "IN" : "OUT";
            string address = NormalizeRemoteAddress(check.IpAddress);
            rule.Name = $"ELKA VBAN TestingTool - {direction} UDP {check.Port} - {check.Slot}";
            rule.Description = $"Scoped VBAN {direction.ToLowerInvariant()} rule created by ELKA VBAN TestingTool for {check.VisibleName}.";
            rule.Grouping = "ELKA VBAN TestingTool";
            rule.Protocol = UdpProtocol;
            rule.Direction = incoming ? InboundDirection : OutboundDirection;
            rule.Action = AllowAction;
            rule.Enabled = true;
            rule.Profiles = (int)policy.CurrentProfileTypes;
            if (incoming) rule.LocalPorts = check.Port.ToString();
            else rule.RemotePorts = check.Port.ToString();
            rule.RemoteAddresses = address;
            try { policy.Rules.Remove((string)rule.Name); } catch { }
            policy.Rules.Add(rule);
        }
        finally
        {
            if (Marshal.IsComObject(ruleObject)) Marshal.FinalReleaseComObject(ruleObject);
            if (Marshal.IsComObject(policyObject)) Marshal.FinalReleaseComObject(policyObject);
        }
    }

    public void AddPeerApplicationRules()
    {
        string program = Environment.ProcessPath
            ?? throw new InvalidOperationException("The ELKA VBAN TestingTool executable path is unavailable.");
        AddApplicationRule("ELKA VBAN TestingTool - Peer discovery inbound", InboundDirection, "LocalPorts", SecurePeerService.PeerPort, program);
        AddApplicationRule("ELKA VBAN TestingTool - Peer discovery outbound", OutboundDirection, "RemotePorts", SecurePeerService.PeerPort, program);
    }

    private static void AddApplicationRule(string name, int direction, string portProperty, int port, string program)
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
            rule.Description = "Application-scoped encrypted peer channel for ELKA VBAN TestingTool.";
            rule.Grouping = "ELKA VBAN TestingTool";
            rule.Protocol = UdpProtocol;
            rule.Direction = direction;
            rule.Action = AllowAction;
            rule.Enabled = true;
            rule.Profiles = (int)policy.CurrentProfileTypes;
            rule.ApplicationName = program;
            rule.RemoteAddresses = "LocalSubnet";
            if (portProperty == "LocalPorts") rule.LocalPorts = port.ToString();
            else rule.RemotePorts = port.ToString();
            try { policy.Rules.Remove((string)rule.Name); } catch { }
            policy.Rules.Add(rule);
        }
        finally
        {
            if (Marshal.IsComObject(ruleObject)) Marshal.FinalReleaseComObject(ruleObject);
            if (Marshal.IsComObject(policyObject)) Marshal.FinalReleaseComObject(policyObject);
        }
    }

    private static HashSet<int> GetUdpListeners()
    {
        try
        {
            return IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveUdpListeners()
                .Select(endpoint => endpoint.Port)
                .ToHashSet();
        }
        catch
        {
            return [];
        }
    }

    private static IReadOnlyList<FirewallRuleInfo> ReadFirewallRules()
    {
        var result = new List<FirewallRuleInfo>();
        Type? policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        if (policyType is null) return result;
        object? policyObject = null;
        object? rulesObject = null;
        IEnumerator? enumerator = null;
        try
        {
            policyObject = Activator.CreateInstance(policyType);
            if (policyObject is null) return result;
            dynamic policy = policyObject;
            rulesObject = policy.Rules;
            enumerator = ((IEnumerable)rulesObject).GetEnumerator();
            while (enumerator.MoveNext())
            {
                object? ruleObject = enumerator.Current;
                if (ruleObject is null) continue;
                try
                {
                    dynamic rule = ruleObject;
                    if (!(bool)rule.Enabled || (int)rule.Protocol != UdpProtocol) continue;
                    result.Add(new FirewallRuleInfo(
                        (int)rule.Direction,
                        (int)rule.Action,
                        SafeString(() => (string?)rule.LocalPorts),
                        SafeString(() => (string?)rule.RemotePorts),
                        SafeString(() => (string?)rule.ApplicationName)));
                }
                catch
                {
                    // Ignore an individual malformed or inaccessible rule.
                }
                finally
                {
                    if (Marshal.IsComObject(ruleObject)) Marshal.FinalReleaseComObject(ruleObject);
                }
            }
        }
        catch
        {
            return result;
        }
        finally
        {
            if (enumerator is not null && Marshal.IsComObject(enumerator)) Marshal.FinalReleaseComObject(enumerator);
            if (rulesObject is not null && Marshal.IsComObject(rulesObject)) Marshal.FinalReleaseComObject(rulesObject);
            if (policyObject is not null && Marshal.IsComObject(policyObject)) Marshal.FinalReleaseComObject(policyObject);
        }

        return result;
    }
    private static string SafeString(Func<string?> getter)
    {
        try { return getter() ?? string.Empty; }
        catch { return string.Empty; }
    }

    private static string NormalizeRemoteAddress(string address) =>
        string.IsNullOrWhiteSpace(address) || address is "0.0.0.0" or "*" ? "LocalSubnet" : address.Trim();

    private sealed record FirewallRuleInfo(int Direction, int Action, string LocalPorts, string RemotePorts, string ApplicationName)
    {
        public bool AppliesToVbanSoftware => string.IsNullOrWhiteSpace(ApplicationName) ||
            ApplicationName.Contains("voicemeeter", StringComparison.OrdinalIgnoreCase) ||
            ApplicationName.Contains("matrix", StringComparison.OrdinalIgnoreCase) ||
            ApplicationName.Contains("ELKA.VBAN.TestingTool", StringComparison.OrdinalIgnoreCase);

        public bool Matches(int port)
        {
            string ports = Direction == InboundDirection ? LocalPorts : RemotePorts;
            if (string.IsNullOrWhiteSpace(ports) || ports.Equals("Any", StringComparison.OrdinalIgnoreCase)) return true;
            return ports.Split(',').Any(part => MatchesPart(part.Trim(), port));
        }

        private static bool MatchesPart(string value, int port)
        {
            if (int.TryParse(value, out int exact)) return exact == port;
            string[] range = value.Split('-');
            return range.Length == 2 &&
                int.TryParse(range[0], out int start) &&
                int.TryParse(range[1], out int end) &&
                port >= start && port <= end;
        }
    }
}

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class WindowsNetworkInspector
{
    public FirewallDiagnosticEvidence InspectStreamFirewall(VbanStream stream, bool matchingPacketObserved)
    {
        IReadOnlyList<FirewallRuleInfo> rules = ReadFirewallRules();
        int direction = stream.Direction == VbanDirection.Outgoing ? OutboundDirection : InboundDirection;
        bool blocked = rules.Any(rule => rule.AppliesToVbanSoftware &&
            rule.Direction == direction && rule.Action == BlockAction && rule.Matches(stream.Port));
        bool allowed = rules.Any(rule => rule.AppliesToVbanSoftware &&
            rule.Direction == direction && rule.Action == AllowAction && rule.Matches(stream.Port));

        if (matchingPacketObserved)
        {
            return new FirewallDiagnosticEvidence(
                StreamDiagnosticState.Pass,
                "A matching VBAN packet crossed this PC's network stack.",
                "For the observed packet, the local Windows Firewall did not stop traffic at this machine. This does not evaluate the remote firewall.");
        }

        if (blocked)
        {
            return new FirewallDiagnosticEvidence(
                StreamDiagnosticState.Fail,
                $"An enabled explicit Windows Firewall block rule covers UDP {stream.Port}.",
                "The rule appears applicable to VBAN software. No firewall settings were changed.");
        }

        if (allowed)
        {
            return new FirewallDiagnosticEvidence(
                StreamDiagnosticState.Inconclusive,
                $"An explicit allow rule covers UDP {stream.Port}, but no matching packet was observed.",
                "Rule presence alone cannot prove that every active profile, application path, remote scope, or higher-priority policy permits the packet.");
        }

        return new FirewallDiagnosticEvidence(
            StreamDiagnosticState.Inconclusive,
            "No obvious explicit Windows Firewall block rule was found.",
            "The absence of an explicit block is not proof of delivery. Effective policy can also depend on the active profile, application rule, organization policy, and remote scope.");
    }
}

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public static class DiagnosticEngine
{
    public static IReadOnlyList<DiagnosticIssue> Analyze(
        bool voicemeeterConnected,
        bool vbanEnabled,
        IReadOnlyList<VbanStream> streams,
        IReadOnlyList<ObservedVbanPacket> packets,
        bool captureRunning,
        string captureStatus)
    {
        var issues = new List<DiagnosticIssue>();
        if (!voicemeeterConnected)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                "VoiceMeeter is not connected",
                "Start VoiceMeeter, then press Scan again. VBAN settings cannot be compared until it is running."));
            return issues;
        }

        if (!vbanEnabled)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                "VBAN is switched off in VoiceMeeter",
                "Live packets may reach this PC, but VoiceMeeter will ignore all VBAN streams until VBAN is enabled.",
                "vban.Enable",
                SuggestedNumber: 1));
        }

        IReadOnlyList<VbanStream> inputs = streams.Where(stream => stream.Direction == VbanDirection.Incoming).ToArray();
        IReadOnlyList<VbanStream> outputs = streams.Where(stream => stream.Direction == VbanDirection.Outgoing).ToArray();

        foreach (VbanStream stream in inputs.Concat(outputs).Where(stream => stream.IsEnabled))
        {

            if (stream.Port is < 1 or > 65535)
            {
                issues.Add(new DiagnosticIssue(
                    IssueSeverity.Error,
                    $"{stream.Slot} has an invalid UDP port",
                    $"The configured port is {stream.Port}. VBAN requires a port between 1 and 65535."));
            }
        }

        foreach (VbanStream output in outputs.Where(stream => stream.IsEnabled && string.IsNullOrWhiteSpace(stream.IpAddress)))
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                $"{output.Slot} has no destination IP",
                $"Outgoing stream ‘{output.VisibleName}’ is on, but it has nowhere to send its packets."));
        }

        if (!captureRunning)
        {
            issues.Add(new DiagnosticIssue(IssueSeverity.Information, "Live packet comparison is not active", captureStatus));
            AddWaitingRows(issues, inputs, new HashSet<int>());
            return Order(issues);
        }

        ObservedVbanPacket[] recentIncomingPackets = packets
            .Where(packet => !packet.IsOutbound && packet.ProtocolLabel == "Audio")
            .Where(packet => DateTimeOffset.Now - packet.LastSeen < TimeSpan.FromSeconds(3))
            .ToArray();

        if (recentIncomingPackets.Length == 0)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Information,
                "Listening for external VBAN packets",
                "No external VBAN packet is currently active. Local outgoing packets are tracked separately and never treated as incoming."));
            AddWaitingRows(issues, inputs, new HashSet<int>());
            return Order(issues);
        }

        var matchedRows = new HashSet<int>();
        foreach (ObservedVbanPacket packet in recentIncomingPackets)
        {
            VbanStream? row = inputs.OrderByDescending(input => Score(input, packet)).FirstOrDefault();
            if (row is null || Score(row, packet) < 5)
            {
                issues.Add(new DiagnosticIssue(
                    IssueSeverity.Warning,
                    $"Unconfigured external stream ‘{VbanStream.ShowWhitespace(packet.StreamName)}’ is arriving",
                    $"Packets from {packet.SourceIp} are reaching UDP {packet.DestinationPort}, but no VoiceMeeter incoming row is a close match."));
                continue;
            }

            matchedRows.Add(row.Index);
            DiagnosePair(issues, row, packet);
        }

        AddWaitingRows(issues, inputs, matchedRows);
        if (issues.All(issue => issue.Severity is not IssueSeverity.Error and not IssueSeverity.Warning))
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Healthy,
                "No incoming VBAN setting mismatch found",
                "The active incoming rows match the external stream names, source IP addresses, and UDP ports observed on this PC."));
        }

        return Order(issues);
    }

    private static void DiagnosePair(List<DiagnosticIssue> issues, VbanStream row, ObservedVbanPacket packet)
    {
        bool namesMatchExactly = string.Equals(row.Name, packet.StreamName, StringComparison.Ordinal);
        bool casingOnly = !namesMatchExactly && string.Equals(row.Name, packet.StreamName, StringComparison.OrdinalIgnoreCase);
        bool whitespaceOnly = !namesMatchExactly && string.Equals(row.Name.Trim(), packet.StreamName.Trim(), StringComparison.Ordinal);
        bool whitespaceAndCasingOnly = !namesMatchExactly && !casingOnly && !whitespaceOnly &&
            string.Equals(row.Name.Trim(), packet.StreamName.Trim(), StringComparison.OrdinalIgnoreCase);
        bool ipMatches = IpMatches(row.IpAddress, packet.SourceIp);
        bool portMatches = row.Port == packet.DestinationPort;

        if (!row.IsEnabled)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                $"{row.Slot} matches the arriving stream but is switched off",
                $"‘{packet.VisibleName}’ is arriving from {packet.SourceIp} on UDP {packet.DestinationPort}.",
                row.ParameterPrefix + ".on",
                SuggestedNumber: 1));
        }

        if (!namesMatchExactly)
        {
            string mismatchTitle = casingOnly
                ? $"Upper/lowercase mismatch on {row.Slot}"
                : whitespaceOnly
                    ? $"Invisible space mismatch on {row.Slot}"
                    : whitespaceAndCasingOnly
                        ? $"Capitalization and whitespace mismatch on {row.Slot}"
                        : $"Stream name mismatch on {row.Slot}";
            string mismatchDetail = casingOnly
                ? $"Arriving packet: ‘{packet.VisibleName}’. Local VoiceMeeter: ‘{row.VisibleName}’. {DescribeCaseDifferences(packet.StreamName, row.Name)}"
                : whitespaceOnly
                    ? $"Arriving packet: ‘{packet.VisibleName}’. Local VoiceMeeter: ‘{row.VisibleName}’. The dots show the extra spaces."
                    : whitespaceAndCasingOnly
                        ? $"Arriving packet: ‘{packet.VisibleName}’. Local VoiceMeeter: ‘{row.VisibleName}’. Both capitalization and leading or trailing spaces differ."
                        : $"Arriving packet: ‘{packet.VisibleName}’. Local VoiceMeeter expects: ‘{row.VisibleName}’.";
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                mismatchTitle,
                mismatchDetail,
                row.ParameterPrefix + ".name",
                SuggestedString: packet.StreamName));
        }

        if (!ipMatches)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                $"IP From is wrong on {row.Slot}",
                $"The external stream ‘{packet.VisibleName}’ is coming from {packet.SourceIp}, but VoiceMeeter expects {DisplayEmpty(row.IpAddress)}.",
                row.ParameterPrefix + ".ip",
                SuggestedString: packet.SourceIp));
        }

        if (!portMatches)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Error,
                $"UDP port mismatch on {row.Slot}",
                $"The external stream ‘{packet.VisibleName}’ is arriving on port {packet.DestinationPort}, but VoiceMeeter expects port {row.Port}.",
                row.ParameterPrefix + ".port",
                SuggestedNumber: packet.DestinationPort));
        }

        if (row.IsEnabled && namesMatchExactly && ipMatches && portMatches)
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Healthy,
                $"{row.Slot} matches ‘{packet.VisibleName}’",
                $"External source {packet.SourceIp} and UDP port {packet.DestinationPort} match VoiceMeeter exactly."));
        }
    }

    private static string DescribeCaseDifferences(string packetName, string localName)
    {
        string[] differences = Enumerable.Range(0, Math.Min(packetName.Length, localName.Length))
            .Where(index => packetName[index] != localName[index] &&
                char.ToUpperInvariant(packetName[index]) == char.ToUpperInvariant(localName[index]))
            .Select(index => $"character {index + 1}: packet ‘{packetName[index]}’, local ‘{localName[index]}’")
            .ToArray();
        return differences.Length == 0
            ? "The capitalization differs."
            : "Different capitalization at " + string.Join("; ", differences) + ".";
    }

    private static int Score(VbanStream stream, ObservedVbanPacket packet)
    {
        int score = 0;
        if (string.Equals(stream.Name, packet.StreamName, StringComparison.Ordinal)) score += 6;
        else if (string.Equals(stream.Name, packet.StreamName, StringComparison.OrdinalIgnoreCase)) score += 5;
        else if (string.Equals(stream.Name.Trim(), packet.StreamName.Trim(), StringComparison.Ordinal)) score += 5;
        else if (string.Equals(stream.Name.Trim(), packet.StreamName.Trim(), StringComparison.OrdinalIgnoreCase)) score += 4;
        if (IpMatches(stream.IpAddress, packet.SourceIp)) score += 3;
        if (stream.Port == packet.DestinationPort) score += 3;
        if (stream.IsEnabled) score += 1;
        return score;
    }

    private static bool IpMatches(string configured, string actual) =>
        string.IsNullOrWhiteSpace(configured) ||
        configured is "0.0.0.0" or "*" ||
        string.Equals(configured.Trim(), actual, StringComparison.OrdinalIgnoreCase);

    private static string DisplayEmpty(string value) => string.IsNullOrWhiteSpace(value) ? "Any address" : value;

    private static void AddWaitingRows(List<DiagnosticIssue> issues, IEnumerable<VbanStream> inputs, IReadOnlySet<int> matchedRows)
    {
        foreach (VbanStream input in inputs.Where(stream => stream.IsEnabled && !matchedRows.Contains(stream.Index)))
        {
            issues.Add(new DiagnosticIssue(
                IssueSeverity.Warning,
                $"{input.Slot} is enabled but no matching external packet was seen",
                $"Waiting for ‘{input.VisibleName}’ from {DisplayEmpty(input.IpAddress)} on UDP {input.Port}. Local outgoing streams are not counted as incoming."));
        }
    }

    private static IReadOnlyList<DiagnosticIssue> Order(IEnumerable<DiagnosticIssue> issues) =>
        issues.OrderByDescending(issue => issue.Severity).ToArray();
}

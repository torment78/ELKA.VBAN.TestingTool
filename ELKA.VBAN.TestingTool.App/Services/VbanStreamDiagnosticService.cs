using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed class VbanStreamDiagnosticService(
    VbanPacketCapture capture,
    WindowsNetworkInspector networkInspector,
    SecurePeerService peerService)
{
    public async Task<StreamDiagnosticOutcome> RunAsync(
        VbanStream stream,
        IProgress<StreamDiagnosticStage>? progress,
        CancellationToken cancellationToken)
    {
        var stages = new List<StreamDiagnosticStage>();
        void Publish(StreamDiagnosticStage stage)
        {
            int index = stages.FindIndex(value => value.Key == stage.Key);
            if (index < 0) stages.Add(stage);
            else stages[index] = stage;
            progress?.Report(stage);
        }

        Publish(Running("configuration", "Configuration", "Checking the selected VoiceMeeter stream…"));
        string[] configurationFailures = ValidateConfiguration(stream).ToArray();
        string[] configurationWarnings = ValidateConfigurationWarnings(stream).ToArray();
        if (configurationFailures.Length > 0)
        {
            Publish(new StreamDiagnosticStage("configuration", "Configuration", StreamDiagnosticState.Fail,
                configurationFailures[0], string.Join(Environment.NewLine, configurationFailures)));
            return Complete(stream, string.Empty, stages,
                "The selected stream configuration is incomplete or invalid. Correct it before testing the network path.");
        }

        Publish(new StreamDiagnosticStage(
            "configuration", "Configuration",
            configurationWarnings.Length == 0 ? StreamDiagnosticState.Pass : StreamDiagnosticState.Warning,
            configurationWarnings.Length == 0 ? "Required VBAN settings are present." : configurationWarnings[0],
            $"{stream.Slot} · {stream.VisibleName} · {stream.IpAddress}:{stream.Port}" +
            (configurationWarnings.Length == 0 ? string.Empty : Environment.NewLine + string.Join(Environment.NewLine, configurationWarnings))));

        Publish(Running("resolution", "Destination", $"Resolving {stream.IpAddress}…"));
        IPAddress? destination = await ResolveIpv4Async(stream.IpAddress, cancellationToken).ConfigureAwait(false);
        if (destination is null)
        {
            Publish(new StreamDiagnosticStage("resolution", "Destination", StreamDiagnosticState.Fail,
                $"The destination ‘{stream.IpAddress}’ could not be resolved to an IPv4 address.",
                "Check the destination IP/hostname and DNS configuration."));
            return Complete(stream, string.Empty, stages,
                "No usable destination address was found, so route and VBAN delivery tests could not continue.");
        }
        Publish(new StreamDiagnosticStage("resolution", "Destination", StreamDiagnosticState.Pass,
            $"Destination resolved to {destination}.", $"UDP destination: {destination}:{stream.Port}"));

        Publish(Running("interface", "Local interface", "Asking Windows which local address it would use…"));
        RouteEvidence? route = await DetermineRouteAsync(destination, stream.Port, cancellationToken).ConfigureAwait(false);
        if (route is null)
        {
            Publish(new StreamDiagnosticStage("interface", "Local interface", StreamDiagnosticState.Fail,
                "Windows could not select a usable local route.", "No UDP data was sent and no network settings were changed."));
            Publish(new StreamDiagnosticStage("routing", "Routing", StreamDiagnosticState.Fail,
                "No valid route to the destination was found."));
        }
        else
        {
            bool destinationIsLocal = route.LocalAddresses.Contains(destination.ToString(), StringComparer.OrdinalIgnoreCase);
            Publish(new StreamDiagnosticStage(
                "interface", "Local interface",
                destinationIsLocal ? StreamDiagnosticState.Warning : StreamDiagnosticState.Pass,
                destinationIsLocal
                    ? $"The destination {destination} belongs to this PC."
                    : $"Windows selected {route.InterfaceName} ({route.LocalAddress}).",
                $"Interface: {route.InterfaceName}{Environment.NewLine}Local IP: {route.LocalAddress}{Environment.NewLine}Gateway: {route.Gateway}{Environment.NewLine}Destination: {destination}{Environment.NewLine}VoiceMeeter's current API data does not expose a selected NIC, so an expected-interface comparison is not available."));
            Publish(new StreamDiagnosticStage(
                "routing", "Routing", StreamDiagnosticState.Pass,
                route.DirectlyConnected ? "The destination is directly connected." : $"A route was selected through {route.Gateway}.",
                $"Route: {route.RouteDescription}{Environment.NewLine}Metric: {route.MetricDisplay}{Environment.NewLine}Interface index: {route.InterfaceIndex}"));
        }

        Publish(Running("ping", "ICMP ping", $"Pinging {destination}…"));
        PingEvidence ping = await PingAsync(destination, cancellationToken).ConfigureAwait(false);
        Publish(new StreamDiagnosticStage("ping", "ICMP ping", ping.State, ping.Summary, ping.Detail));

        Publish(Running("trace", "Route trace", "Tracing the IP path with limited TTL probes…"));
        TraceEvidence trace = await TraceAsync(destination, cancellationToken).ConfigureAwait(false);
        Publish(new StreamDiagnosticStage("trace", "Route trace", trace.State, trace.Summary, trace.Detail));

        Publish(Running("sender", stream.Direction == VbanDirection.Outgoing ? "VBAN sender" : "VBAN receiver",
            "Sampling the existing VBAN packet monitor for two seconds…"));
        PacketEvidence packet = await ObservePacketsAsync(stream, destination, cancellationToken).ConfigureAwait(false);
        Publish(new StreamDiagnosticStage("sender",
            stream.Direction == VbanDirection.Outgoing ? "VBAN sender" : "VBAN receiver",
            packet.State, packet.Summary, packet.Detail));

        Publish(Running("firewall", "Local Windows Firewall", "Inspecting enabled UDP rules without changing them…"));
        FirewallDiagnosticEvidence firewall = networkInspector.InspectStreamFirewall(stream, packet.PacketObserved);
        Publish(new StreamDiagnosticStage("firewall", "Local Windows Firewall", firewall.State, firewall.Summary, firewall.Detail));

        StreamDiagnosticStage endpoint = packet.PacketObserved && stream.Direction == VbanDirection.Outgoing
            ? new StreamDiagnosticStage("endpoint", "Remote VBAN receipt", StreamDiagnosticState.Inconclusive,
                "Matching VBAN UDP packets are leaving this PC; remote receipt is not confirmed.",
                "UDP has no delivery acknowledgement. Ping/traceroute do not prove VBAN receipt. Pair both ELKA apps and use Two-PC Test for stronger end-to-end evidence, then check the remote firewall and exact receiver name/port/interface.")
            : new StreamDiagnosticStage("endpoint", "Remote VBAN receipt", StreamDiagnosticState.Inconclusive,
                "Remote VBAN receipt cannot be tested conclusively from this PC.",
                "No synthetic VBAN sender or invented acknowledgement was used. Normal VoiceMeeter/Matrix traffic was not modified.");
        Publish(endpoint);

        Publish(Running("endpoint", "Paired end-to-end VBAN path",
            "Looking for the matching trusted ELKA app and starting a shared five-second observation window…"));
        CoordinatedStreamTestResult coordinated = await peerService
            .RunCoordinatedStreamTestAsync(stream, cancellationToken)
            .ConfigureAwait(false);
        Publish(new StreamDiagnosticStage(
            "endpoint",
            "Paired end-to-end VBAN path",
            coordinated.State,
            coordinated.Summary,
            coordinated.State == StreamDiagnosticState.Inconclusive
                ? $"{endpoint.Summary}{Environment.NewLine}{coordinated.Detail}"
                : coordinated.Detail));

        string diagnosis = Interpret(stages, stream);
        return Complete(stream, destination.ToString(), stages, diagnosis);
    }

    private static IEnumerable<string> ValidateConfiguration(VbanStream stream)
    {
        if (string.IsNullOrWhiteSpace(stream.Name)) yield return "FAILED — Stream name is not configured.";
        if (stream.Name.Length > 16) yield return "FAILED — VBAN stream names cannot exceed 16 characters.";
        if (stream.Port is < 1 or > 65535) yield return $"FAILED — UDP port {stream.Port} is outside 1–65535.";
        if (string.IsNullOrWhiteSpace(stream.IpAddress) || stream.IpAddress is "0.0.0.0" or "*")
            yield return stream.Direction == VbanDirection.Outgoing
                ? "FAILED — Destination IP/hostname is not configured."
                : "FAILED — A specific remote source IP/hostname is required for a route diagnostic.";
    }

    private static IEnumerable<string> ValidateConfigurationWarnings(VbanStream stream)
    {
        if (!stream.IsEnabled) yield return "WARNING — The selected stream is switched off.";
        if (!string.Equals(stream.Name, stream.Name.Trim(), StringComparison.Ordinal))
            yield return "WARNING — The exact stream name contains leading or trailing spaces.";
    }

    private static async Task<IPAddress?> ResolveIpv4Async(string value, CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(value.Trim(), out IPAddress? parsed))
            return parsed.AddressFamily == AddressFamily.InterNetwork ? parsed : null;
        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(value.Trim(), cancellationToken).ConfigureAwait(false);
            return addresses.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    private static async Task<RouteEvidence?> DetermineRouteAsync(
        IPAddress destination,
        int port,
        CancellationToken cancellationToken)
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(new IPEndPoint(destination, port));
            if (socket.LocalEndPoint is not IPEndPoint localEndpoint) return null;

            NetworkInterface? network = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(item =>
                item.OperationalStatus == OperationalStatus.Up &&
                item.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(localEndpoint.Address)));
            if (network is null) return null;

            IPInterfaceProperties properties = network.GetIPProperties();
            UnicastIPAddressInformation? unicast = properties.UnicastAddresses
                .FirstOrDefault(address => address.Address.Equals(localEndpoint.Address));
            string gateway = properties.GatewayAddresses
                .Select(value => value.Address)
                .FirstOrDefault(value => value.AddressFamily == AddressFamily.InterNetwork && !value.Equals(IPAddress.Any))?.ToString()
                ?? "Direct / none reported";
            bool direct = unicast?.IPv4Mask is not null && SameSubnet(localEndpoint.Address, destination, unicast.IPv4Mask);
            RouteTableLine? routeLine = await ReadBestRouteLineAsync(destination, cancellationToken).ConfigureAwait(false);
            int interfaceIndex = properties.GetIPv4Properties()?.Index ?? 0;
            string routeDescription = routeLine is null
                ? $"Windows socket decision: {localEndpoint.Address} → {destination}"
                : $"{routeLine.Destination}/{MaskToPrefix(routeLine.Mask)} via {routeLine.Gateway} on {routeLine.InterfaceAddress}";
            return new RouteEvidence(
                network.Name,
                localEndpoint.Address.ToString(),
                direct ? "Direct" : gateway,
                direct,
                interfaceIndex,
                routeDescription,
                routeLine?.Metric.ToString() ?? "Not reported",
                GetLocalIpv4Addresses());
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    private static async Task<RouteTableLine?> ReadBestRouteLineAsync(IPAddress destination, CancellationToken cancellationToken)
    {
        try
        {
            var start = new ProcessStartInfo
            {
                FileName = "route.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            start.ArgumentList.Add("PRINT");
            start.ArgumentList.Add("-4");

            using Process process = Process.Start(start)!;
            Task<string> outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken).WaitAsync(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
            string output = await outputTask.ConfigureAwait(false);
            return ParseRouteTable(output, destination);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    private static RouteTableLine? ParseRouteTable(string output, IPAddress destination)
    {
        return output.Split('\n')
            .Select(line => line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .Where(parts => parts.Length >= 5 &&
                IPAddress.TryParse(parts[0], out _) && IPAddress.TryParse(parts[1], out _) &&
                IPAddress.TryParse(parts[3], out _) && int.TryParse(parts[4], out _))
            .Select(parts => new RouteTableLine(
                IPAddress.Parse(parts[0]), IPAddress.Parse(parts[1]), parts[2],
                IPAddress.Parse(parts[3]), int.Parse(parts[4])))
            .Where(route => SameSubnet(route.Destination, destination, route.Mask))
            .OrderByDescending(route => MaskToPrefix(route.Mask))
            .ThenBy(route => route.Metric)
            .FirstOrDefault();
    }

    private static async Task<PingEvidence> PingAsync(IPAddress destination, CancellationToken cancellationToken)
    {
        try
        {
            using var ping = new Ping();
            PingReply reply = await ping.SendPingAsync(destination, 1500, "ELKA-VBAN-DIAG"u8.ToArray(), new PingOptions(64, true))
                .WaitAsync(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
            return reply.Status == IPStatus.Success
                ? new PingEvidence(StreamDiagnosticState.Pass, $"Destination responded in {reply.RoundtripTime} ms.",
                    "ICMP reachability supports the route diagnosis but does not prove UDP/VBAN delivery.")
                : new PingEvidence(StreamDiagnosticState.Inconclusive, $"No successful ICMP reply ({reply.Status}).",
                    "ICMP may be blocked even when UDP/VBAN is allowed. This is not proof that VBAN is blocked.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new PingEvidence(StreamDiagnosticState.Inconclusive, "ICMP ping did not produce a usable result.", ex.Message);
        }
    }

    private static async Task<TraceEvidence> TraceAsync(IPAddress destination, CancellationToken cancellationToken)
    {
        var hops = new List<string>();
        bool reached = false;
        for (int ttl = 1; ttl <= 12; ttl++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var ping = new Ping();
                PingReply reply = await ping.SendPingAsync(destination, 700, "ELKA-TRACE"u8.ToArray(), new PingOptions(ttl, true))
                    .WaitAsync(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                string address = reply.Address?.ToString() ?? "*";
                hops.Add($"{ttl,2}. {address} · {reply.Status} · {reply.RoundtripTime} ms");
                if (reply.Status == IPStatus.Success)
                {
                    reached = true;
                    break;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                hops.Add($"{ttl,2}. * · no ICMP response");
            }
        }

        return reached
            ? new TraceEvidence(StreamDiagnosticState.Pass, $"Destination reached in {hops.Count} hop(s).", string.Join(Environment.NewLine, hops))
            : new TraceEvidence(StreamDiagnosticState.Inconclusive, "The trace did not receive a destination response.",
                string.Join(Environment.NewLine, hops) + Environment.NewLine + "Timeout hops are not identified as failure points because routers often ignore diagnostic ICMP traffic.");
    }

    private async Task<PacketEvidence> ObservePacketsAsync(
        VbanStream stream,
        IPAddress destination,
        CancellationToken cancellationToken)
    {
        if (!capture.IsRunning)
            return new PacketEvidence(StreamDiagnosticState.Inconclusive, false,
                "The VBAN monitor is not active.", capture.Status);

        ObservedVbanPacket? before = FindPacket(capture.Snapshot(), stream, destination);
        await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
        ObservedVbanPacket? after = FindPacket(capture.Snapshot(), stream, destination);
        if (after is null)
        {
            string direction = stream.Direction == VbanDirection.Outgoing ? "outbound" : "incoming";
            return new PacketEvidence(StreamDiagnosticState.Fail, false,
                $"No matching {direction} VBAN packet was observed during the test window.",
                $"Expected exact name ‘{stream.VisibleName}’ on UDP {stream.Port}. The monitor does not record audio; it checks packet headers only.");
        }

        long delta = before is null ? after.PacketCount : Math.Max(0, after.PacketCount - before.PacketCount);
        bool active = DateTimeOffset.Now - after.LastSeen < TimeSpan.FromSeconds(2.5);
        if (!active)
            return new PacketEvidence(StreamDiagnosticState.Warning, true,
                "A matching VBAN packet was seen recently, but it was not active at the end of the test.",
                $"Last packet: {after.LastSeenLabel} · total observed in current capture entry: {after.PacketCount:N0}.");

        return new PacketEvidence(StreamDiagnosticState.Pass, true,
            stream.Direction == VbanDirection.Outgoing
                ? "Matching VBAN UDP packets are leaving this PC."
                : "Matching VBAN UDP packets are reaching this PC.",
            $"Observed {delta:N0} new packets in approximately 2 seconds (~{delta / 2d:0.#}/sec).{Environment.NewLine}Route: {after.SourceEndpoint} → {after.DestinationEndpoint}{Environment.NewLine}Last packet: {after.LastSeenLabel}");
    }

    private static ObservedVbanPacket? FindPacket(
        IReadOnlyList<ObservedVbanPacket> packets,
        VbanStream stream,
        IPAddress destination)
    {
        return packets
            .Where(packet => packet.IsOutbound == (stream.Direction == VbanDirection.Outgoing))
            .Where(packet => packet.DestinationPort == stream.Port)
            .Where(packet => string.Equals(packet.StreamName, stream.Name, StringComparison.Ordinal))
            .Where(packet => stream.Direction == VbanDirection.Outgoing
                ? string.Equals(packet.DestinationIp, destination.ToString(), StringComparison.OrdinalIgnoreCase)
                : string.Equals(packet.SourceIp, destination.ToString(), StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(packet => packet.LastSeen)
            .FirstOrDefault();
    }

    private static string Interpret(IReadOnlyList<StreamDiagnosticStage> stages, VbanStream stream)
    {
        bool Failed(string key) => stages.Any(stage => stage.Key == key && stage.State == StreamDiagnosticState.Fail);
        bool Passed(string key) => stages.Any(stage => stage.Key == key && stage.State == StreamDiagnosticState.Pass);
        bool PingInconclusive = stages.Any(stage => stage.Key == "ping" && stage.State == StreamDiagnosticState.Inconclusive);

        if (Failed("configuration")) return "The local stream configuration must be corrected before the network path can be tested.";
        if (Failed("interface") || Failed("routing")) return "No valid Windows network route to the destination was found. Check the destination, adapters, gateways, VPNs, and routing configuration.";
        if (Failed("firewall")) return "An explicit local Windows Firewall block is the strongest failure evidence. Review that specific rule; no settings were changed.";
        if (Failed("endpoint")) return "The coordinated two-PC test observed the selected stream on the sending side but not on the receiving side. The strongest evidence places the gap between the sender-side packet capture and receiver-side packet capture; check the network path, receiver firewall, and UDP port." ;
        if (Passed("endpoint")) return "The coordinated two-PC test confirmed that the exact VBAN stream crossed from the sending PC to the receiving PC. If audio is still missing, focus on the receiving VoiceMeeter/Matrix stream name, port, IP-from filter, enabled state, and audio routing." ;
        if (Failed("sender") && Passed("ping")) return stream.Direction == VbanDirection.Outgoing
            ? "The destination is reachable, but the selected local VBAN stream did not appear to transmit during the test. Check that the stream is enabled, routed, and actively receiving audio."
            : "The remote host is reachable, but no matching VBAN packet reached this receiver during the test. Check the remote sender and both sides’ exact name, IP, and UDP port.";
        if (Passed("sender") && stream.Direction == VbanDirection.Outgoing) return PingInconclusive
            ? "Matching VBAN traffic is leaving this PC. ICMP did not respond, but that does not prove UDP is blocked. Remote receipt remains unconfirmed; check the remote firewall and VBAN receiver configuration or use the paired Two-PC Test."
            : "Local transmission appears healthy and the IP destination responds. Remote VBAN receipt is still not proven; check the remote firewall, exact UDP port, stream name, and receiving interface, or use the paired Two-PC Test.";
        return "The available evidence is incomplete. Review the failed, warning, and inconclusive stages without treating ICMP or traceroute timeouts as proof of a UDP failure.";
    }

    private static StreamDiagnosticOutcome Complete(
        VbanStream stream,
        string destination,
        IReadOnlyList<StreamDiagnosticStage> stages,
        string diagnosis)
    {
        string report = BuildReport(stream, destination, stages, diagnosis);
        return new StreamDiagnosticOutcome(stream, destination, stages.ToArray(), diagnosis, report);
    }

    private static string BuildReport(
        VbanStream stream,
        string destination,
        IReadOnlyList<StreamDiagnosticStage> stages,
        string diagnosis)
    {
        var text = new StringBuilder();
        text.AppendLine("ELKA VBAN TestingTool — VBAN Stream Diagnostic");
        text.AppendLine();
        text.AppendLine($"Time: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        text.AppendLine($"Stream: {stream.VisibleName}");
        text.AppendLine($"Slot: {stream.Slot}");
        text.AppendLine($"Direction: {stream.Direction}");
        text.AppendLine($"Configured address: {stream.IpAddress}");
        text.AppendLine($"Resolved destination: {destination}");
        text.AppendLine($"UDP port: {stream.Port}");
        text.AppendLine();
        foreach (StreamDiagnosticStage stage in stages)
        {
            text.AppendLine($"{stage.Name}: {stage.StateText} — {stage.Summary}");
            if (!string.IsNullOrWhiteSpace(stage.Detail)) text.AppendLine(stage.Detail);
            text.AppendLine();
        }
        text.AppendLine("DIAGNOSIS");
        text.AppendLine(diagnosis);
        return text.ToString().TrimEnd();
    }

    private static StreamDiagnosticStage Running(string key, string name, string summary) =>
        new(key, name, StreamDiagnosticState.Running, summary);

    private static bool SameSubnet(IPAddress left, IPAddress right, IPAddress mask)
    {
        byte[] a = left.GetAddressBytes();
        byte[] b = right.GetAddressBytes();
        byte[] m = mask.GetAddressBytes();
        return a.Length == b.Length && a.Length == m.Length &&
            Enumerable.Range(0, a.Length).All(index => (a[index] & m[index]) == (b[index] & m[index]));
    }

    private static int MaskToPrefix(IPAddress mask) =>
        mask.GetAddressBytes().Sum(value => System.Numerics.BitOperations.PopCount(value));

    private static string[] GetLocalIpv4Addresses()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(network => network.GetIPProperties().UnicastAddresses)
                .Where(address => address.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(address => address.Address.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
        catch { return []; }
    }

    private sealed record RouteEvidence(
        string InterfaceName,
        string LocalAddress,
        string Gateway,
        bool DirectlyConnected,
        int InterfaceIndex,
        string RouteDescription,
        string MetricDisplay,
        string[] LocalAddresses);

    private sealed record RouteTableLine(
        IPAddress Destination,
        IPAddress Mask,
        string Gateway,
        IPAddress InterfaceAddress,
        int Metric);

    private sealed record PingEvidence(StreamDiagnosticState State, string Summary, string Detail);
    private sealed record TraceEvidence(StreamDiagnosticState State, string Summary, string Detail);
    private sealed record PacketEvidence(
        StreamDiagnosticState State,
        bool PacketObserved,
        string Summary,
        string Detail);
}

using System.Net;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class SecurePeerService
{
    private readonly Dictionary<string, PendingStreamTest> _pendingStreamTests = new(StringComparer.Ordinal);
    private readonly Dictionary<string, InboundStreamTest> _inboundStreamTests = new(StringComparer.Ordinal);
    private ObservedVbanPacket[] _latestDiagnosticPackets = [];
    private bool _localCaptureRunning;

    public async Task<CoordinatedStreamTestResult> RunCoordinatedStreamTestAsync(
        VbanStream stream,
        CancellationToken cancellationToken)
    {
        PendingStreamTest pending;
        lock (_sync)
        {
            PeerState? peer = FindOnlinePeer(stream.IpAddress);
            if (peer is null)
            {
                return new CoordinatedStreamTestResult(
                    StreamDiagnosticState.Inconclusive,
                    "No matching paired ELKA app is online for this stream endpoint.",
                    $"Run this updated build on the other PC, open the peer firewall channel, pair both apps, and ensure the peer corresponds to {stream.IpAddress}.",
                    false);
            }

            string testId = Guid.NewGuid().ToString("N");
            var request = new CoordinatedStreamRequest(testId, stream.Name, stream.Port,
                stream.Direction == VbanDirection.Outgoing, 5000);
            StreamObservationStart start = CaptureStart(
                _latestDiagnosticPackets,
                stream.Direction == VbanDirection.Outgoing,
                stream.Name,
                stream.Port,
                peer.Address);
            pending = new PendingStreamTest(
                testId, peer, stream, request, start, _localCaptureRunning,
                new TaskCompletionSource<CoordinatedStreamTestResult>(TaskCreationOptions.RunContinuationsAsynchronously));
            _pendingStreamTests[testId] = pending;
            peer.TestResult = $"STREAM TEST RUNNING · {VbanStream.ShowWhitespace(stream.Name)} UDP {stream.Port}";
            SendEncryptedPayload(peer, "stream-test-request", request);
        }

        try
        {
            return await pending.Completion.Task
                .WaitAsync(TimeSpan.FromSeconds(9), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return new CoordinatedStreamTestResult(
                StreamDiagnosticState.Inconclusive,
                "The paired PC did not return a stream-test result before the timeout.",
                "The peer may be running an older build, may have gone offline, or UDP 6998 may be blocked in one direction.",
                false);
        }
        finally
        {
            lock (_sync) _pendingStreamTests.Remove(pending.TestId);
        }
    }

    private PeerState? FindOnlinePeer(string configuredAddress)
    {
        PeerState[] candidates = _peers.Values
            .Where(peer => peer.IsTrusted && peer.SharedKey is not null &&
                DateTimeOffset.Now - peer.LastSeen < TimeSpan.FromSeconds(12))
            .ToArray();
        PeerState[] exact = candidates.Where(peer =>
            string.Equals(peer.Address.ToString(), configuredAddress, StringComparison.OrdinalIgnoreCase) ||
            (peer.Telemetry?.LocalIpAddresses.Contains(configuredAddress, StringComparer.OrdinalIgnoreCase) ?? false))
            .ToArray();
        if (exact.Length == 1) return exact[0];
        return candidates.Length == 1 ? candidates[0] : null;
    }

    private void HandleCoordinatedStreamRequest(PeerState peer, PeerEnvelope envelope)
    {
        CoordinatedStreamRequest? request = DecryptPayload<CoordinatedStreamRequest>(peer, envelope);
        if (request is null || request.DurationMs is < 1000 or > 10000 || request.Port is < 1 or > 65535) return;

        bool observeOutbound = !request.InitiatorIsOutbound;
        StreamObservationStart start = CaptureStart(
            _latestDiagnosticPackets, observeOutbound, request.StreamName, request.Port, peer.Address);
        var session = new InboundStreamTest(
            request.TestId, peer, request, observeOutbound, start, _localCaptureRunning, DateTimeOffset.UtcNow);
        _inboundStreamTests[request.TestId] = session;
        peer.TestResult = $"REMOTE STREAM TEST · {VbanStream.ShowWhitespace(request.StreamName)} UDP {request.Port}";

        _ = Task.Run(async () =>
        {
            try { await Task.Delay(request.DurationMs, _cancellation.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            lock (_sync) CompleteInboundStreamTest(request.TestId);
        });
    }

    private void CompleteInboundStreamTest(string testId)
    {
        if (!_inboundStreamTests.Remove(testId, out InboundStreamTest? session)) return;
        StreamObservation observation = CaptureEnd(
            _latestDiagnosticPackets,
            session.ObserveOutbound,
            session.Request.StreamName,
            session.Request.Port,
            session.Peer.Address,
            session.Start,
            session.CaptureRunning,
            session.StartedAtUtc);
        SendEncryptedPayload(session.Peer, "stream-test-result",
            new CoordinatedStreamResponse(session.Request, observation));
        session.Peer.TestResult = observation.Observed
            ? $"REMOTE OBSERVED {observation.PacketCount:N0} · {VbanStream.ShowWhitespace(session.Request.StreamName)}"
            : $"REMOTE SAW NO PACKETS · {VbanStream.ShowWhitespace(session.Request.StreamName)}";
    }

    private void HandleCoordinatedStreamResult(PeerState peer, PeerEnvelope envelope)
    {
        CoordinatedStreamResponse? response = DecryptPayload<CoordinatedStreamResponse>(peer, envelope);
        if (response is null || !_pendingStreamTests.TryGetValue(response.Request.TestId, out PendingStreamTest? pending) ||
            pending.Peer.DeviceId != peer.DeviceId) return;

        StreamObservation local = CaptureEnd(
            _latestDiagnosticPackets,
            pending.Stream.Direction == VbanDirection.Outgoing,
            pending.Stream.Name,
            pending.Stream.Port,
            peer.Address,
            pending.Start,
            pending.CaptureRunning,
            pending.StartedAtUtc);
        CoordinatedStreamTestResult result = BuildCoordinatedResult(pending.Stream, local, response.Observation);
        peer.TestResult = result.Summary;
        pending.Completion.TrySetResult(result);
    }

    private static CoordinatedStreamTestResult BuildCoordinatedResult(
        VbanStream initiatorStream,
        StreamObservation local,
        StreamObservation remote)
    {
        StreamObservation sender = initiatorStream.Direction == VbanDirection.Outgoing ? local : remote;
        StreamObservation receiver = initiatorStream.Direction == VbanDirection.Outgoing ? remote : local;
        string senderSide = initiatorStream.Direction == VbanDirection.Outgoing ? "this PC" : "the paired PC";
        string receiverSide = initiatorStream.Direction == VbanDirection.Outgoing ? "the paired PC" : "this PC";

        if (!sender.CaptureAvailable || !receiver.CaptureAvailable)
        {
            return new CoordinatedStreamTestResult(
                StreamDiagnosticState.Inconclusive,
                "Both PCs must have the VBAN monitor active for end-to-end confirmation.",
                $"Sender monitor: {(sender.CaptureAvailable ? "active" : "unavailable")}. Receiver monitor: {(receiver.CaptureAvailable ? "active" : "unavailable")}.",
                false);
        }

        if (!sender.Observed)
        {
            return new CoordinatedStreamTestResult(
                StreamDiagnosticState.Fail,
                $"The sending side ({senderSide}) did not produce the selected VBAN stream during the shared test window.",
                "No matching sender packet was available to test across the network. Check stream enablement, routing, and whether audio is actively feeding the stream.",
                false);
        }

        if (!receiver.Observed)
        {
            return new CoordinatedStreamTestResult(
                StreamDiagnosticState.Fail,
                $"{sender.PacketCount:N0} matching packet(s) were observed leaving {senderSide}, but none reached {receiverSide}.",
                $"Confirmed gap: after sender packet capture and before receiver packet capture. Check the sender NIC/route, network path, receiver-side Windows Firewall, and UDP {initiatorStream.Port}. Normal VBAN traffic was not modified.",
                false);
        }

        long comparableSent = Math.Max(1, sender.PacketCount);
        long missingEstimate = Math.Max(0, comparableSent - receiver.PacketCount);
        double lossEstimate = missingEstimate * 100d / comparableSent;
        string estimate = receiver.PacketCount > sender.PacketCount
            ? "Packet counts overlap imperfectly because each PC samples independently; receipt is still confirmed."
            : $"Approximate count difference: {missingEstimate:N0} ({lossEstimate:0.#}%). This is an estimate, not a protocol acknowledgement count.";
        return new CoordinatedStreamTestResult(
            StreamDiagnosticState.Pass,
            $"End-to-end VBAN packet path confirmed: {senderSide} → {receiverSide}.",
            $"Sender observed: {sender.PacketCount:N0} packets, frames {sender.FirstFrame:N0}–{sender.LastFrame:N0}.{Environment.NewLine}Receiver observed: {receiver.PacketCount:N0} packets, frames {receiver.FirstFrame:N0}–{receiver.LastFrame:N0}.{Environment.NewLine}{estimate}{Environment.NewLine}Exact stream: ‘{VbanStream.ShowWhitespace(initiatorStream.Name)}’ · UDP {initiatorStream.Port}.",
            true);
    }

    private static StreamObservationStart CaptureStart(
        IReadOnlyList<ObservedVbanPacket> packets,
        bool outbound,
        string name,
        int port,
        IPAddress peerAddress)
    {
        ObservedVbanPacket? packet = FindCoordinatedPacket(packets, outbound, name, port, peerAddress);
        return new StreamObservationStart(packet is not null, packet?.PacketCount ?? 0, packet?.FrameCounter ?? 0);
    }

    private static StreamObservation CaptureEnd(
        IReadOnlyList<ObservedVbanPacket> packets,
        bool outbound,
        string name,
        int port,
        IPAddress peerAddress,
        StreamObservationStart start,
        bool captureAvailable,
        DateTimeOffset startedAtUtc)
    {
        ObservedVbanPacket? packet = FindCoordinatedPacket(packets, outbound, name, port, peerAddress);
        bool observed = packet is not null && packet.LastSeen.UtcDateTime >= startedAtUtc.UtcDateTime;
        long count = !observed ? 0 : start.Present
            ? Math.Max(0, packet!.PacketCount - start.PacketCount)
            : Math.Max(1, packet!.PacketCount);
        return new StreamObservation(
            captureAvailable,
            observed,
            count,
            start.Present ? start.FrameCounter : packet?.FrameCounter ?? 0,
            packet?.FrameCounter ?? 0,
            packet?.SourcePort ?? 0,
            packet?.DestinationPort ?? port,
            outbound);
    }

    private static ObservedVbanPacket? FindCoordinatedPacket(
        IReadOnlyList<ObservedVbanPacket> packets,
        bool outbound,
        string name,
        int port,
        IPAddress peerAddress) =>
        packets.Where(packet => packet.IsOutbound == outbound &&
                packet.DestinationPort == port &&
                string.Equals(packet.StreamName, name, StringComparison.Ordinal) &&
                string.Equals(outbound ? packet.DestinationIp : packet.SourceIp,
                    peerAddress.ToString(), StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(packet => packet.LastSeen)
            .FirstOrDefault();

    private sealed record CoordinatedStreamRequest(
        string TestId,
        string StreamName,
        int Port,
        bool InitiatorIsOutbound,
        int DurationMs);

    private sealed record CoordinatedStreamResponse(
        CoordinatedStreamRequest Request,
        StreamObservation Observation);

    private sealed record StreamObservationStart(bool Present, long PacketCount, uint FrameCounter);

    private sealed record StreamObservation(
        bool CaptureAvailable,
        bool Observed,
        long PacketCount,
        uint FirstFrame,
        uint LastFrame,
        int SourcePort,
        int DestinationPort,
        bool IsOutbound);

    private sealed record PendingStreamTest(
        string TestId,
        PeerState Peer,
        VbanStream Stream,
        CoordinatedStreamRequest Request,
        StreamObservationStart Start,
        bool CaptureRunning,
        TaskCompletionSource<CoordinatedStreamTestResult> Completion)
    {
        public DateTimeOffset StartedAtUtc { get; } = DateTimeOffset.UtcNow;
    }

    private sealed record InboundStreamTest(
        string TestId,
        PeerState Peer,
        CoordinatedStreamRequest Request,
        bool ObserveOutbound,
        StreamObservationStart Start,
        bool CaptureRunning,
        DateTimeOffset StartedAtUtc);
}

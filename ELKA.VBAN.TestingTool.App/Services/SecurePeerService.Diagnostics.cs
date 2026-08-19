using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class SecurePeerService
{
    public void StartDiagnosticTest(string deviceId)
    {
        PeerState peer;
        string testId;
        lock (_sync)
        {
            if (!_peers.TryGetValue(deviceId, out peer!) || !peer.IsTrusted || peer.SharedKey is null)
                throw new InvalidOperationException("Pair and confirm this PC before running a network test.");
            if (DateTimeOffset.Now - peer.LastSeen >= TimeSpan.FromSeconds(12))
                throw new InvalidOperationException("The paired PC is currently offline.");

            testId = Guid.NewGuid().ToString("N");
            peer.TestId = testId;
            peer.TestRunning = true;
            peer.ProbesSent = 0;
            peer.ProbesReceived = 0;
            peer.OutstandingProbes.Clear();
            peer.RoundTripsMs.Clear();
            peer.TestResult = "RUNNING · preparing 30 encrypted probes…";
        }

        _ = Task.Run(async () =>
        {
            for (int sequence = 1; sequence <= 30 && !_cancellation.IsCancellationRequested; sequence++)
            {
                lock (_sync)
                {
                    if (!peer.TestRunning || peer.TestId != testId || peer.SharedKey is null) return;
                    peer.OutstandingProbes[sequence] = Stopwatch.GetTimestamp();
                    peer.ProbesSent++;
                    peer.TestResult = $"RUNNING · {peer.ProbesReceived}/{peer.ProbesSent} replies";
                    SendEncryptedPayload(peer, "probe", new LinkProbe(testId, sequence));
                }
                try { await Task.Delay(100, _cancellation.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }

            try { await Task.Delay(1200, _cancellation.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            lock (_sync)
            {
                if (peer.TestId == testId) CompleteDiagnosticTest(peer);
            }
        });
    }

    private void HandleProbe(PeerState peer, PeerEnvelope envelope, bool reply)
    {
        if (!peer.IsTrusted || peer.SharedKey is null) return;
        LinkProbe? probe = DecryptPayload<LinkProbe>(peer, envelope);
        if (probe is null) return;

        if (!reply)
        {
            SendEncryptedPayload(peer, "probe-reply", probe);
            return;
        }

        if (!peer.TestRunning || peer.TestId != probe.TestId ||
            !peer.OutstandingProbes.Remove(probe.Sequence, out long started)) return;
        peer.ProbesReceived++;
        peer.RoundTripsMs.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
        peer.TestResult = $"RUNNING · {peer.ProbesReceived}/{peer.ProbesSent} replies";
    }

    private void CompleteDiagnosticTest(PeerState peer)
    {
        peer.TestRunning = false;
        int lost = Math.Max(0, peer.ProbesSent - peer.ProbesReceived);
        double loss = peer.ProbesSent == 0 ? 100 : lost * 100d / peer.ProbesSent;
        double average = peer.RoundTripsMs.Count == 0 ? 0 : peer.RoundTripsMs.Average();
        double maximum = peer.RoundTripsMs.Count == 0 ? 0 : peer.RoundTripsMs.Max();
        double jitter = peer.RoundTripsMs.Count < 2 ? 0 : peer.RoundTripsMs
            .Zip(peer.RoundTripsMs.Skip(1), (left, right) => Math.Abs(right - left)).Average();
        string rating = loss == 0 && average < 20 ? "EXCELLENT" :
            loss <= 1 && average < 50 ? "GOOD" :
            loss < 5 && average < 100 ? "UNSTABLE" : "POOR";
        peer.TestResult = $"{rating} · {peer.ProbesReceived}/{peer.ProbesSent} replies · {loss:0.#}% loss · RTT {average:0.0} ms avg / {maximum:0.0} ms max · jitter {jitter:0.0} ms";
    }

    private void SendEncryptedPayload<T>(PeerState peer, string type, T payload)
    {
        if (peer.SharedKey is null) return;
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(payload);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] cipher = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        using var aes = new AesGcm(peer.SharedKey, 16);
        aes.Encrypt(nonce, plaintext, cipher, tag, Encoding.UTF8.GetBytes(ProtocolId));
        Send(peer.Address, new PeerEnvelope(
            ProtocolId, type, _deviceId, peer.DeviceId, null,
            Convert.ToBase64String(nonce), null, Convert.ToBase64String(cipher), Convert.ToBase64String(tag), null));
    }

    private T? DecryptPayload<T>(PeerState peer, PeerEnvelope envelope)
    {
        try
        {
            byte[] nonce = DecodeRequired(envelope.Nonce, "diagnostic nonce");
            byte[] cipher = DecodeRequired(envelope.Ciphertext, "encrypted diagnostic data");
            byte[] tag = DecodeRequired(envelope.Tag, "diagnostic authentication tag");
            byte[] plaintext = new byte[cipher.Length];
            using var aes = new AesGcm(peer.SharedKey!, 16);
            aes.Decrypt(nonce, cipher, tag, plaintext, Encoding.UTF8.GetBytes(ProtocolId));
            return JsonSerializer.Deserialize<T>(plaintext);
        }
        catch (CryptographicException) { return default; }
        catch (JsonException) { return default; }
        catch (InvalidDataException) { return default; }
    }

    private sealed record LinkProbe(string TestId, int Sequence);
}

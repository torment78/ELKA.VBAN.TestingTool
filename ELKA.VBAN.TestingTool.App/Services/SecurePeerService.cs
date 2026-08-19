using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

public sealed partial class SecurePeerService : IDisposable
{
    public const int PeerPort = 6998;
    private const string ProtocolId = "ELKA-VBAN-TESTINGTOOL-PEER/1";
    private const string KeyName = "ELKA.VBAN.TestingTool.PeerIdentity";

    private readonly object _sync = new();
    private readonly CancellationTokenSource _cancellation = new();
    private readonly UdpClient _udp;
    private readonly ECDiffieHellmanCng _identity;
    private readonly byte[] _publicKey;
    private readonly string _deviceId;
    private readonly Dictionary<string, PeerState> _peers = new(StringComparer.Ordinal);
    private readonly string _trustPath;
    private PeerTelemetry _localTelemetry = new(Environment.MachineName, [], [], DateTimeOffset.UtcNow);

    public string Status { get; private set; } = $"Peer discovery active on UDP {PeerPort}";

    public SecurePeerService()
    {
        _identity = OpenIdentity();
        _publicKey = _identity.Key.Export(CngKeyBlobFormat.EccPublicBlob);
        _deviceId = Convert.ToHexString(SHA256.HashData(_publicKey))[..24];
        string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ELKA", "VBAN TestingTool");
        Directory.CreateDirectory(folder);
        _trustPath = Path.Combine(folder, "trusted-peers.json");
        LoadTrustedPeers();

        _udp = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _udp.Client.Bind(new IPEndPoint(IPAddress.Any, PeerPort));
            _udp.EnableBroadcast = true;
            _ = Task.Run(() => ReceiveLoopAsync(_cancellation.Token));
            _ = Task.Run(() => SendLoopAsync(_cancellation.Token));
        }
        catch (SocketException ex)
        {
            Status = $"Secure peer channel could not use UDP {PeerPort}: {ex.Message}";
        }
    }

    public void UpdateLocal(IReadOnlyList<VbanStream> streams, IReadOnlyList<ObservedVbanPacket> packets, bool captureRunning)
    {
        PeerStreamState[] states = streams
            .Where(stream => stream.IsEnabled)
            .Select(stream =>
            {
                bool outbound = stream.Direction == VbanDirection.Outgoing;
                ObservedVbanPacket? observed = packets.FirstOrDefault(packet =>
                    packet.IsOutbound == outbound &&
                    packet.DestinationPort == stream.Port &&
                    string.Equals(packet.StreamName, stream.Name, StringComparison.Ordinal));
                return new PeerStreamState(
                    outbound,
                    stream.Name,
                    stream.IpAddress,
                    stream.Port,
                    observed is not null,
                    observed?.SourcePort ?? 0,
                    observed?.DestinationPort ?? stream.Port);
            })
            .Take(24)
            .ToArray();
        lock (_sync)
        {
            _localTelemetry = new PeerTelemetry(Environment.MachineName, GetLocalIpv4Addresses(), states, DateTimeOffset.UtcNow);
            _latestDiagnosticPackets = packets.ToArray();
            _localCaptureRunning = captureRunning;
        }
    }

    public IReadOnlyList<PeerView> Snapshot(
        IReadOnlyList<VbanStream> localStreams,
        IReadOnlyList<ObservedVbanPacket> localPackets)
    {
        lock (_sync)
        {
            return _peers.Values
                .Where(peer => DateTimeOffset.Now - peer.LastSeen < TimeSpan.FromSeconds(12) || peer.IsTrusted)
                .OrderBy(peer => peer.Telemetry?.MachineName ?? peer.Address.ToString(), StringComparer.OrdinalIgnoreCase)
                .Select(peer => ToView(peer, localStreams, localPackets))
                .ToArray();
        }
    }

    public void StartPairing(string deviceId)
    {
        lock (_sync)
        {
            if (!_peers.TryGetValue(deviceId, out PeerState? peer)) throw new InvalidOperationException("Select a discovered peer first.");
            peer.LocalNonce = RandomNumberGenerator.GetBytes(32);
            peer.PairingStarted = true;
            Send(peer.Address, new PeerEnvelope(
                ProtocolId, "pair-request", _deviceId, peer.DeviceId,
                Convert.ToBase64String(_publicKey), Convert.ToBase64String(peer.LocalNonce), null, null, null, null));
        }
    }

    public void ConfirmPairing(string deviceId)
    {
        lock (_sync)
        {
            if (!_peers.TryGetValue(deviceId, out PeerState? peer) || peer.SharedKey is null || string.IsNullOrEmpty(peer.Pin))
                throw new InvalidOperationException("No verification code is ready for this peer.");
            peer.LocalConfirmed = true;
            byte[] proof = CreateProof(peer.SharedKey, peer.LocalNonce!, peer.RemoteNonce!);
            Send(peer.Address, new PeerEnvelope(
                ProtocolId, "confirm", _deviceId, peer.DeviceId,
                null, null, Convert.ToBase64String(proof), null, null, null));
            CompletePairingIfReady(peer);
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult received = await _udp.ReceiveAsync(cancellationToken);
                PeerEnvelope? envelope = JsonSerializer.Deserialize<PeerEnvelope>(received.Buffer);
                if (envelope is null || envelope.Protocol != ProtocolId || envelope.From == _deviceId) continue;
                lock (_sync) ProcessEnvelope(envelope, received.RemoteEndPoint.Address);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex) { Status = $"Peer receive error: {ex.Message}"; }
        }
    }

    private async Task SendLoopAsync(CancellationToken cancellationToken)
    {
        var broadcast = new IPEndPoint(IPAddress.Broadcast, PeerPort);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                Send(broadcast.Address, new PeerEnvelope(ProtocolId, "hello", _deviceId, null, null, null, null, null, null, null));
                lock (_sync)
                {
                    foreach (PeerState peer in _peers.Values.Where(value => value.IsTrusted && value.SharedKey is not null && DateTimeOffset.Now - value.LastSeen < TimeSpan.FromSeconds(6)).ToArray())
                    {
                        SendEncryptedTelemetry(peer);
                    }
                }
                Status = $"Peer discovery active on UDP {PeerPort} · no diagnostics sent before pairing";
            }
            catch (Exception ex) { Status = $"Peer send error: {ex.Message}"; }

            try { await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken); }
            catch (OperationCanceledException) { break; }
        }
    }

    private void ProcessEnvelope(PeerEnvelope envelope, IPAddress sourceAddress)
    {
        if (envelope.Type == "hello")
        {
            PeerState peer = GetOrCreate(envelope.From, sourceAddress);
            peer.Address = sourceAddress;
            peer.LastSeen = DateTimeOffset.Now;
            if (peer.IsTrusted && peer.RemotePublicKey is not null && peer.SharedKey is null)
                peer.SharedKey = DeriveSharedKey(peer.RemotePublicKey);
            return;
        }

        if (envelope.To != _deviceId) return;
        PeerState state = GetOrCreate(envelope.From, sourceAddress);
        state.Address = sourceAddress;
        state.LastSeen = DateTimeOffset.Now;
        switch (envelope.Type)
        {
            case "pair-request":
                HandlePairRequest(state, envelope);
                break;
            case "pair-response":
                HandlePairResponse(state, envelope);
                break;
            case "confirm":
                HandleConfirm(state, envelope);
                break;
            case "data":
                HandleData(state, envelope);
                break;
            case "probe":
                HandleProbe(state, envelope, reply: false);
                break;
            case "probe-reply":
                HandleProbe(state, envelope, reply: true);
                break;
            case "stream-test-request":
                HandleCoordinatedStreamRequest(state, envelope);
                break;
            case "stream-test-result":
                HandleCoordinatedStreamResult(state, envelope);
                break;
        }
    }

    private void HandlePairRequest(PeerState peer, PeerEnvelope envelope)
    {
        byte[] remotePublic = DecodeRequired(envelope.PublicKey, "pairing public key");
        byte[] remoteNonce = DecodeRequired(envelope.Nonce, "pairing nonce");
        peer.RemotePublicKey = remotePublic;
        peer.RemoteNonce = remoteNonce;
        peer.LocalNonce = RandomNumberGenerator.GetBytes(32);
        peer.SharedKey = DeriveSharedKey(remotePublic);
        peer.Pin = CreatePin(peer.SharedKey, remoteNonce, peer.LocalNonce);
        peer.PairingStarted = true;
        Send(peer.Address, new PeerEnvelope(
            ProtocolId, "pair-response", _deviceId, peer.DeviceId,
            Convert.ToBase64String(_publicKey), Convert.ToBase64String(peer.LocalNonce),
            Convert.ToBase64String(remoteNonce), null, null, null));
    }

    private void HandlePairResponse(PeerState peer, PeerEnvelope envelope)
    {
        byte[] echoedNonce = DecodeRequired(envelope.Proof, "pairing response");
        if (peer.LocalNonce is null || !CryptographicOperations.FixedTimeEquals(echoedNonce, peer.LocalNonce)) return;
        peer.RemotePublicKey = DecodeRequired(envelope.PublicKey, "pairing public key");
        peer.RemoteNonce = DecodeRequired(envelope.Nonce, "pairing nonce");
        peer.SharedKey = DeriveSharedKey(peer.RemotePublicKey);
        peer.Pin = CreatePin(peer.SharedKey, peer.LocalNonce, peer.RemoteNonce);
    }

    private void HandleConfirm(PeerState peer, PeerEnvelope envelope)
    {
        if (peer.SharedKey is null || peer.LocalNonce is null || peer.RemoteNonce is null) return;
        byte[] receivedProof = DecodeRequired(envelope.Proof, "confirmation proof");
        byte[] expectedA = CreateProof(peer.SharedKey, peer.LocalNonce, peer.RemoteNonce);
        byte[] expectedB = CreateProof(peer.SharedKey, peer.RemoteNonce, peer.LocalNonce);
        if (!CryptographicOperations.FixedTimeEquals(receivedProof, expectedA) &&
            !CryptographicOperations.FixedTimeEquals(receivedProof, expectedB)) return;
        peer.RemoteConfirmed = true;
        CompletePairingIfReady(peer);
    }

    private void CompletePairingIfReady(PeerState peer)
    {
        if (!peer.LocalConfirmed || !peer.RemoteConfirmed || peer.RemotePublicKey is null) return;
        peer.IsTrusted = true;
        peer.Pin = string.Empty;
        SaveTrustedPeers();
        SendEncryptedTelemetry(peer);
    }

    private void SendEncryptedTelemetry(PeerState peer)
    {
        if (peer.SharedKey is null) return;
        PeerTelemetry telemetry = _localTelemetry with { SentAtUtc = DateTimeOffset.UtcNow };
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(telemetry);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] cipher = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        using var aes = new AesGcm(peer.SharedKey, 16);
        aes.Encrypt(nonce, plaintext, cipher, tag, Encoding.UTF8.GetBytes(ProtocolId));
        Send(peer.Address, new PeerEnvelope(
            ProtocolId, "data", _deviceId, peer.DeviceId,
            null, Convert.ToBase64String(nonce), null,
            Convert.ToBase64String(cipher), Convert.ToBase64String(tag), null));
    }

    private void HandleData(PeerState peer, PeerEnvelope envelope)
    {
        if (!peer.IsTrusted || peer.SharedKey is null) return;
        try
        {
            byte[] nonce = DecodeRequired(envelope.Nonce, "data nonce");
            byte[] cipher = DecodeRequired(envelope.Ciphertext, "encrypted data");
            byte[] tag = DecodeRequired(envelope.Tag, "authentication tag");
            byte[] plaintext = new byte[cipher.Length];
            using var aes = new AesGcm(peer.SharedKey, 16);
            aes.Decrypt(nonce, cipher, tag, plaintext, Encoding.UTF8.GetBytes(ProtocolId));
            peer.Telemetry = JsonSerializer.Deserialize<PeerTelemetry>(plaintext);
            peer.LastSeen = DateTimeOffset.Now;
        }
        catch (CryptographicException) { }
        catch (JsonException) { }
    }

    private PeerView ToView(PeerState peer, IReadOnlyList<VbanStream> localStreams, IReadOnlyList<ObservedVbanPacket> localPackets)
    {
        PeerTelemetry? telemetry = peer.Telemetry;
        int incoming = telemetry?.Streams.Count(stream => !stream.IsOutbound) ?? 0;
        int outgoing = telemetry?.Streams.Count(stream => stream.IsOutbound) ?? 0;
        int incomingActive = telemetry?.Streams.Count(stream => !stream.IsOutbound && stream.PacketObserved) ?? 0;
        int outgoingActive = telemetry?.Streams.Count(stream => stream.IsOutbound && stream.PacketObserved) ?? 0;
        string summary = telemetry is null
            ? "No diagnostic data exchanged"
            : $"{incomingActive}/{incoming} IN active · {outgoingActive}/{outgoing} OUT active · " +
              string.Join(" · ", telemetry.Streams.Take(6).Select(stream =>
                  $"{VbanStream.ShowWhitespace(stream.Name)} {(stream.IsOutbound ? "OUT" : "IN")} {stream.PortEvidence}"));
        string comparison = telemetry is null ? "Pair and confirm on both PCs to begin comparison." : Compare(telemetry, localStreams, localPackets);
        string state = peer.IsTrusted ? "PAIRED" : !string.IsNullOrEmpty(peer.Pin) ? "VERIFY CODE" : peer.PairingStarted ? "PAIRING" : "DISCOVERED";
        return new PeerView(
            peer.DeviceId,
            telemetry?.MachineName ?? $"VBAN TestingTool at {peer.Address}",
            peer.Address.ToString(),
            state,
            peer.Pin,
            summary,
            comparison,
            peer.TestResult,
            peer.LastSeen);
    }

    private static string Compare(PeerTelemetry remote, IReadOnlyList<VbanStream> localStreams, IReadOnlyList<ObservedVbanPacket> localPackets)
    {
        string[] localIps = GetLocalIpv4Addresses();
        PeerStreamState[] sentHere = remote.Streams
            .Where(stream => stream.IsOutbound && localIps.Contains(stream.IpAddress, StringComparer.OrdinalIgnoreCase))
            .ToArray();
        int receivedHere = sentHere.Count(remoteStream => localPackets.Any(packet =>
            !packet.IsOutbound && packet.DestinationPort == remoteStream.Port &&
            string.Equals(packet.StreamName, remoteStream.Name, StringComparison.Ordinal)));
        VbanStream[] sentThere = localStreams
            .Where(stream => stream.IsEnabled && stream.Direction == VbanDirection.Outgoing &&
                remote.LocalIpAddresses.Contains(stream.IpAddress, StringComparer.OrdinalIgnoreCase))
            .ToArray();
        int receivedThere = sentThere.Count(localStream => remote.Streams.Any(remoteStream =>
            !remoteStream.IsOutbound && remoteStream.PacketObserved && remoteStream.Port == localStream.Port &&
            string.Equals(remoteStream.Name, localStream.Name, StringComparison.Ordinal)));
        if (sentHere.Length == 0 && sentThere.Length == 0) return "Peer is online; no streams routed between these two PCs were found.";
        string remotePorts = string.Join(", ", sentHere.Select(stream =>
            $"{VbanStream.ShowWhitespace(stream.Name)} {stream.PortEvidence}"));
        string localPorts = string.Join(", ", sentThere.Select(stream =>
        {
            ObservedVbanPacket? packet = localPackets.FirstOrDefault(value =>
                value.IsOutbound && value.DestinationPort == stream.Port &&
                string.Equals(value.StreamName, stream.Name, StringComparison.Ordinal));
            return $"{VbanStream.ShowWhitespace(stream.Name)} {(packet is null ? $"configured {stream.Port}" : $"{packet.SourcePort} → {packet.DestinationPort}")}";
        }));
        return $"Remote → here confirmed: {receivedHere}/{sentHere.Length} [{remotePorts}]. Here → remote confirmed: {receivedThere}/{sentThere.Length} [{localPorts}].";
    }

    private PeerState GetOrCreate(string deviceId, IPAddress address)
    {
        if (_peers.TryGetValue(deviceId, out PeerState? existing)) return existing;
        var created = new PeerState(deviceId, address) { LastSeen = DateTimeOffset.Now };
        _peers[deviceId] = created;
        return created;
    }

    private byte[] DeriveSharedKey(byte[] remotePublicKey)
    {
        using CngKey remote = CngKey.Import(remotePublicKey, CngKeyBlobFormat.EccPublicBlob);
        byte[] material = _identity.DeriveKeyMaterial(remote);
        return HMACSHA256.HashData(material, Encoding.UTF8.GetBytes(ProtocolId));
    }

    private static string CreatePin(byte[] sharedKey, byte[] firstNonce, byte[] secondNonce)
    {
        byte[] ordered = CompareBytes(firstNonce, secondNonce) <= 0
            ? firstNonce.Concat(secondNonce).ToArray()
            : secondNonce.Concat(firstNonce).ToArray();
        byte[] hash = HMACSHA256.HashData(sharedKey, ordered);
        uint value = BitConverter.ToUInt32(hash, 0) % 1_000_000;
        return value.ToString("D6");
    }

    private static byte[] CreateProof(byte[] sharedKey, byte[] firstNonce, byte[] secondNonce) =>
        HMACSHA256.HashData(sharedKey, Encoding.UTF8.GetBytes("CONFIRM").Concat(firstNonce).Concat(secondNonce).ToArray());

    private static int CompareBytes(byte[] left, byte[] right)
    {
        for (int index = 0; index < Math.Min(left.Length, right.Length); index++)
        {
            int comparison = left[index].CompareTo(right[index]);
            if (comparison != 0) return comparison;
        }
        return left.Length.CompareTo(right.Length);
    }

    private void Send(IPAddress address, PeerEnvelope envelope)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(envelope);
        _udp.Send(bytes, bytes.Length, new IPEndPoint(address, PeerPort));
    }

    private static byte[] DecodeRequired(string? value, string label) =>
        string.IsNullOrWhiteSpace(value) ? throw new InvalidDataException($"Missing {label}.") : Convert.FromBase64String(value);

    private static ECDiffieHellmanCng OpenIdentity()
    {
        CngProvider provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        CngKey key = CngKey.Exists(KeyName, provider)
            ? CngKey.Open(KeyName, provider)
            : CngKey.Create(CngAlgorithm.ECDiffieHellmanP256, KeyName, new CngKeyCreationParameters
            {
                Provider = provider,
                KeyUsage = CngKeyUsages.KeyAgreement,
                ExportPolicy = CngExportPolicies.None
            });
        return new ECDiffieHellmanCng(key) { HashAlgorithm = CngAlgorithm.Sha256 };
    }

    private void LoadTrustedPeers()
    {
        try
        {
            if (!File.Exists(_trustPath)) return;
            TrustedPeer[] trusted = JsonSerializer.Deserialize<TrustedPeer[]>(File.ReadAllText(_trustPath)) ?? [];
            foreach (TrustedPeer item in trusted)
            {
                if (!IPAddress.TryParse(item.LastIpAddress, out IPAddress? address)) continue;
                byte[] publicKey = Convert.FromBase64String(item.PublicKey);
                _peers[item.DeviceId] = new PeerState(item.DeviceId, address)
                {
                    IsTrusted = true,
                    RemotePublicKey = publicKey,
                    SharedKey = DeriveSharedKey(publicKey),
                    LastSeen = DateTimeOffset.MinValue
                };
            }
        }
        catch { }
    }

    private void SaveTrustedPeers()
    {
        TrustedPeer[] trusted = _peers.Values
            .Where(peer => peer.IsTrusted && peer.RemotePublicKey is not null)
            .Select(peer => new TrustedPeer(peer.DeviceId, Convert.ToBase64String(peer.RemotePublicKey!), peer.Address.ToString()))
            .ToArray();
        File.WriteAllText(_trustPath, JsonSerializer.Serialize(trusted, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string[] GetLocalIpv4Addresses()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(network => network.OperationalStatus == OperationalStatus.Up && network.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(network => network.GetIPProperties().UnicastAddresses)
                .Where(address => address.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(address => address.Address.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
        catch { return []; }
    }

    public void Dispose()
    {
        _cancellation.Cancel();
        _udp.Dispose();
        _identity.Dispose();
        _cancellation.Dispose();
    }

    private sealed record PeerEnvelope(
        string Protocol,
        string Type,
        string From,
        string? To,
        string? PublicKey,
        string? Nonce,
        string? Proof,
        string? Ciphertext,
        string? Tag,
        string? Reserved);

    private sealed class PeerState(string deviceId, IPAddress address)
    {
        public string DeviceId { get; } = deviceId;
        public IPAddress Address { get; set; } = address;
        public byte[]? RemotePublicKey { get; set; }
        public byte[]? LocalNonce { get; set; }
        public byte[]? RemoteNonce { get; set; }
        public byte[]? SharedKey { get; set; }
        public string Pin { get; set; } = string.Empty;
        public bool PairingStarted { get; set; }
        public bool LocalConfirmed { get; set; }
        public bool RemoteConfirmed { get; set; }
        public bool IsTrusted { get; set; }
        public PeerTelemetry? Telemetry { get; set; }
        public string TestId { get; set; } = string.Empty;
        public bool TestRunning { get; set; }
        public int ProbesSent { get; set; }
        public int ProbesReceived { get; set; }
        public Dictionary<int, long> OutstandingProbes { get; } = [];
        public List<double> RoundTripsMs { get; } = [];
        public string TestResult { get; set; } = "Not tested";
        public DateTimeOffset LastSeen { get; set; }
    }

    private sealed record TrustedPeer(string DeviceId, string PublicKey, string LastIpAddress);
}

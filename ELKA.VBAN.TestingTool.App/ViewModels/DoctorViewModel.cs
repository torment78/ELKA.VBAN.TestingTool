using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;

using ELKA.VBAN.TestingTool.App.Models;
using ELKA.VBAN.TestingTool.App.Services;

namespace ELKA.VBAN.TestingTool.App.ViewModels;

public sealed class DoctorViewModel : INotifyPropertyChanged, IDisposable
{
    private static readonly TimeSpan ActivePacketLifetime = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan DeviceLifetime = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DeviceEvidenceLifetime = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan NetworkRefreshInterval = TimeSpan.FromSeconds(30);

    private readonly IVoicemeeterRemote _voicemeeter = new VoicemeeterRemote();
    private readonly VbanPacketCapture _capture = new();
    private readonly WindowsNetworkInspector _networkInspector = new();
    private readonly VbanDeviceDiscoveryService _deviceDiscovery = new();
    private readonly SecurePeerService _peerService = new();
    private readonly VbanStreamDiagnosticService _streamDiagnostics;
    private readonly Dictionary<string, VbanDeviceIdentity> _knownDevices = new(StringComparer.Ordinal);
    private DateTimeOffset _lastNetworkRefresh = DateTimeOffset.MinValue;
    private DateTimeOffset _lastDeviceScan = DateTimeOffset.MinValue;
    private bool _isVbanEnabled;
    private string _voiceMeeterStatus = "Starting…";
    private string _captureStatus = "Starting…";
    private int _problemCount;
    private int _incomingPacketCount;
    private int _outgoingPacketCount;

    public ObservableCollection<VbanStream> IncomingStreams { get; } = [];
    public ObservableCollection<VbanStream> OutgoingStreams { get; } = [];
    public ObservableCollection<ObservedVbanPacket> IncomingPackets { get; } = [];
    public ObservableCollection<ObservedVbanPacket> OutgoingPackets { get; } = [];
    public ObservableCollection<ObservedVbanPacket> ObservedPackets { get; } = [];
    public ObservableCollection<DiagnosticIssue> Issues { get; } = [];
    public ObservableCollection<VbanDeviceIdentity> Devices { get; } = [];
    public ObservableCollection<NetworkPortCheck> NetworkChecks { get; } = [];
    public ObservableCollection<VbanApplicationCheck> VbanApplications { get; } = [];
    public ObservableCollection<PeerView> Peers { get; } = [];

    public string VoiceMeeterStatus { get => _voiceMeeterStatus; private set => Set(ref _voiceMeeterStatus, value); }
    public string CaptureStatus { get => _captureStatus; private set => Set(ref _captureStatus, value); }
    public string VbanStatus => _isVbanEnabled ? "VBAN enabled" : "VBAN disabled";
    public string VbanStatusColor => _isVbanEnabled ? "#34D399" : "#F87171";
    public string CaptureActionText => _capture.IsRunning ? "VBAN MONITOR ACTIVE" : "START VBAN MONITOR";
    public bool IsAdministrator => _capture.IsAdministrator;
    public int ProblemCount { get => _problemCount; private set => Set(ref _problemCount, value); }
    public int IncomingPacketCount { get => _incomingPacketCount; private set => Set(ref _incomingPacketCount, value); }
    public int OutgoingPacketCount { get => _outgoingPacketCount; private set => Set(ref _outgoingPacketCount, value); }
    public string PeerStatus => _peerService.Status;
    public string DeviceDiscoveryStatus => _deviceDiscovery.Status;

    public event PropertyChangedEventHandler? PropertyChanged;

    public DoctorViewModel()
    {
        _streamDiagnostics = new VbanStreamDiagnosticService(_capture, _networkInspector, _peerService);
        _capture.Start();
        Refresh(false);
    }

    public void Refresh(bool reconnect)
    {
        if (reconnect)
        {
            _voicemeeter.Reconnect();
        }

        IReadOnlyList<VbanStream> streams = _voicemeeter.ReadStreams();
        VbanStream[] incomingStreams = streams
            .Where(stream => stream.Direction == VbanDirection.Incoming)
            .OrderBy(stream => stream.Index)
            .ToArray();
        VbanStream[] outgoingStreams = streams
            .Where(stream => stream.Direction == VbanDirection.Outgoing)
            .OrderBy(stream => stream.Index)
            .ToArray();
        ReplaceWhenChanged(IncomingStreams, incomingStreams);
        ReplaceWhenChanged(OutgoingStreams, outgoingStreams);

        DateTimeOffset now = DateTimeOffset.Now;
        ObservedVbanPacket[] packets = _capture.Snapshot()
            .Where(packet => now - packet.LastSeen <= ActivePacketLifetime)
            .OrderBy(packet => packet.StreamName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.ProtocolLabel, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.IsOutbound)
            .ThenBy(packet => packet.SourceIp, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.DestinationIp, StringComparer.OrdinalIgnoreCase)
            .ThenBy(packet => packet.DestinationPort)
            .ToArray();
        ObservedVbanPacket[] incoming = packets.Where(packet => !packet.IsOutbound).ToArray();
        ObservedVbanPacket[] outgoing = packets.Where(packet => packet.IsOutbound).ToArray();
        SynchronizePackets(IncomingPackets, incoming);
        SynchronizePackets(OutgoingPackets, outgoing);
        SynchronizePackets(ObservedPackets, packets);
        IncomingPacketCount = incoming.Length;
        OutgoingPacketCount = outgoing.Length;

        foreach (VbanDeviceIdentity identity in packets
            .Select(packet => packet.DeviceIdentity)
            .Where(identity => identity is not null)
            .Cast<VbanDeviceIdentity>())
        {
            foreach (string evidenceKey in _knownDevices
                .Where(entry => !entry.Value.IdentityReported &&
                    string.Equals(entry.Value.SourceIp, identity.SourceIp, StringComparison.OrdinalIgnoreCase))
                .Select(entry => entry.Key)
                .ToArray())
            {
                _knownDevices.Remove(evidenceKey);
            }
            _knownDevices[identity.Key] = identity;
        }

        foreach (VbanDeviceIdentity evidence in BuildDeviceEvidence(streams, packets, now))
        {
            bool identityAlreadyReported = _knownDevices.Values.Any(device =>
                device.IdentityReported &&
                string.Equals(device.SourceIp, evidence.SourceIp, StringComparison.OrdinalIgnoreCase));
            if (!identityAlreadyReported) _knownDevices[evidence.Key] = evidence;
        }

        foreach (string staleKey in _knownDevices
            .Where(entry => now - entry.Value.LastSeen > (entry.Value.IdentityReported ? DeviceLifetime : DeviceEvidenceLifetime))
            .Select(entry => entry.Key)
            .ToArray())
        {
            _knownDevices.Remove(staleKey);
        }
        VbanDeviceIdentity[] devices = _knownDevices.Values
            .OrderBy(device => device.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(device => device.SourceIp, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        ReplaceWhenChanged(Devices, devices);

        // Discovery sends standard VBAN service queries. Run it once at startup,
        // on an explicit stream scan, or when the user requests a device rescan;
        // continuous probes only create unnecessary network chatter.
        if (reconnect || _lastDeviceScan == DateTimeOffset.MinValue)
        {
            _deviceDiscovery.Scan(streams, packets);
            _lastDeviceScan = now;
        }

        if (reconnect || now - _lastNetworkRefresh >= NetworkRefreshInterval)
        {
            NetworkPortCheck[] networkChecks = _networkInspector.Inspect(streams, packets).ToArray();
            ReplaceWhenChanged(NetworkChecks, networkChecks);
            ReplaceWhenChanged(VbanApplications, _networkInspector.InspectApplications());
            _lastNetworkRefresh = now;
        }

        _peerService.UpdateLocal(streams, packets, _capture.IsRunning);
        PeerView[] peers = _peerService.Snapshot(streams, packets).ToArray();
        ReplaceWhenChanged(Peers, peers);
        OnPropertyChanged(nameof(PeerStatus));
        OnPropertyChanged(nameof(DeviceDiscoveryStatus));

        _isVbanEnabled = _voicemeeter.IsVbanEnabled;
        VoiceMeeterStatus = _voicemeeter.Status;
        CaptureStatus = _capture.Status;

        DiagnosticIssue[] issues = DiagnosticEngine.Analyze(
                _voicemeeter.IsConnected, _isVbanEnabled, streams, packets, _capture.IsRunning, _capture.Status)
            .OrderByDescending(issue => issue.Severity)
            .ThenBy(issue => issue.ParameterName ?? issue.Title, StringComparer.OrdinalIgnoreCase)
            .ThenBy(issue => issue.Title, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        ReplaceWhenChanged(Issues, issues);
        ProblemCount = issues.Count(issue => issue.Severity is IssueSeverity.Error or IssueSeverity.Warning);
        OnPropertyChanged(nameof(VbanStatus));
        OnPropertyChanged(nameof(VbanStatusColor));
        OnPropertyChanged(nameof(CaptureActionText));
    }

    public void StartCapture() { _capture.Start(); Refresh(false); }

    public Task<StreamDiagnosticOutcome> DiagnoseStreamAsync(
        VbanStream stream,
        IProgress<StreamDiagnosticStage>? progress,
        CancellationToken cancellationToken) =>
        _streamDiagnostics.RunAsync(stream, progress, cancellationToken);

    public void ApplyFix(DiagnosticIssue issue)
    {
        if (!issue.CanFix || issue.ParameterName is null) return;
        if (issue.SuggestedString is not null) _voicemeeter.SetString(issue.ParameterName, issue.SuggestedString);
        else if (issue.SuggestedNumber.HasValue) _voicemeeter.SetFloat(issue.ParameterName, issue.SuggestedNumber.Value);
        Refresh(false);
    }

    public void RequestDeviceDiscovery()
    {
        _knownDevices.Clear();
        _lastDeviceScan = DateTimeOffset.MinValue;
        Refresh(false);
        OnPropertyChanged(nameof(DeviceDiscoveryStatus));
    }
    public void StartPeerPairing(PeerView peer) => _peerService.StartPairing(peer.DeviceId);

    public void ConfirmPeerPairing(PeerView peer) => _peerService.ConfirmPairing(peer.DeviceId);

    public void StartPeerDiagnostic(PeerView peer) => _peerService.StartDiagnosticTest(peer.DeviceId);

    public void OpenPeerFirewall()
    {
        _networkInspector.AddPeerApplicationRules();
        OnPropertyChanged(nameof(PeerStatus));
        OnPropertyChanged(nameof(DeviceDiscoveryStatus));
    }

    public void AddFirewallAllowRule(NetworkPortCheck check)
    {
        _networkInspector.AddBidirectionalPortRules(check);
        _lastNetworkRefresh = DateTimeOffset.MinValue;
        Refresh(false);
    }

    public void AddApplicationFirewallRules(VbanApplicationCheck application)
    {
        _networkInspector.AddApplicationBidirectionalRules(application);
        _lastNetworkRefresh = DateTimeOffset.MinValue;
        Refresh(false);
    }

    public void AddManualFirewallPort(int port, string remoteAddress)
    {
        _networkInspector.AddManualBidirectionalPortRules(port, remoteAddress);
        _lastNetworkRefresh = DateTimeOffset.MinValue;
        Refresh(false);
    }
    public void SaveStream(VbanStream original, bool enabled, string name, string ipAddress, int port)
    {
        _voicemeeter.SetString(original.ParameterPrefix + ".name", name);
        _voicemeeter.SetString(original.ParameterPrefix + ".ip", ipAddress);
        _voicemeeter.SetFloat(original.ParameterPrefix + ".on", enabled ? 1 : 0);
        _voicemeeter.SetFloat(original.ParameterPrefix + ".port", port);
        Refresh(false);
    }

    private static IReadOnlyList<VbanDeviceIdentity> BuildDeviceEvidence(
        IReadOnlyList<VbanStream> streams,
        IReadOnlyList<ObservedVbanPacket> packets,
        DateTimeOffset now)
    {
        var evidence = new Dictionary<string, DeviceEvidence>(StringComparer.OrdinalIgnoreCase);

        DeviceEvidence Get(string address)
        {
            if (!evidence.TryGetValue(address, out DeviceEvidence? value))
            {
                value = new DeviceEvidence(address);
                evidence[address] = value;
            }
            return value;
        }


        foreach (ObservedVbanPacket packet in packets)
        {
            string remoteIp = packet.IsOutbound ? packet.DestinationIp : packet.SourceIp;
            if (!IPAddress.TryParse(remoteIp, out _)) continue;
            DeviceEvidence value = Get(remoteIp);
            value.Streams.Add($"{packet.DirectionLabel} {packet.VisibleName} ({packet.ProtocolLabel})");
            value.Ports.Add($"{packet.DirectionLabel} {packet.SourceIp}:{packet.SourcePort} → {packet.DestinationIp}:{packet.DestinationPort}");
            value.Sources.Add("Observed traffic");
            if (packet.LastSeen > value.LastSeen) value.LastSeen = packet.LastSeen;
        }

        return evidence.Values.Select(value => new VbanDeviceIdentity(
            value.Address,
            "IPv4",
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            "VBAN endpoint",
            string.Join(" · ", value.Sources.OrderBy(source => source)),
            0, 0, 0,
            string.Empty,
            0,
            value.LastSeen == DateTimeOffset.MinValue ? now : value.LastSeen,
            string.Join(" · ", value.Streams.OrderBy(stream => stream, StringComparer.OrdinalIgnoreCase)),
            string.Join(" · ", value.Ports.OrderBy(port => port, StringComparer.OrdinalIgnoreCase)),
            false)).ToArray();
    }

    private sealed class DeviceEvidence(string address)
    {
        public string Address { get; } = address;
        public HashSet<string> Streams { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Ports { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Sources { get; } = new(StringComparer.Ordinal);
        public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.MinValue;
    }
    private static void ReplaceWhenChanged<T>(ObservableCollection<T> collection, IReadOnlyList<T> values)
    {
        if (collection.SequenceEqual(values)) return;
        collection.Clear();
        foreach (T value in values) collection.Add(value);
    }

    private static void SynchronizePackets(
        ObservableCollection<ObservedVbanPacket> collection,
        IReadOnlyList<ObservedVbanPacket> desired)
    {
        var desiredKeys = desired.Select(packet => packet.Key).ToHashSet(StringComparer.Ordinal);
        for (int index = collection.Count - 1; index >= 0; index--)
        {
            if (!desiredKeys.Contains(collection[index].Key)) collection.RemoveAt(index);
        }

        for (int desiredIndex = 0; desiredIndex < desired.Count; desiredIndex++)
        {
            ObservedVbanPacket latest = desired[desiredIndex];
            int currentIndex = IndexOfKey(collection, latest.Key);
            if (currentIndex < 0)
            {
                collection.Insert(desiredIndex, latest);
                continue;
            }

            ObservedVbanPacket current = collection[currentIndex];
            current.LastSeen = latest.LastSeen;
            current.PacketCount = latest.PacketCount;
            current.FrameCounter = latest.FrameCounter;
            current.PayloadBytes = latest.PayloadBytes;
            if (latest.DeviceIdentity is not null) current.DeviceIdentity = latest.DeviceIdentity;
            if (currentIndex != desiredIndex) collection.Move(currentIndex, desiredIndex);
        }
    }

    private static int IndexOfKey(ObservableCollection<ObservedVbanPacket> collection, string key)
    {
        for (int index = 0; index < collection.Count; index++)
        {
            if (string.Equals(collection[index].Key, key, StringComparison.Ordinal)) return index;
        }

        return -1;
    }

    private void Set<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        OnPropertyChanged(propertyName);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    public void Dispose() { _deviceDiscovery.Dispose(); _peerService.Dispose(); _capture.Dispose(); _voicemeeter.Dispose(); }
}

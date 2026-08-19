using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

using ELKA.VBAN.TestingTool.App.Models;
using ELKA.VBAN.TestingTool.App.Services;
using ELKA.VBAN.TestingTool.App.ViewModels;

namespace ELKA.VBAN.TestingTool.App;

public partial class DoctorWindow : Window
{
    private readonly DoctorViewModel _viewModel = new();
    private readonly DispatcherTimer _refreshTimer;
    private readonly string _layoutPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ELKA", "VBAN TestingTool", "window-layout.json");

    public DoctorWindow()
    {
        InitializeComponent();
        DataContext = _viewModel;
        RestoreWindowLayout();
        ShowDiagnosisMode();
        _refreshTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Background, RefreshTimer_Tick, Dispatcher);
        Closed += Window_Closed;
    }

    private void DiagnosisMode_Click(object sender, RoutedEventArgs e) => ShowDiagnosisMode();
    private void DevicesMode_Click(object sender, RoutedEventArgs e) => ShowSingleMode(DevicesTab, DevicesModeButton);
    private void NetworkMode_Click(object sender, RoutedEventArgs e) => ShowSingleMode(NetworkTab, NetworkModeButton);
    private void PeersMode_Click(object sender, RoutedEventArgs e) => ShowSingleMode(PeersTab, PeersModeButton);

    private void ShowDiagnosisMode()
    {
        RestoreTabHeaders();
        DiagnosisTab.Visibility = Visibility.Visible;
        VbanInTab.Visibility = Visibility.Visible;
        VbanOutTab.Visibility = Visibility.Visible;
        VoicemeeterInTab.Visibility = Visibility.Visible;
        VoicemeeterOutTab.Visibility = Visibility.Visible;
        AllTrafficTab.Visibility = Visibility.Visible;
        DevicesTab.Visibility = Visibility.Collapsed;
        NetworkTab.Visibility = Visibility.Collapsed;
        PeersTab.Visibility = Visibility.Collapsed;
        StatusCards.Visibility = Visibility.Visible;
        MainTabControl.SelectedItem = DiagnosisTab;
        SetActiveModeButton(DiagnosisModeButton);
    }

    private void ShowSingleMode(TabItem selected, Button activeButton)
    {
        DiagnosisTab.Visibility = Visibility.Collapsed;
        VbanInTab.Visibility = Visibility.Collapsed;
        VbanOutTab.Visibility = Visibility.Collapsed;
        VoicemeeterInTab.Visibility = Visibility.Collapsed;
        VoicemeeterOutTab.Visibility = Visibility.Collapsed;
        AllTrafficTab.Visibility = Visibility.Collapsed;
        DevicesTab.Visibility = selected == DevicesTab ? Visibility.Visible : Visibility.Collapsed;
        NetworkTab.Visibility = selected == NetworkTab ? Visibility.Visible : Visibility.Collapsed;
        PeersTab.Visibility = selected == PeersTab ? Visibility.Visible : Visibility.Collapsed;
        selected.Header = null;
        selected.Padding = new Thickness(0);
        selected.Margin = new Thickness(0);
        StatusCards.Visibility = Visibility.Collapsed;
        MainTabControl.SelectedItem = selected;
        SetActiveModeButton(activeButton);
    }

    private void RestoreTabHeaders()
    {
        foreach (TabItem tab in new[] { DiagnosisTab, VbanInTab, VbanOutTab, DevicesTab, NetworkTab, PeersTab, VoicemeeterInTab, VoicemeeterOutTab, AllTrafficTab })
        {
            tab.ClearValue(PaddingProperty);
            tab.ClearValue(MarginProperty);
        }
        DiagnosisTab.Header = "DIAGNOSIS";
        VbanInTab.Header = "VBAN IN";
        VbanOutTab.Header = "VBAN OUT";
        DevicesTab.Header = "DEVICES";
        NetworkTab.Header = "NETWORK";
        PeersTab.Header = "PEERS";
        VoicemeeterInTab.Header = "VOICEMEETER IN";
        VoicemeeterOutTab.Header = "VOICEMEETER OUT";
        AllTrafficTab.Header = "ALL TRAFFIC";
    }

    private void SetActiveModeButton(Button active)
    {
        Style secondary = (Style)FindResource("SecondaryButton");
        Style primary = (Style)FindResource("PrimaryButton");
        DiagnosisModeButton.Style = secondary;
        DevicesModeButton.Style = secondary;
        NetworkModeButton.Style = secondary;
        PeersModeButton.Style = secondary;
        active.Style = primary;
    }
    private void RefreshTimer_Tick(object? sender, EventArgs e) => _viewModel.Refresh(reconnect: false);

    private void Scan_Click(object sender, RoutedEventArgs e) => _viewModel.Refresh(reconnect: true);

    private void DeviceRescan_Click(object sender, RoutedEventArgs e) => _viewModel.RequestDeviceDiscovery();
    private void Capture_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsAdministrator)
        {
            _viewModel.StartCapture();
            return;
        }

        try
        {
            string? executable = Environment.ProcessPath;
            if (executable is null)
            {
                throw new InvalidOperationException("The application executable path is unavailable.");
            }

            Process.Start(new ProcessStartInfo(executable) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception)
        {
            MessageBox.Show(this, "Administrator permission was cancelled. VoiceMeeter settings remain visible, but packet comparison is unavailable.", "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Fix_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: DiagnosticIssue issue } || !issue.CanFix)
        {
            return;
        }

        string value = issue.SuggestedString ?? issue.SuggestedNumber?.ToString() ?? string.Empty;
        string restartWarning = issue.ParameterName?.EndsWith(".port", StringComparison.OrdinalIgnoreCase) == true
            ? "\n\nChanging an incoming port may briefly restart the VoiceMeeter audio engine."
            : string.Empty;
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Change {issue.ParameterName} to ‘{VbanStream.ShowWhitespace(value)}’?{restartWarning}",
            "Apply VoiceMeeter fix",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            _viewModel.ApplyFix(issue);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "VoiceMeeter rejected the change", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void PeerFirewall_Click(object sender, RoutedEventArgs e)
    {
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Add application-scoped inbound and outbound Windows Firewall rules for ELKA VBAN TestingTool peer discovery on UDP {SecurePeerService.PeerPort}?\n\nThe rules are limited to this executable and the local subnet.",
            "Open secure peer channel",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes) return;
        try
        {
            _viewModel.OpenPeerFirewall();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Peer firewall rules could not be added", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void PeerPair_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: PeerView peer }) return;
        try
        {
            _viewModel.StartPeerPairing(peer);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Pairing could not start", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void PeerTest_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: PeerView peer }) return;
        try
        {
            _viewModel.StartPeerDiagnostic(peer);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Link test could not start", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    private void PeerConfirm_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: PeerView peer } || string.IsNullOrEmpty(peer.VerificationCode)) return;
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Does the other PC show this exact code?\n\n{peer.VerificationCode}\n\nConfirm only when both screens match.",
            "Verify secure peer",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes) return;
        try
        {
            _viewModel.ConfirmPeerPairing(peer);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Pairing confirmation failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ManualPortAllow_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(ManualPortBox.Text, out int port) || port is < 1 or > 65535)
        {
            MessageBox.Show(this, "Enter a UDP port from 1 through 65535.", "Invalid UDP port", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string scope = string.IsNullOrWhiteSpace(ManualScopeBox.Text) ? "LocalSubnet" : ManualScopeBox.Text.Trim();
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Add explicit inbound and outbound Windows Firewall allow rules for UDP {port}, scoped to {scope}?\n\nExisting explicit block rules are not removed.",
            "Allow manual UDP port",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes) return;
        try
        {
            _viewModel.AddManualFirewallPort(port, scope);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Manual firewall rules could not be added", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    private void NetworkAllow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: NetworkPortCheck check }) return;
        string scope = string.IsNullOrWhiteSpace(check.IpAddress) || check.IpAddress is "0.0.0.0" or "*"
            ? "the local subnet"
            : check.IpAddress;
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Add explicit inbound and outbound Windows Firewall allow rules for UDP {check.Port}, scoped to {scope}?\n\nThis does not remove or override an existing explicit block rule.",
            "Allow VBAN port inbound and outbound",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes) return;

        try
        {
            _viewModel.AddFirewallAllowRule(check);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Firewall rule could not be added", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ApplicationAllow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: VbanApplicationCheck application }) return;
        MessageBoxResult confirmation = MessageBox.Show(
            this,
            $"Allow all UDP traffic inbound and outbound for this exact executable?\n\n{application.ExecutablePath}\n\nExisting explicit block rules are not removed.",
            "Allow VBAN application through Windows Firewall",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes) return;
        try
        {
            _viewModel.AddApplicationFirewallRules(application);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Application firewall rules could not be added", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    private void DiagnoseIncoming_Click(object sender, RoutedEventArgs e) => DiagnoseSelected(IncomingGrid);
    private void DiagnoseOutgoing_Click(object sender, RoutedEventArgs e) => DiagnoseSelected(OutgoingGrid);

    private void DiagnoseSelected(DataGrid grid)
    {
        if (grid.SelectedItem is not VbanStream stream)
        {
            MessageBox.Show(this, "Select a VoiceMeeter stream row first.", "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var diagnostic = new StreamDiagnosticWindow(_viewModel, stream) { Owner = this };
        diagnostic.Show();
    }
    private void EditIncoming_Click(object sender, RoutedEventArgs e) => EditSelected(IncomingGrid);
    private void EditOutgoing_Click(object sender, RoutedEventArgs e) => EditSelected(OutgoingGrid);
    private void IncomingGrid_DoubleClick(object sender, MouseButtonEventArgs e) => EditSelected(IncomingGrid);
    private void OutgoingGrid_DoubleClick(object sender, MouseButtonEventArgs e) => EditSelected(OutgoingGrid);

    private void EditSelected(DataGrid grid)
    {
        if (grid.SelectedItem is not VbanStream stream)
        {
            MessageBox.Show(this, "Select a VoiceMeeter stream row first.", "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var editor = new StreamEditorWindow(stream) { Owner = this };
        if (editor.ShowDialog() != true)
        {
            return;
        }

        try
        {
            _viewModel.SaveStream(stream, editor.StreamEnabled, editor.StreamName, editor.IpAddress, editor.Port);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "VoiceMeeter rejected the change", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RestoreWindowLayout()
    {
        try
        {
            if (!File.Exists(_layoutPath)) return;
            WindowLayout? layout = JsonSerializer.Deserialize<WindowLayout>(File.ReadAllText(_layoutPath));
            if (layout is null || layout.Width < MinWidth || layout.Height < MinHeight) return;
            Width = layout.Width;
            Height = layout.Height;
            if (layout.Left >= SystemParameters.VirtualScreenLeft - layout.Width &&
                layout.Left <= SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth &&
                layout.Top >= SystemParameters.VirtualScreenTop - 80 &&
                layout.Top <= SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight)
            {
                WindowStartupLocation = WindowStartupLocation.Manual;
                Left = layout.Left;
                Top = layout.Top;
            }
            if (layout.Maximized) WindowState = WindowState.Maximized;
        }
        catch { }
    }

    private void SaveWindowLayout()
    {
        try
        {
            Rect bounds = WindowState == WindowState.Maximized ? RestoreBounds : new Rect(Left, Top, ActualWidth, ActualHeight);
            Directory.CreateDirectory(Path.GetDirectoryName(_layoutPath)!);
            File.WriteAllText(_layoutPath, JsonSerializer.Serialize(new WindowLayout(
                bounds.Left, bounds.Top, bounds.Width, bounds.Height, WindowState == WindowState.Maximized)));
        }
        catch { }
    }
    private void Window_Closed(object? sender, EventArgs e)
    {
        SaveWindowLayout();
        _refreshTimer.Stop();
        _viewModel.Dispose();
    }

    private sealed record WindowLayout(double Left, double Top, double Width, double Height, bool Maximized);
}

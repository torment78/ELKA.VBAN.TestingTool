using System.Windows;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App;

public partial class StreamEditorWindow : Window
{
    public bool StreamEnabled { get; private set; }
    public string StreamName { get; private set; } = string.Empty;
    public string IpAddress { get; private set; } = string.Empty;
    public int Port { get; private set; }

    public StreamEditorWindow(VbanStream stream)
    {
        InitializeComponent();
        HeadingText.Text = $"Edit {stream.Slot}";
        EnabledBox.IsChecked = stream.IsEnabled;
        NameBox.Text = stream.Name;
        IpBox.Text = stream.IpAddress;
        PortBox.Text = stream.Port.ToString();
        IpLabel.Text = stream.Direction == VbanDirection.Incoming ? "IP FROM" : "IP TO";
    }

    private void NameBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (NamePreview is null) return;
        string visibleName = VbanStream.ShowWhitespace(NameBox.Text);
        NamePreview.Text = string.IsNullOrEmpty(visibleName) ? "(empty)" : visibleName;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(NameBox.Text))
        {
            MessageBox.Show(this, "Enter a stream name.", "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(PortBox.Text, out int port) || port is < 1 or > 65535)
        {
            MessageBox.Show(this, "Enter a UDP port from 1 to 65535.", "VBAN TestingTool", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        StreamEnabled = EnabledBox.IsChecked == true;
        StreamName = NameBox.Text;
        IpAddress = IpBox.Text.Trim();
        Port = port;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}

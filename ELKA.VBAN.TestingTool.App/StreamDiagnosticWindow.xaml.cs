using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;

using ELKA.VBAN.TestingTool.App.Models;
using ELKA.VBAN.TestingTool.App.ViewModels;

namespace ELKA.VBAN.TestingTool.App;

public partial class StreamDiagnosticWindow : Window
{
    private readonly DoctorViewModel _viewModel;
    private readonly VbanStream _stream;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly ObservableCollection<StreamDiagnosticStage> _stages = [];
    private StreamDiagnosticOutcome? _outcome;
    private bool _complete;

    public StreamDiagnosticWindow(DoctorViewModel viewModel, VbanStream stream)
    {
        InitializeComponent();
        _viewModel = viewModel;
        _stream = stream;
        StreamHeading.Text = $"{stream.Slot} · {stream.VisibleName} · {stream.Direction}";
        DestinationHeading.Text = $"{stream.IpAddress}:{stream.Port}";
        StageList.ItemsSource = _stages;
        Loaded += Window_Loaded;
        Closing += Window_Closing;
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        Loaded -= Window_Loaded;
        var progress = new Progress<StreamDiagnosticStage>(UpdateStage);
        try
        {
            _outcome = await _viewModel.DiagnoseStreamAsync(_stream, progress, _cancellation.Token);
            DiagnosisText.Text = _outcome.Diagnosis;
            ProgressText.Text = "Diagnostic complete";
            CopyButton.IsEnabled = true;
            CancelButton.Content = "CLOSE";
            _complete = true;
        }
        catch (OperationCanceledException)
        {
            ProgressText.Text = "Diagnostic cancelled";
            DiagnosisText.Text = "The test was cancelled. No network or VBAN settings were changed.";
            CancelButton.Content = "CLOSE";
            _complete = true;
        }
        catch (Exception ex)
        {
            ProgressText.Text = "Diagnostic stopped safely";
            DiagnosisText.Text = $"The diagnostic could not continue: {ex.Message}";
            CancelButton.Content = "CLOSE";
            _complete = true;
        }
    }

    private void UpdateStage(StreamDiagnosticStage stage)
    {
        int index = IndexOf(stage.Key);
        if (index < 0) _stages.Add(stage);
        else _stages[index] = stage;
        ProgressText.Text = stage.State == StreamDiagnosticState.Running
            ? $"Running: {stage.Name}"
            : $"Completed: {stage.Name}";
    }

    private int IndexOf(string key)
    {
        for (int index = 0; index < _stages.Count; index++)
            if (_stages[index].Key == key) return index;
        return -1;
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (_outcome is null) return;
        Clipboard.SetText(_outcome.Report);
        ProgressText.Text = "Diagnostic report copied to the clipboard";
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (_complete) Close();
        else
        {
            CancelButton.IsEnabled = false;
            ProgressText.Text = "Cancelling…";
            _cancellation.Cancel();
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_complete) _cancellation.Cancel();
        _cancellation.Dispose();
    }
}

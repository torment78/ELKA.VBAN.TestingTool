using System.Windows;

namespace ELKA.VBAN.TestingTool.App;

public partial class App
{
    protected override void OnStartup(StartupEventArgs e)
    {
        StartupUri = new Uri("DoctorWindow.xaml", UriKind.Relative);
        base.OnStartup(e);
    }
}

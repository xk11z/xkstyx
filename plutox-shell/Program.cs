using System.Text;
using PlutoxShell.App;
using PlutoxShell.Core;

namespace PlutoxShell;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        using var mutex = new Mutex(true, "xkstyx.SingleInstance", out var created);
        if (!created)
        {
            return;
        }
        InstallCrashHandlers();
        PortablePaths.EnsureDataDir();
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }

    private static void InstallCrashHandlers()
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => WriteCrash("UI", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => WriteCrash("AppDomain", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            WriteCrash("Task", e.Exception);
            e.SetObserved();
        };
    }

    private static void WriteCrash(string source, Exception? error)
    {
        try
        {
            var dir = PortablePaths.DataDir;
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "crash.log");
            var text = new StringBuilder()
                .AppendLine($"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {source}")
                .AppendLine(error?.ToString() ?? "(unknown)")
                .AppendLine()
                .ToString();
            File.AppendAllText(path, text, new UTF8Encoding(false));
        }
        catch (Exception)
        {
            // 记录失败时忽略
        }
    }
}

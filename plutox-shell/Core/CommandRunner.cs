using System.Diagnostics;
using System.Text;

namespace PlutoxShell.Core;

/// <summary>命令执行 / 终端启动 / 管理员启动。</summary>
public static class CommandRunner
{
    public static string RunCommand(string command, string workingDirectory = "", int timeoutSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            throw new InvalidOperationException("命令不能为空");
        }
        var startInfo = new ProcessStartInfo("cmd.exe")
        {
            Arguments = "/d /s /c \"" + command + "\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException("命令启动失败");
        }
        var outputTask = Task.Run(() => ReadAll(process.StandardOutput.BaseStream));
        var errorTask = Task.Run(() => ReadAll(process.StandardError.BaseStream));

        if (!process.WaitForExit(TimeSpan.FromSeconds(timeoutSeconds)))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // 忽略
            }
            throw new TimeoutException($"命令执行超时（{timeoutSeconds} 秒）");
        }
        process.WaitForExit();

        var stdout = SystemStats.DecodeOutput(outputTask.GetAwaiter().GetResult());
        var stderr = SystemStats.DecodeOutput(errorTask.GetAwaiter().GetResult());
        var text = (stdout + stderr).Trim();
        return text;
    }

    internal static byte[] ReadAll(Stream stream)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private static string ResolveWorkingDirectory(string workingDirectory)
    {
        if (!string.IsNullOrWhiteSpace(workingDirectory) && Directory.Exists(workingDirectory))
        {
            return workingDirectory;
        }
        return PortablePaths.AppBaseDir;
    }

    /// <summary>按 cmd 风格拆分启动参数，支持单双引号（对应 Python 版 split_command_line）。</summary>
    public static List<string> SplitCommandLine(string value)
    {
        var args = new List<string>();
        var current = new StringBuilder();
        var quote = '\0';
        var tokenStarted = false;
        var text = (value ?? "").Trim();
        var index = 0;
        while (index < text.Length)
        {
            var character = text[index];
            if (character == '\\' && index + 1 < text.Length && quote != '\0' && text[index + 1] == quote)
            {
                current.Append(quote);
                tokenStarted = true;
                index += 2;
                continue;
            }
            if (character is '"' or '\'')
            {
                if (quote == '\0')
                {
                    quote = character;
                    tokenStarted = true;
                    index++;
                    continue;
                }
                if (quote == character)
                {
                    quote = '\0';
                    index++;
                    continue;
                }
            }
            if (character is ' ' or '\t' && quote == '\0')
            {
                if (tokenStarted)
                {
                    args.Add(current.ToString());
                    current.Clear();
                    tokenStarted = false;
                }
                index++;
                continue;
            }
            current.Append(character);
            tokenStarted = true;
            index++;
        }
        if (quote != '\0')
        {
            throw new InvalidOperationException("启动参数中的引号未闭合");
        }
        if (tokenStarted)
        {
            args.Add(current.ToString());
        }
        return args;
    }

    private static string QuoteBatchArgument(string value) =>
        "\"" + (value ?? "").Replace("%", "%%").Replace("\"", "\"\"") + "\"";

    /// <summary>拼出可在 cmd 中执行的带引号命令行。</summary>
    public static string BuildBatchCommand(string executable, IEnumerable<string> args) =>
        string.Join(" ", new[] { executable }.Concat(args).Select(QuoteBatchArgument));

    /// <summary>以无窗口方式启动独立进程，输出重定向供调用方读取。</summary>
    public static Process StartDetached(string executable, IEnumerable<string> args, string workingDirectory)
    {
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };
        foreach (var arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }
        var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException("进程启动失败");
        }
        return process;
    }

    /// <summary>判断异常是否为“需要管理员权限”。</summary>
    public static bool IsElevationRequired(Exception error) =>
        error is System.ComponentModel.Win32Exception win32 && win32.NativeErrorCode == 740;

    /// <summary>由 java.exe 路径推断 JDK/JRE 根目录（bin 的上一级）。</summary>
    private static string JavaHomeFromExecutable(string javaPath)
    {
        var dir = Path.GetDirectoryName(javaPath) ?? "";
        if (Path.GetFileName(dir).Equals("bin", StringComparison.OrdinalIgnoreCase))
        {
            return Path.GetDirectoryName(dir) ?? dir;
        }
        return dir;
    }

    public static void RunInTerminal(
        string command, string title = "", string workingDirectory = "",
        string javaPath = "", string pythonPath = "")
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            throw new InvalidOperationException("命令不能为空");
        }
        var builder = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(pythonPath))
        {
            var pythonDir = Path.GetDirectoryName(pythonPath) ?? "";
            builder.Append($"set \"HACKLAUNCHER_PYTHON={pythonPath}\" && ");
            if (pythonDir.Length > 0)
            {
                builder.Append($"set \"PATH={pythonDir};%PATH%\" && ");
            }
        }
        if (!string.IsNullOrWhiteSpace(javaPath))
        {
            // JAVA_HOME 必须是 JDK 根目录，而不是 bin\java.exe
            var javaHome = JavaHomeFromExecutable(javaPath);
            var javaDir = Path.GetDirectoryName(javaPath) ?? "";
            builder.Append($"set \"JAVA_HOME={javaHome}\" && ");
            if (javaDir.Length > 0)
            {
                builder.Append($"set \"PATH={javaDir};%PATH%\" && ");
            }
        }
        builder.Append(command);

        var windowTitle = string.IsNullOrWhiteSpace(title) ? "xkstyx" : title;
        var startInfo = new ProcessStartInfo("cmd.exe")
        {
            Arguments = $"/c start \"{windowTitle}\" cmd.exe /k \"{builder}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };
        Process.Start(startInfo);
    }

    public static void RunAsAdmin(string command, string workingDirectory = "")
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            throw new InvalidOperationException("命令不能为空");
        }
        var startInfo = new ProcessStartInfo("cmd.exe")
        {
            Arguments = "/k " + command,
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };
        Process.Start(startInfo);
    }

    public static void StartApplication(string executable, string arguments = "", string workingDirectory = "")
    {
        if (string.IsNullOrWhiteSpace(executable))
        {
            throw new InvalidOperationException("可执行文件不能为空");
        }
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = true,
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };
        if (!string.IsNullOrWhiteSpace(arguments))
        {
            startInfo.Arguments = arguments;
        }
        Process.Start(startInfo);
    }

    public static void StartApplicationAsAdmin(string executable, string arguments = "", string workingDirectory = "")
    {
        if (string.IsNullOrWhiteSpace(executable))
        {
            throw new InvalidOperationException("可执行文件不能为空");
        }
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = ResolveWorkingDirectory(workingDirectory),
        };
        if (!string.IsNullOrWhiteSpace(arguments))
        {
            startInfo.Arguments = arguments;
        }
        Process.Start(startInfo);
    }

    public static void OpenUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            throw new InvalidOperationException("URL 不能为空");
        }
        var target = url.Trim();
        if (!target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            target = "https://" + target;
        }
        Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
    }

    public static void OpenPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InvalidOperationException("路径不能为空");
        }
        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
    }
}

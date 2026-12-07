using System.Diagnostics;
using System.IO.Compression;
using System.Text.RegularExpressions;

namespace PlutoxShell.Core;

/// <summary>运行时（Java / Python）探测工具。</summary>
public static class Runtimes
{
    private static readonly Regex VersionPattern = new(
        "version\\s+\"(?:1\\.)?(\\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>执行 java -version 并解析主版本号（对应 Python 版 detect_java_major）。</summary>
    public static (int Major, string Text) DetectJavaMajor(string javaPath)
    {
        var startInfo = new ProcessStartInfo(javaPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add("-version");
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Java 进程启动失败");
        var stderrTask = Task.Run(() => CommandRunner.ReadAll(process.StandardError.BaseStream));
        var stdoutTask = Task.Run(() => CommandRunner.ReadAll(process.StandardOutput.BaseStream));
        if (!process.WaitForExit(8000))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // 忽略
            }
            throw new InvalidOperationException("检测 Java 版本超时");
        }
        var text = (SystemStats.DecodeOutput(stderrTask.Result) + SystemStats.DecodeOutput(stdoutTask.Result)).Trim();
        var match = VersionPattern.Match(text);
        if (!match.Success || !int.TryParse(match.Groups[1].Value, out var major))
        {
            throw new InvalidOperationException("无法解析 Java 版本输出");
        }
        var line = text.Split('\n')
            .FirstOrDefault(item => item.Contains("version", StringComparison.OrdinalIgnoreCase))
            ?.Trim();
        return (major, line ?? text);
    }

    /// <summary>读取 JAR 需要的最低 Java 主版本（class file version - 44）。</summary>
    public static int RequiredJavaMajor(string jarPath)
    {
        using var archive = ZipFile.OpenRead(jarPath);
        var classMajor = 0;
        foreach (var entry in archive.Entries)
        {
            var entryName = entry.FullName;
            if (!entryName.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ||
                entryName.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            using var stream = entry.Open();
            var header = new byte[8];
            var read = stream.Read(header, 0, header.Length);
            if (read < header.Length || header[0] != 0xCA || header[1] != 0xFE ||
                header[2] != 0xBA || header[3] != 0xBE)
            {
                continue;
            }
            var version = (header[6] << 8) | header[7];
            if (version > classMajor)
            {
                classMajor = version;
            }
        }
        if (classMajor < 45)
        {
            throw new InvalidOperationException($"无效的 class file version {classMajor}");
        }
        return classMajor - 44;
    }

    /// <summary>校验系统 PATH 中的 python 是否可运行，返回可用路径。</summary>
    public static string ValidatedSystemPython()
    {
        var found = FindOnPath("python.exe") ?? FindOnPath("python");
        if (found.Length == 0)
        {
            return "";
        }
        try
        {
            var startInfo = new ProcessStartInfo(found)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            startInfo.ArgumentList.Add("--version");
            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return "";
            }
            process.StandardOutput.BaseStream.Dispose();
            process.StandardError.BaseStream.Dispose();
            if (!process.WaitForExit(4000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception)
                {
                    // 忽略
                }
                return "";
            }
            return process.ExitCode == 0 ? found : "";
        }
        catch (Exception)
        {
            return "";
        }
    }

    public static string? FindOnPath(string fileName)
    {
        var path = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }
        foreach (var entry in path.Split(Path.PathSeparator))
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }
            try
            {
                var candidate = Path.Combine(entry.Trim(), fileName);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch (Exception)
            {
                continue;
            }
        }
        return null;
    }

    /// <summary>解析环境配置中的 Python 可执行文件，路径无效时返回空串。</summary>
    public static string PythonFromEnvironment(System.Text.Json.Nodes.JsonObject? environment)
    {
        var configured = (environment?["python"]?.ToString() ?? "").Trim();
        if (configured.Length == 0)
        {
            return "";
        }
        var resolved = PortablePaths.ResolvePath(configured);
        if (File.Exists(resolved))
        {
            return resolved;
        }
        if (Directory.Exists(resolved))
        {
            var candidate = Path.Combine(resolved, "python.exe");
            return File.Exists(candidate) ? candidate : "";
        }
        return "";
    }

    /// <summary>解析 Java 环境（优先指定 id，其次默认 id，再退回 environment.java）。</summary>
    public static string JavaFromEnvironment(System.Text.Json.Nodes.JsonObject? environment, string? preferredId)
    {
        var selected = (preferredId ?? "").Trim();
        if (selected.Length == 0)
        {
            selected = (environment?["defaultJavaEnvironmentId"]?.ToString() ?? "").Trim();
        }
        var configured = "";
        foreach (var node in environment?["javaEnvironments"] as System.Text.Json.Nodes.JsonArray ?? new System.Text.Json.Nodes.JsonArray())
        {
            if (node is System.Text.Json.Nodes.JsonObject entry &&
                (entry["id"]?.ToString() ?? "") == selected)
            {
                configured = entry["path"]?.ToString() ?? "";
                break;
            }
        }
        if (configured.Trim().Length == 0)
        {
            configured = environment?["java"]?.ToString() ?? "";
        }
        return JavaExecutable(configured);
    }

    /// <summary>把 Java 安装目录或 exe 路径解析为 java.exe，无效时返回空串。</summary>
    public static string JavaExecutable(string? path)
    {
        var text = (path ?? "").Trim();
        if (text.Length == 0)
        {
            return "";
        }
        var resolved = PortablePaths.ResolvePath(text);
        if (resolved.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(resolved))
        {
            return resolved;
        }
        var candidate = Path.Combine(resolved, "bin", "java.exe");
        return File.Exists(candidate) ? candidate : "";
    }
}

﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿﻿using System.Diagnostics;
using System.Drawing.Imaging;
using System.Text;
using System.Text.Json.Nodes;

namespace PlutoxShell.Core;

/// <summary>暴露给前端的全部接口（对应 Python 版 app.py 的 Api 类）。</summary>
public sealed partial class Api
{
    private readonly Store _store;
    private readonly SystemStats _stats = new();
    private readonly object _lock = new();
    private JsonObject _config;
    private readonly App.MainForm? _window;
    private readonly Dictionary<string, string> _iconCache = new(StringComparer.OrdinalIgnoreCase);

    public Api(Store store, App.MainForm window)
    {
        _store = store;
        _window = window;
        _config = store.Load();
        PortablePaths.ApplyConfiguredToolsRoot(_config);
        _stats.Start();
        BootstrapMcp();
    }

    public JsonObject Config => _config;

    public (int Width, int Height) InitialWindowSize()
    {
        var settings = _config["settings"] as JsonObject ?? new JsonObject();
        var width = ReadInt(settings["initialWindowWidth"], 1190, 900);
        var height = ReadInt(settings["initialWindowHeight"], 680, 560);
        return (width, height);
    }

    private static int ReadInt(JsonNode? node, int fallback, int minimum)
    {
        if (node is JsonValue value && value.TryGetValue<int>(out var number) && number >= minimum)
        {
            return number;
        }
        return fallback;
    }

    public void Logf(string level, string message) => _store.Logf(level, message);

    public void Emit(string channel, JsonNode? payload) => _window?.Emit(channel, payload);

    // ----- 分发 ---------------------------------------------------------
    public JsonNode? Invoke(string method, JsonArray args)
    {
        switch (method)
        {
            case "get_config":
                lock (_lock) return _config.DeepClone();

            case "save_config":
                return SaveConfig(args[0] as JsonObject ?? throw new InvalidOperationException("配置不能为空"));

            case "execute_command":
                return JsonValue.Create(ExecuteCommand(Str(args, 0), Str(args, 1)));

            case "execute_command_in_terminal":
                return JsonValue.Create(ExecuteInTerminal(Str(args, 0), Str(args, 1), Str(args, 2)));

            case "execute_command_as_admin":
                return JsonValue.Create(ExecuteAsAdmin(Str(args, 0), Str(args, 1)));

            case "execute_with_environment":
                return JsonValue.Create(ExecuteWithEnvironment(args[0] as JsonObject ?? new JsonObject()));

            case "execute_python_tool":
                return ExecutePythonTool(args[0] as JsonObject ?? new JsonObject());

            case "execute_java_tool":
                return ExecuteJavaTool(args[0] as JsonObject ?? new JsonObject());

            case "list_builtin":
                return BuiltinTools.ListMetadata(NativeFeatureIds);

            case "native_scan_start":
                return StartNativeScan(args[0] as JsonObject ?? throw new InvalidOperationException("原生请求不能为空"));

            case "native_scan_get":
                return GetNativeScan(Str(args, 0));

            case "native_scan_cancel":
                return CancelNativeScan(Str(args, 0));

            case "start_application":
                return JsonValue.Create(StartApplication(Str(args, 0), Str(args, 1), Str(args, 2)));

            case "start_application_tool":
                return StartApplicationTool(args[0] as JsonObject ?? new JsonObject());

            case "start_application_as_admin":
                return JsonValue.Create(StartApplicationAsAdmin(Str(args, 0), Str(args, 1), Str(args, 2)));

            case "open_url":
                CommandRunner.OpenUrl(Str(args, 0));
                return JsonValue.Create(true);

            case "open_path":
                return JsonValue.Create(OpenPath(Str(args, 0)));

            case "open_log_file":
                CommandRunner.OpenPath(_store.LogDir);
                return JsonValue.Create(true);

            case "get_logs":
                return _store.ReadLogs(Str(args, 0, "ALL"), args.Count > 1 ? ToInt(args[1], 300) : 300);

            case "clear_logs":
                _store.ClearLogs();
                _store.Logf("INFO", "日志已清空");
                return JsonValue.Create(true);

            case "log_frontend":
                _store.Logf(Str(args, 0, "INFO"), Str(args, 1));
                return null;

            case "log_run_event":
                LogRunEvent(Str(args, 0), Str(args, 1), Str(args, 2), Str(args, 3));
                return null;

            case "save_environment":
                return SaveEnvironment(args[0] as JsonObject ?? throw new InvalidOperationException("环境配置不能为空"));

            case "get_environment":
                lock (_lock) return (_config["environment"] as JsonObject)?.DeepClone() ?? new JsonObject();

            case "get_mcp_status":
                return McpStatus();

            case "set_mcp_enabled":
                return SetMcpEnabled(args.Count > 0 && ToBool(args[0]));

            case "get_portable_path_info":
                return PortablePathInfo();

            case "get_environment_status":
                return EnvironmentStatus();

            case "run_startup_diagnostics":
                return RunStartupDiagnostics();

            case "diagnose_tools":
                return Diagnose(Array.Empty<string>());

            case "diagnose_tools_by_ids":
                return Diagnose((args.Count > 0 ? args[0] as JsonArray : null)?
                    .Select(node => node?.ToString() ?? "")
                    .Where(id => id.Length > 0)
                    .ToArray() ?? Array.Empty<string>());

            case "auto_fix_tools":
                return AutoFixTools();

            case "get_config_backups":
                return _store.ListBackups();

            case "create_config_backup":
                _store.CreateBackup(_config);
                _store.Logf("INFO", "已手动创建配置备份");
                return JsonValue.Create(true);

            case "restore_config_backup":
                return RestoreBackup(Str(args, 0));

            case "browse_path":
                return JsonValue.Create(BrowsePath(Str(args, 0, "folder")));

            case "check_path_exists":
                return JsonValue.Create(CheckPathExists(Str(args, 0)));

            case "get_exe_icon":
                return JsonValue.Create(ExeIcon(Str(args, 0)));

            case "minimize_window":
                _window?.MinimizeToBall();
                return JsonValue.Create(true);

            case "toggle_maximize_window":
                _window?.ToggleMaximize();
                return JsonValue.Create(true);

            case "start_window_resize":
                return JsonValue.Create(_window?.BeginResize(Str(args, 0)) ?? false);

            case "begin_window_drag":
                return JsonValue.Create(_window?.BeginDrag() ?? false);

            case "set_ui_zoom":
                _window?.SetZoom(ToDouble(args.Count > 0 ? args[0] : null, 1.0));
                return JsonValue.Create(true);

            case "app_ready":
                _window?.NotifyAppReady();
                return JsonValue.Create(true);

            case "get_current_window_size":
                return new JsonObject
                {
                    ["width"] = _window?.CurrentWidth ?? 1190,
                    ["height"] = _window?.CurrentHeight ?? 680,
                };

            case "save_current_window_size":
                return SaveWindowSize();

            case "update_show_window_hotkey":
                // 前端会把返回值回填到 settings.showWindowHotkey，必须返回规范化字符串而不是布尔值
                return JsonValue.Create(UpdateShowWindowHotkey(Str(args, 0)));

            case "show_close_confirm":
                _window?.HandleCloseRequest();
                return null;

            case "confirm_quit":
                _window?.Quit();
                return null;

            case "confirm_minimize":
                _window?.MinimizeToBall();
                return null;

            case "toggle_main_window":
                _window?.ToggleVisible();
                return JsonValue.Create(true);

            case "get_system_stats":
                return _stats.Sample();

            case "set_close_behavior":
                return SetCloseBehavior(Str(args, 0));

            case "set_desktop_ball":
                return SetDesktopBall(args.Count > 0 && ToBool(args[0]));

            case "move_ball_window":
                _window?.MoveBall(Str(args, 0), Str(args, 1));
                return JsonValue.Create(true);

            case "restore_desktop_ball":
                _window?.ShowBall();
                return JsonValue.Create(true);

            case "show_main_window":
                _window?.ShowMain();
                return JsonValue.Create(true);

            case "show_ball_menu":
                _window?.ShowBallMenu();
                return null;

            default:
                throw new InvalidOperationException($"后端缺少方法: {method}");
        }
    }

    // ----- 配置 ---------------------------------------------------------
    private JsonNode SaveConfig(JsonObject config)
    {
        var normalized = config.DeepClone().AsObject();
        Store.MergeDefaults(normalized);
        PortablePaths.ApplyConfiguredToolsRoot(normalized);
        var portable = PortablePaths.MakeConfigPortable(normalized);
        Store.Validate(normalized);
        lock (_lock)
        {
            _store.Save(normalized);
            _config = normalized.DeepClone().AsObject();
        }
        _store.Logf("INFO", portable ? "配置已保存（路径已转为便携变量）" : "配置已保存");
        return _config.DeepClone();
    }

    private JsonNode SaveEnvironment(JsonObject environment)
    {
        if (environment.Count == 0)
        {
            throw new InvalidOperationException("环境配置不能为空");
        }
        lock (_lock)
        {
            _config["environment"] = environment.DeepClone();
            PortablePaths.ApplyConfiguredToolsRoot(_config);
            PortablePaths.MakeConfigPortable(_config);
            _store.Save(_config);
        }
        return (_config["environment"] as JsonObject)?.DeepClone() ?? new JsonObject();
    }

    private string EnvString(string key)
    {
        var environment = _config["environment"] as JsonObject;
        return environment?[key]?.ToString() ?? "";
    }

    private JsonObject EnvironmentStatus()
    {
        var environment = _config["environment"] as JsonObject;
        var python = (environment?["python"]?.ToString() ?? "").Trim();
        var javaPaths = (environment?["javaEnvironments"] as JsonArray ?? new JsonArray())
            .Select(node => ((node as JsonObject)?["path"]?.ToString() ?? "").Trim())
            .Where(path => path.Length > 0)
            .ToList();

        var pythonAvailable = Runtimes.PythonFromEnvironment(environment).Length > 0;
        var javaAvailable = javaPaths.Count(path => Runtimes.JavaExecutable(path).Length > 0);
        var configured = python.Length > 0 || javaPaths.Count > 0;

        return new JsonObject
        {
            ["configured"] = configured,
            ["healthy"] = configured && (python.Length == 0 || pythonAvailable) && javaAvailable == javaPaths.Count,
            ["pythonConfigured"] = python.Length > 0,
            ["pythonAvailable"] = pythonAvailable,
            ["javaConfigured"] = javaPaths.Count,
            ["javaAvailable"] = javaAvailable,
        };
    }

    private static string? _pythonOnPath;
    private static readonly object PathLock = new();

    internal static string? FindOnPath(string fileName)
    {
        if (fileName.Equals("python.exe", StringComparison.OrdinalIgnoreCase))
        {
            lock (PathLock)
            {
                if (_pythonOnPath is not null)
                {
                    return _pythonOnPath.Length == 0 ? null : _pythonOnPath;
                }
            }
        }
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var folder in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(folder.Trim('"'), fileName);
                if (File.Exists(candidate))
                {
                    if (fileName.Equals("python.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        lock (PathLock) _pythonOnPath = candidate;
                    }
                    return candidate;
                }
            }
            catch (Exception)
            {
                continue;
            }
        }
        if (fileName.Equals("python.exe", StringComparison.OrdinalIgnoreCase))
        {
            lock (PathLock) _pythonOnPath = "";
        }
        return null;
    }

    private string ConfiguredPythonPath()
    {
        var configured = EnvString("python").Trim();
        if (configured.Length > 0)
        {
            var resolved = Runtimes.PythonFromEnvironment(_config["environment"] as JsonObject);
            if (resolved.Length > 0)
            {
                return resolved;
            }
            _store.Logf("ERROR", $"配置的 Python 路径不可用或未找到 python.exe: {configured}");
            return "";
        }
        return FindOnPath("python.exe") ?? "";
    }

    private string ConfiguredJavaPath(string preferred = "")
    {
        var environment = _config["environment"] as JsonObject;
        var resolved = Runtimes.JavaFromEnvironment(environment, preferred);
        if (resolved.Length > 0)
        {
            return resolved;
        }
        if (!string.IsNullOrWhiteSpace(preferred))
        {
            var direct = Runtimes.JavaExecutable(preferred);
            if (direct.Length > 0)
            {
                return direct;
            }
        }
        return FindOnPath("java.exe") ?? "";
    }


    private string _hotkey = "Ctrl+Shift+H";

    private string UpdateShowWindowHotkey(string combination)
    {
        if (string.IsNullOrWhiteSpace(combination))
        {
            throw new InvalidOperationException("快捷键不能为空");
        }
        var normalized = NormalizeHotkey(combination);
        var previous = _hotkey;
        if (_window is not null && !_window.RegisterShowHotkey(normalized))
        {
            if (previous.Length > 0)
            {
                _window.RegisterShowHotkey(previous);
            }
            _store.Logf("WARN", $"快捷键注册失败，已恢复为 {previous}：{normalized}");
            throw new InvalidOperationException($"快捷键注册失败（格式无效或已被其他程序占用）：{normalized}");
        }
        _hotkey = normalized;
        lock (_lock)
        {
            if (_config["settings"] is JsonObject settings)
            {
                settings["showWindowHotkey"] = _hotkey;
                _store.Save(_config);
            }
        }
        return _hotkey;
    }

    /// <summary>把用户输入的快捷键规范成前端可回填、可持久化的形式。</summary>
    private static string NormalizeHotkey(string combination)
    {
        var parts = combination
            .Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(part => part.ToUpperInvariant() switch
            {
                "CTRL" or "CONTROL" => "Ctrl",
                "SHIFT" => "Shift",
                "ALT" => "Alt",
                "WIN" or "META" => "Win",
                _ => part.ToUpperInvariant(),
            });
        return string.Join("+", parts);
    }

    private JsonNode SetCloseBehavior(string behavior)
    {
        var normalized = behavior switch
        {
            "close" => "close",
            "minimize" => "minimize",
            _ => "ask",
        };
        lock (_lock)
        {
            if (_config["settings"] is JsonObject settings)
            {
                settings["closeBehavior"] = normalized;
                _store.Save(_config);
            }
        }
        return JsonValue.Create(true);
    }

    private JsonNode SetDesktopBall(bool enabled)
    {
        RememberDesktopBall(enabled);
        if (enabled)
        {
            _window?.ShowBall();
        }
        else
        {
            _window?.HideBall();
        }
        // 返回真实状态：历史实现固定返回 true，导致关闭后界面仍显示“已开启”，
        // 且再次点击会继续走关闭分支，开关无法重新打开。
        return JsonValue.Create(enabled);
    }

    /// <summary>只写入悬浮球开关偏好，不改变窗口显示（供“最小化到悬浮球”同步状态）。</summary>
    internal void RememberDesktopBall(bool enabled)
    {
        lock (_lock)
        {
            if (_config["settings"] is not JsonObject settings)
            {
                settings = new JsonObject();
                _config["settings"] = settings;
            }
            settings["desktopBall"] = enabled;
            _store.Save(_config);
        }
    }

    // ----- 命令执行 -----------------------------------------------------
    private string ExecuteCommand(string command, string cwd)
    {
        command = PortablePaths.ResolveText(command).Trim();
        if (command.Length == 0)
        {
            _store.Logf("ERROR", "命令校验失败: 命令不能为空");
            throw new InvalidOperationException("命令不能为空");
        }
        cwd = ResolveWorkingDirectory(cwd);
        var started = Stopwatch.StartNew();
        _store.Logf("INFO", $"命令开始执行，工作目录=\"{cwd}\"，命令={command.Trim()}");
        try
        {
            var output = CommandRunner.RunCommand(command, cwd);
            _store.Logf("INFO", $"命令执行完成，耗时={started.ElapsedMilliseconds}ms，输出={output.Trim()}");
            return output;
        }
        catch (Exception error)
        {
            _store.Logf("ERROR", $"命令执行失败，耗时={started.ElapsedMilliseconds}ms，错误={error.Message}");
            throw;
        }
    }

    private string ExecuteInTerminal(string command, string cwd, string preferredJava)
    {
        command = PortablePaths.ResolveText(command).Trim();
        if (command.Length == 0)
        {
            throw new InvalidOperationException("命令不能为空");
        }
        cwd = ResolveWorkingDirectory(cwd);
        var java = ConfiguredJavaPath(preferredJava);
        var python = ConfiguredPythonPath();
        CommandRunner.RunInTerminal(command, "xkstyx", cwd, java, python);
        _store.Logf("INFO", $"命令已在终端启动，工作目录=\"{cwd}\"，命令={command.Trim()}");
        return "已在新终端启动";
    }

    private string ExecuteAsAdmin(string command, string cwd)
    {
        command = PortablePaths.ResolveText(command).Trim();
        if (command.Length == 0)
        {
            throw new InvalidOperationException("命令不能为空");
        }
        cwd = ResolveWorkingDirectory(cwd);
        var full = command;
        if (!string.IsNullOrWhiteSpace(cwd))
        {
            full = $"cd /d \"{cwd}\" & {command}";
        }
        CommandRunner.RunAsAdmin(full, cwd);
        _store.Logf("INFO", $"已请求管理员权限运行命令，工作目录=\"{cwd}\"，命令=\"{command.Trim()}\"");
        return "已请求管理员权限";
    }

    private string ExecuteWithEnvironment(JsonObject item)
    {
        var command = ResolvePortablePath(item["command"]?.ToString() ?? "");
        var arguments = PortablePaths.ResolveText(item["arguments"]?.ToString() ?? "");
        var kind = item["type"]?.ToString() ?? "";
        var runInTerminal = ToBool(item["runInTerminal"]);
        var final = (command + " " + arguments).Trim();
        if (kind == "application")
        {
            final = $"\"{command}\"";
            if (!string.IsNullOrWhiteSpace(arguments))
            {
                final += " " + arguments;
            }
        }
        return runInTerminal
            ? ExecuteInTerminal(final, "", "")
            : ExecuteCommand(final, "");
    }

    private JsonNode ExecutePythonTool(JsonObject request)
    {
        var python = ConfiguredPythonPath();
        if (python.Length == 0)
        {
            _store.Logf("ERROR", "Python 工具校验失败: 未配置可用的 Python 解释器");
            throw new InvalidOperationException("未配置可用的 Python 解释器");
        }
        var name = (request["name"]?.ToString() ?? "").Trim();
        var (target, cwd) = ValidateRuntimeTarget(
            request["targetPath"]?.ToString() ?? "", request["workingDirectory"]?.ToString() ?? "", ".py");
        List<string> programArgs;
        try
        {
            programArgs = CommandRunner.SplitCommandLine(
                PortablePaths.ResolveText(request["programArgs"]?.ToString() ?? ""));
        }
        catch (InvalidOperationException error)
        {
            throw new InvalidOperationException($"Python 参数无效：{error.Message}");
        }
        var args = new List<string> { target };
        args.AddRange(programArgs);
        return ExecuteRuntimeTool("python", name, python, args, cwd, ToBool(request["runInTerminal"]), 0, 0);
    }

    private JsonNode ExecuteJavaTool(JsonObject request)
    {
        var java = ConfiguredJavaPath(request["javaEnvironmentId"]?.ToString() ?? "");
        if (java.Length == 0)
        {
            _store.Logf("ERROR", "Java 工具校验失败: 所选 Java 环境不可用");
            throw new InvalidOperationException("所选 Java 环境不可用，请在设置中检查路径");
        }
        var name = (request["name"]?.ToString() ?? "").Trim();
        var (target, cwd) = ValidateRuntimeTarget(
            request["targetPath"]?.ToString() ?? "", request["workingDirectory"]?.ToString() ?? "", ".jar");

        int javaMajor;
        string javaVersion;
        try
        {
            (javaMajor, javaVersion) = Runtimes.DetectJavaMajor(java);
        }
        catch (Exception error)
        {
            throw new InvalidOperationException($"无法检测 Java 版本：{error.Message}");
        }

        int required;
        try
        {
            required = Runtimes.RequiredJavaMajor(target);
        }
        catch (Exception error)
        {
            throw new InvalidOperationException($"无法检查 JAR 兼容性：{error.Message}");
        }
        if (required > javaMajor)
        {
            throw new InvalidOperationException(
                $"{Path.GetFileName(target)} 需要 Java {required}+，当前环境为 Java {javaMajor}（{javaVersion}）");
        }

        List<string> jvmArgs;
        List<string> programArgs;
        try
        {
            jvmArgs = CommandRunner.SplitCommandLine(
                PortablePaths.ResolveText(request["runtimeArgs"]?.ToString() ?? ""));
            programArgs = CommandRunner.SplitCommandLine(
                PortablePaths.ResolveText(request["programArgs"]?.ToString() ?? ""));
        }
        catch (InvalidOperationException error)
        {
            throw new InvalidOperationException($"Java 参数无效：{error.Message}");
        }
        var args = new List<string> { "-Dfile.encoding=utf-8" };
        args.AddRange(jvmArgs);
        args.Add("-jar");
        args.Add(target);
        args.AddRange(programArgs);
        return ExecuteRuntimeTool("java", name, java, args, cwd, ToBool(request["runInTerminal"]), javaMajor, required);
    }

    /// <summary>校验运行时目标文件与工作目录，返回绝对路径。</summary>
    private (string Target, string Cwd) ValidateRuntimeTarget(string target, string cwd, string extension)
    {
        var resolved = ResolvePortablePath(target);
        if (resolved.Length == 0)
        {
            throw new InvalidOperationException("目标文件不能为空");
        }
        if (!File.Exists(resolved))
        {
            throw new InvalidOperationException($"目标文件不可用：{resolved}");
        }
        if (!Path.GetExtension(resolved).Equals(extension, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"目标必须是 {extension} 文件：{resolved}");
        }
        var workdir = (cwd ?? "").Trim();
        if (workdir.Length == 0)
        {
            workdir = Path.GetDirectoryName(resolved) ?? "";
        }
        else
        {
            workdir = ResolvePortablePath(workdir);
            if (!Directory.Exists(workdir))
            {
                throw new InvalidOperationException($"工作目录不可用：{workdir}");
            }
        }
        return (resolved, workdir);
    }

    /// <summary>解析工作目录中的便携变量；显式提供但不存在时直接报错，避免静默退回程序目录。</summary>
    private static string ResolveWorkingDirectory(string? cwd)
    {
        var text = (cwd ?? "").Trim().Trim('"');
        if (text.Length == 0)
        {
            return "";
        }
        var resolved = PortablePaths.ResolvePath(text);
        if (!Directory.Exists(resolved))
        {
            throw new InvalidOperationException($"工作目录不可用：{resolved}");
        }
        return resolved;
    }

    /// <summary>后台启动运行时并返回结构化结果（对应 Python 版 execute_python_tool / execute_java_tool）。</summary>
    private JsonObject ExecuteRuntimeTool(
        string kind, string name, string executable, List<string> args, string cwd, bool terminal,
        int runtimeVersion, int requiredVersion)
    {
        if (name.Length == 0)
        {
            name = Path.GetFileNameWithoutExtension(args.Count > 0 ? args[0] : executable);
            if (name.Length == 0)
            {
                name = kind;
            }
        }
        var result = new JsonObject();
        result["message"] = "";
        result["pid"] = 0;
        result["runtimePath"] = executable;
        result["runtimeVersion"] = runtimeVersion;
        result["requiredVersion"] = requiredVersion;

        if (terminal)
        {
            var commandLine = CommandRunner.BuildBatchCommand(executable, args);
            result["message"] = ExecuteInTerminal(commandLine, cwd, kind == "java" ? executable : "");
            _store.Logf("INFO", $"运行时已在终端启动，类型={kind}，运行时={executable}，参数=\"{string.Join(" ", args)}\"");
            return result;
        }

        Process process;
        try
        {
            process = CommandRunner.StartDetached(executable, args, cwd);
        }
        catch (Exception error)
        {
            _store.Logf("ERROR", $"运行时启动失败，类型={kind}，运行时={executable}，错误={error.Message}");
            throw;
        }
        result["pid"] = process.Id;
        result["message"] = $"已启动（PID {process.Id}）";
        _store.Logf("INFO", $"运行时已启动，类型={kind}，PID={process.Id}，运行时={executable}");
        MonitorRuntimeProcess(process, name, kind, executable, Stopwatch.StartNew());
        return result;
    }

    /// <summary>等待运行时进程结束并记录退出状态与输出（对应 Python 版 _monitor_runtime_process）。</summary>
    private void MonitorRuntimeProcess(Process process, string name, string kind, string executable, Stopwatch started)
    {
        _ = Task.Run(() =>
        {
            try
            {
                var outputTask = Task.Run(() => CommandRunner.ReadAll(process.StandardOutput.BaseStream));
                var errorTask = Task.Run(() => CommandRunner.ReadAll(process.StandardError.BaseStream));
                process.WaitForExit();
                const int maxOutput = 1024 * 1024;
                var text = (SystemStats.DecodeOutput(outputTask.Result) + SystemStats.DecodeOutput(errorTask.Result)).Trim();
                var truncated = text.Length > maxOutput;
                if (truncated)
                {
                    text = text[..maxOutput] + "\n[输出超过 1 MiB，已截断]";
                }
                var exitCode = process.ExitCode;
                var status = exitCode == 0 ? "SUCCESS" : "ERROR";
                var detail = exitCode != 0 ? $"exit status {exitCode}: {text}" : text;
                LogRunEvent(name, kind, status,
                    $"PID={process.Id}，耗时={started.ElapsedMilliseconds}ms，输出={detail}");
                _window?.Emit("runtime-tool-finished", new JsonObject
                {
                    ["name"] = name,
                    ["type"] = kind,
                    ["status"] = status,
                    ["pid"] = process.Id,
                    ["detail"] = detail,
                });
                _store.Logf("INFO", $"{kind} 进程结束，PID={process.Id}，状态={status}，可执行文件=\"{executable}\"");
            }
            catch (Exception error)
            {
                _store.Logf("WARN", $"无法读取 {kind} 进程输出：{error.Message}");
            }
            finally
            {
                process.Dispose();
            }
        });
    }

    private string StartApplication(string executable, string arguments, string cwd)
    {
        executable = ResolvePortablePath(executable);
        if (executable.Length == 0)
        {
            throw new InvalidOperationException("可执行文件不能为空");
        }
        if (!File.Exists(executable))
        {
            throw new InvalidOperationException($"应用程序路径不存在: {executable}");
        }
        arguments = PortablePaths.ResolveText(arguments);
        cwd = ResolveWorkingDirectory(cwd);
        CommandRunner.StartApplication(executable, arguments, cwd);
        _store.Logf("INFO", $"已启动应用程序：{executable} {arguments}".Trim());
        return $"已启动：{executable}";
    }

    /// <summary>打开文件/文件夹：先解析便携路径变量，避免配置中的 ${TOOLS_ROOT} 原样传给系统。</summary>
    private bool OpenPath(string path)
    {
        var resolved = ResolvePortablePath(path);
        if (resolved.Length == 0)
        {
            throw new InvalidOperationException("路径不能为空");
        }
        if (!File.Exists(resolved) && !Directory.Exists(resolved))
        {
            _store.Logf("ERROR", $"文件系统目标打开失败，路径=\"{resolved}\"");
            throw new InvalidOperationException($"路径不存在: {resolved}");
        }
        CommandRunner.OpenPath(resolved);
        _store.Logf("INFO", $"文件系统目标已打开，路径=\"{resolved}\"");
        return true;
    }

    private JsonNode StartApplicationTool(JsonObject request)
    {
        var executable = (request["executable"]?.ToString() ?? request["targetPath"]?.ToString() ?? "").Trim().Trim('"');
        if (executable.Length == 0)
        {
            _store.Logf("ERROR", "应用程序校验失败: 应用程序路径不能为空");
            throw new InvalidOperationException("应用程序路径不能为空");
        }
        executable = ResolvePortablePath(executable);
        if (Directory.Exists(executable))
        {
            _store.Logf("ERROR", $"应用程序路径校验失败，路径=\"{executable}\"");
            throw new InvalidOperationException("应用程序路径指向文件夹");
        }
        if (!File.Exists(executable))
        {
            _store.Logf("ERROR", $"应用程序路径校验失败，路径=\"{executable}\"");
            throw new InvalidOperationException($"应用程序路径不存在: {executable}");
        }
        var arguments = PortablePaths.ResolveText(
            request["arguments"]?.ToString() ?? request["programArgs"]?.ToString() ?? "").Trim();
        var cwd = (request["workingDirectory"]?.ToString() ?? "").Trim();
        cwd = cwd.Length == 0
            ? Path.GetDirectoryName(executable) ?? ""
            : ResolveWorkingDirectory(cwd);
        if (ToBool(request["runInTerminal"]))
        {
            var command = $"\"{executable}\"" + (arguments.Length > 0 ? " " + arguments : "");
            var message = ExecuteInTerminal(command, cwd, "");
            return new JsonObject
            {
                ["ok"] = true,
                ["message"] = message,
                ["pid"] = 0,
                ["terminal"] = true,
            };
        }
        _store.Logf("INFO", $"应用程序准备启动，路径=\"{executable}\"，参数=\"{arguments}\"，工作目录=\"{cwd}\"");
        try
        {
            CommandRunner.StartApplication(executable, arguments, cwd);
        }
        catch (Exception error) when (CommandRunner.IsElevationRequired(error))
        {
            var command = $"\"{executable}\"" + (arguments.Length > 0 ? " " + arguments : "");
            CommandRunner.StartApplicationAsAdmin(command, cwd);
            _store.Logf("INFO", $"应用程序需要管理员权限，已请求提权：{executable}");
            return new JsonObject
            {
                ["ok"] = true,
                ["message"] = $"已请求管理员权限启动：{executable}",
                ["pid"] = 0,
                ["terminal"] = false,
                ["elevated"] = true,
            };
        }
        return new JsonObject
        {
            ["ok"] = true,
            ["message"] = $"已启动：{executable}",
            ["pid"] = 0,
            ["terminal"] = false,
        };
    }

    private string StartApplicationAsAdmin(string executable, string arguments, string cwd)
    {
        executable = ResolvePortablePath(executable);
        if (executable.Length == 0)
        {
            throw new InvalidOperationException("可执行文件不能为空");
        }
        if (Directory.Exists(executable))
        {
            throw new InvalidOperationException("应用程序路径指向文件夹");
        }
        if (!File.Exists(executable))
        {
            throw new InvalidOperationException($"应用程序路径不存在: {executable}");
        }
        arguments = PortablePaths.ResolveText(arguments);
        cwd = ResolveWorkingDirectory(cwd);
        CommandRunner.StartApplicationAsAdmin(executable, arguments, cwd);
        _store.Logf("INFO", $"已以管理员权限启动：{executable}");
        return $"已以管理员权限启动：{executable}";
    }

    // ----- 体检 ---------------------------------------------------------
    private bool _startupDiagnosticsDone;
    private JsonObject? _startupDiagnosticsResult;

    private JsonObject RunStartupDiagnostics()
    {
        if (_startupDiagnosticsDone)
        {
            return _startupDiagnosticsResult?.DeepClone().AsObject() ?? new JsonObject { ["enabled"] = true };
        }
        _startupDiagnosticsDone = true;
        var settings = _config["settings"] as JsonObject;
        var enabledNode = settings?["autoDiagnosticsOnStartup"];
        var enabled = enabledNode is null || ToBool(enabledNode);
        _startupDiagnosticsResult = new JsonObject { ["enabled"] = enabled };
        if (enabled)
        {
            _startupDiagnosticsResult["report"] = Diagnose(Array.Empty<string>());
        }
        return _startupDiagnosticsResult.DeepClone().AsObject();
    }

    private JsonObject Diagnose(IReadOnlyCollection<string> onlyIds)
    {
        var report = Diagnostics.DiagnoseTools(ConfigSnapshot(), onlyIds);
        var scope = onlyIds.Count > 0 ? "异常复查" : "全量";
        _store.Logf("INFO",
            $"资产体检完成，范围={scope}，总数={report["total"]}，正常={report["healthy"]}，"
            + $"警告={report["warnings"]}，异常={report["errors"]}");
        return report;
    }

    private JsonNode AutoFixTools()
    {
        var config = ConfigSnapshot();
        var report = Diagnostics.AutoFixTools(config);
        if (report["changes"]?.GetValue<int>() > 0)
        {
            SaveConfig(config);
            _store.Logf("INFO",
                $"资产自动修复完成，项目={report["fixedItems"]}，修改={report["changes"]}");
        }
        return report;
    }

    private JsonObject PortablePathInfo()
    {
        var automatic = PortablePaths.AutomaticRoots();
        var (toolkit, tools) = PortablePaths.CurrentRoots();
        var configured = PortablePaths.ConfiguredToolsRoot;
        return new JsonObject
        {
            ["toolkitRoot"] = toolkit,
            ["toolsRoot"] = tools,
            ["automaticToolsRoot"] = automatic.Tools,
            ["configuredToolsRoot"] = configured,
            ["automatic"] = configured.Length == 0,
        };
    }

    private JsonNode RestoreBackup(string name)
    {
        var restored = _store.RestoreBackup(name);
        PortablePaths.ApplyConfiguredToolsRoot(restored);
        lock (_lock)
        {
            _config = restored;
        }
        _store.Logf("INFO", $"已恢复配置备份：{name}");
        return restored.DeepClone();
    }

    private JsonNode SaveWindowSize()
    {
        var width = _window?.CurrentWidth ?? 1190;
        var height = _window?.CurrentHeight ?? 680;
        if (width < 900 || height < 560)
        {
            throw new InvalidOperationException("窗口尺寸不能小于 900 × 560");
        }
        lock (_lock)
        {
            if (_config["settings"] is JsonObject settings)
            {
                settings["initialWindowWidth"] = width;
                settings["initialWindowHeight"] = height;
                _store.Save(_config);
            }
        }
        _store.Logf("INFO", $"已保存初始窗口尺寸: {width} × {height}");
        return new JsonObject { ["width"] = width, ["height"] = height };
    }

    // ----- 文件对话框 / 图标 ---------------------------------------------
    private string BrowsePath(string kind)
    {
        kind = (kind ?? "").Trim().ToLowerInvariant();
        if (_window is null)
        {
            return "";
        }
        // 调用来自后台线程，系统对话框必须回到 UI 线程创建，否则弹不出来
        return _window.InvokeOnUi(() => ShowBrowseDialog(kind));
    }

    private string ShowBrowseDialog(string kind)
    {
        IWin32Window? owner = _window;
        if (kind is "folder" or "directory")
        {
            using var dialog = new FolderBrowserDialog { UseDescriptionForTitle = true };
            return dialog.ShowDialog(owner) == DialogResult.OK ? dialog.SelectedPath : "";
        }

        using var fileDialog = new OpenFileDialog
        {
            CheckFileExists = true,
            Filter = kind switch
            {
                "exe" or "application" => "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*",
                "python" => "Python 脚本 (*.py)|*.py|所有文件 (*.*)|*.*",
                "java" => "Java 归档 (*.jar)|*.jar|所有文件 (*.*)|*.*",
                _ => "所有文件 (*.*)|*.*",
            },
        };
        return fileDialog.ShowDialog(owner) == DialogResult.OK ? fileDialog.FileName : "";
    }

    private static bool CheckPathExists(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }
        var target = PortablePaths.ResolvePath(path);
        return target.Length > 0 && (File.Exists(target) || Directory.Exists(target));
    }

    private string ExeIcon(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return "";
        }
        var target = PortablePaths.ResolvePath(path);
        if (!File.Exists(target))
        {
            return "";
        }
        var key = target + "|" + File.GetLastWriteTimeUtc(target).Ticks;
        lock (_iconCache)
        {
            if (_iconCache.TryGetValue(key, out var cached))
            {
                return cached;
            }
        }
        try
        {
            using var icon = Icon.ExtractAssociatedIcon(target);
            if (icon is null)
            {
                return "";
            }
            using var bitmap = icon.ToBitmap();
            using var stream = new MemoryStream();
            bitmap.Save(stream, ImageFormat.Png);
            var uri = "data:image/png;base64," + Convert.ToBase64String(stream.ToArray());
            lock (_iconCache)
            {
                if (_iconCache.Count > 300)
                {
                    _iconCache.Clear();
                }
                _iconCache[key] = uri;
            }
            return uri;
        }
        catch (Exception)
        {
            return "";
        }
    }

    // ----- 工具方法 -----------------------------------------------------
    private static string Str(JsonArray args, int index, string fallback = "")
    {
        if (args.Count <= index)
        {
            return fallback;
        }
        return args[index]?.ToString() ?? fallback;
    }

    private static bool ToBool(JsonNode? node)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue<bool>(out var flag))
            {
                return flag;
            }
            if (value.TryGetValue<string>(out var text))
            {
                return text.Equals("true", StringComparison.OrdinalIgnoreCase) || text == "1";
            }
            if (value.TryGetValue<int>(out var number))
            {
                return number != 0;
            }
        }
        return false;
    }

    private static int ToInt(JsonNode? node, int fallback)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue<int>(out var number))
            {
                return number;
            }
            if (value.TryGetValue<double>(out var real))
            {
                return (int)real;
            }
            if (value.TryGetValue<string>(out var text) && int.TryParse(text, out var parsed))
            {
                return parsed;
            }
        }
        return fallback;
    }

    private static double ToDouble(JsonNode? node, double fallback)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue<double>(out var number))
            {
                return number;
            }
            if (value.TryGetValue<string>(out var text) && double.TryParse(text, out var parsed))
            {
                return parsed;
            }
        }
        return fallback;
    }
}

using System.Text.Json.Nodes;

namespace PlutoxShell.Core;

/// <summary>与 Python 版保持一致的便携路径约定与 ${TOOLKIT_ROOT}/${TOOLS_ROOT} 变量解析。</summary>
public static class PortablePaths
{
    public const string ToolkitRootToken = "${TOOLKIT_ROOT}";
    public const string ToolsRootToken = "${TOOLS_ROOT}";
    private const string PercentToolkitToken = "%TOOLKIT_ROOT%";
    private const string PercentToolsToken = "%TOOLS_ROOT%";

    private static string _configuredToolsRoot = "";

    public static string AppBaseDir => AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);

    public static string DataDir
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("HACKLAUNCHER_DATA_DIR");
            if (!string.IsNullOrWhiteSpace(custom))
            {
                return Path.GetFullPath(custom);
            }
            return Path.Combine(AppBaseDir, "data");
        }
    }

    /// <summary>创建数据目录，并把旧版散落在程序目录的配置、日志与输出迁移进来。</summary>
    public static void EnsureDataDir()
    {
        var dir = DataDir;
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch (Exception)
        {
            return;
        }
        if (string.Equals(dir, AppBaseDir, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }
        foreach (var name in new[] { "config.db", "logs", "backups", "output" })
        {
            var source = Path.Combine(AppBaseDir, name);
            var target = Path.Combine(dir, name);
            try
            {
                if (File.Exists(source) && !File.Exists(target))
                {
                    File.Move(source, target);
                }
                else if (Directory.Exists(source) && !Directory.Exists(target))
                {
                    Directory.Move(source, target);
                }
            }
            catch (Exception)
            {
                // 旧数据无法迁移时保留原位，不影响启动
            }
        }
    }

    /// <summary>index.html / floating.html 及静态资源所在目录（构建时由 frontend 合并而来）。</summary>
    public static string FrontendDir => Path.Combine(AppBaseDir, "wwwroot");

    public static string ConfiguredToolsRoot => _configuredToolsRoot;

    public static void SetConfiguredToolsRoot(string? value)
    {
        _configuredToolsRoot = (value ?? "").Trim().Trim('"');
    }

    /// <summary>自动推断工具包根目录与 Tools 目录。</summary>
    public static (string Toolkit, string Tools) AutomaticRoots()
    {
        var overrideRoot = (Environment.GetEnvironmentVariable("HACKLAUNCHER_TOOLKIT_ROOT") ?? "").Trim().Trim('"');
        if (overrideRoot.Length > 0)
        {
            var absolute = Path.GetFullPath(overrideRoot);
            return (absolute, Path.Combine(absolute, "Tools"));
        }

        var executableDir = AppBaseDir;
        var toolkitRoot = Path.GetDirectoryName(executableDir) ?? executableDir;
        if (!Path.GetFileName(executableDir).Equals("hacklauncher", StringComparison.OrdinalIgnoreCase))
        {
            var candidate = executableDir;
            while (true)
            {
                if (Directory.Exists(Path.Combine(candidate, "Tools")))
                {
                    toolkitRoot = candidate;
                    break;
                }
                var parent = Path.GetDirectoryName(candidate);
                if (string.IsNullOrEmpty(parent) || parent == candidate)
                {
                    break;
                }
                candidate = parent;
            }
        }
        return (toolkitRoot, Path.Combine(toolkitRoot, "Tools"));
    }

    /// <summary>当前生效的根目录（配置了 toolsRoot 时以其为准）。</summary>
    public static (string Toolkit, string Tools) CurrentRoots()
    {
        var (toolkit, tools) = AutomaticRoots();
        var configured = _configuredToolsRoot;
        if (configured.Length == 0)
        {
            return (toolkit, tools);
        }
        configured = ReplaceFold(configured, ToolkitRootToken, toolkit);
        configured = ReplaceFold(configured, PercentToolkitToken, toolkit);
        configured = configured.Trim().Trim('"');
        if (!Directory.Exists(configured) && Directory.Exists(tools))
        {
            return (toolkit, tools);
        }
        return (toolkit, Path.GetFullPath(configured));
    }

    public static void ApplyConfiguredToolsRoot(JsonObject? config) =>
        SetConfiguredToolsRoot(config?["environment"]?["toolsRoot"]?.ToString());

    private static string ReplaceFold(string value, string oldValue, string replacement)
    {
        if (string.IsNullOrEmpty(oldValue) || string.IsNullOrEmpty(value))
        {
            return value;
        }
        var result = value;
        while (true)
        {
            var index = result.IndexOf(oldValue, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return result;
            }
            result = result[..index] + replacement + result[(index + oldValue.Length)..];
        }
    }

    public static bool ContainsPortableRoot(string? value)
    {
        var text = (value ?? "").ToLowerInvariant();
        return text.Contains(ToolkitRootToken.ToLowerInvariant(), StringComparison.Ordinal) ||
               text.Contains(ToolsRootToken.ToLowerInvariant(), StringComparison.Ordinal) ||
               text.Contains(PercentToolkitToken.ToLowerInvariant(), StringComparison.Ordinal) ||
               text.Contains(PercentToolsToken.ToLowerInvariant(), StringComparison.Ordinal);
    }

    public static string ResolveText(string? value)
    {
        var text = value ?? "";
        var (toolkit, tools) = CurrentRoots();
        if (toolkit.Length == 0)
        {
            return text;
        }
        text = ReplaceFold(text, ToolkitRootToken, toolkit);
        text = ReplaceFold(text, ToolsRootToken, tools);
        text = ReplaceFold(text, PercentToolkitToken, toolkit);
        text = ReplaceFold(text, PercentToolsToken, tools);
        return text;
    }

    public static string ResolvePath(string? value)
    {
        var resolved = ResolveText(value).Trim().Trim('"');
        if (resolved.Length == 0)
        {
            return "";
        }
        try
        {
            return Path.GetFullPath(resolved);
        }
        catch (Exception)
        {
            // URL、含非法字符的命令等不是文件系统路径，退回解析后的原文（与 Python 版 normpath 行为一致）
            return resolved;
        }
    }

    public static string MakePortableText(string? value)
    {
        var text = value ?? "";
        var (toolkit, tools) = CurrentRoots();
        if (toolkit.Length == 0)
        {
            return text;
        }
        text = ReplaceFold(text, tools, ToolsRootToken);
        text = ReplaceFold(text, toolkit, ToolkitRootToken);
        return text;
    }

    public static string MakePortablePath(string? value)
    {
        var trimmed = (value ?? "").Trim().Trim('"');
        if (trimmed.Length == 0)
        {
            return "";
        }
        var portable = MakePortableText(trimmed);
        if (portable != trimmed || ContainsPortableRoot(trimmed) || !Path.IsPathRooted(trimmed))
        {
            return portable;
        }
        var (toolkit, tools) = CurrentRoots();
        var relative = RelativeWithin(trimmed, tools);
        if (relative is not null)
        {
            return relative.Length == 0 ? ToolsRootToken : Path.Combine(ToolsRootToken, relative);
        }
        relative = RelativeWithin(trimmed, toolkit);
        if (relative is not null)
        {
            return relative.Length == 0 ? ToolkitRootToken : Path.Combine(ToolkitRootToken, relative);
        }
        return trimmed;
    }

    private static string? RelativeWithin(string path, string root)
    {
        if (path.Length == 0 || root.Length == 0)
        {
            return null;
        }
        try
        {
            var relative = Path.GetRelativePath(Path.GetFullPath(root), Path.GetFullPath(path));
            if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
                Path.IsPathRooted(relative))
            {
                return null;
            }
            return relative == "." ? "" : relative;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>把配置中的路径批量转换为便携变量，返回是否有改动。</summary>
    public static bool MakeConfigPortable(JsonObject config)
    {
        var changed = false;

        void Convert(JsonObject container, string key, bool pathOnly)
        {
            var raw = container[key]?.ToString();
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }
            var portable = pathOnly ? MakePortablePath(raw) : MakePortableText(raw);
            if (portable != raw)
            {
                container[key] = portable;
                changed = true;
            }
        }

        if (config["environment"] is JsonObject environment)
        {
            Convert(environment, "python", true);
            Convert(environment, "java", true);
            foreach (var entry in environment["javaEnvironments"] as JsonArray ?? new JsonArray())
            {
                if (entry is JsonObject item)
                {
                    Convert(item, "path", true);
                }
            }
        }

        foreach (var node in config["items"] as JsonArray ?? new JsonArray())
        {
            if (node is not JsonObject item)
            {
                continue;
            }
            var kind = item["type"]?.ToString() ?? "";
            Convert(item, "command", kind is not ("command" or "url"));
            Convert(item, "launchParams", false);
            Convert(item, "javaProgramParams", false);
        }
        return changed;
    }
}

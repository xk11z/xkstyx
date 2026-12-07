using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace PlutoxShell.Core;

/// <summary>SQLite 配置存储、配置备份与 JSONL 日志（与 Python 版 store.py 同构）。</summary>
public sealed class Store : IDisposable
{
    public const int MaxConfigBytes = 20 << 20;
    private const int MaxConfigBackups = 3;
    private static readonly TimeSpan BackupInterval = TimeSpan.FromMinutes(15);
    private const long MaxLogFileBytes = 5L << 20;
    private const int MaxLogMessage = 8192;
    private const int MaxLogRead = 1000;

    private static readonly JsonSerializerOptions Compact = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private readonly SqliteConnection _db;
    private readonly object _lock = new();
    private readonly object _logLock = new();
    private DateTime _lastBackup = DateTime.MinValue;

    public string DataDir { get; }
    public string LogDir { get; }
    public string BackupDir { get; }

    public Store(string? dataDir = null)
    {
        DataDir = Path.GetFullPath(dataDir ?? PortablePaths.DataDir);
        LogDir = Path.Combine(DataDir, "logs");
        BackupDir = Path.Combine(DataDir, "backups");
        Directory.CreateDirectory(LogDir);
        Directory.CreateDirectory(BackupDir);

        _db = new SqliteConnection($"Data Source={Path.Combine(DataDir, "config.db")};Mode=ReadWriteCreate");
        _db.Open();
        using var cmd = _db.CreateCommand();
        cmd.CommandText =
            "CREATE TABLE IF NOT EXISTS app_state (" +
            "key TEXT PRIMARY KEY, value TEXT NOT NULL, " +
            "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)";
        cmd.ExecuteNonQuery();
        PruneBackups();
    }

    // ----- 配置 ---------------------------------------------------------
    public static JsonObject DefaultConfig() => new()
    {
        ["schemaVersion"] = 1,
        ["categories"] = new JsonArray(),
        ["items"] = new JsonArray(),
        ["defaultCategoryId"] = null,
        ["settings"] = new JsonObject
        {
            ["theme"] = "dark",
            ["themeColor"] = "#165DFF",
            ["layout"] = "grid",
            ["animations"] = true,
            ["appearance"] = new JsonObject
            {
                ["fontSize"] = "normal",
                ["iconSize"] = "normal",
                ["spacing"] = "normal",
            },
            ["desktopBall"] = false,
            ["closeBehavior"] = "ask",
            ["autoMinimizeAfterRun"] = false,
            ["initialSidebarView"] = "all",
            ["showWindowHotkey"] = "Ctrl+Shift+H",
            ["initialWindowWidth"] = 1190,
            ["initialWindowHeight"] = 680,
            ["notificationLevel"] = "all",
            ["autoDiagnosticsOnStartup"] = true,
            ["mcp"] = new JsonObject { ["enabled"] = false, ["port"] = 47114 },
        },
        ["environment"] = new JsonObject
        {
            ["python"] = "",
            ["java"] = "",
            ["toolsRoot"] = "",
            ["javaEnvironments"] = new JsonArray(),
            ["defaultJavaEnvironmentId"] = "",
            ["customPaths"] = new JsonArray(),
        },
        ["sortOrders"] = new JsonObject { ["all"] = new JsonArray(), ["favorites"] = new JsonArray() },
        ["categoryOrder"] = new JsonArray(),
        ["usageStats"] = new JsonObject(),
    };

    public JsonObject Load()
    {
        lock (_lock)
        {
            var raw = ReadRaw();
            if (raw is null)
            {
                var fresh = DefaultConfig();
                WriteRaw(fresh);
                return fresh;
            }
            try
            {
                if (JsonNode.Parse(raw) is not JsonObject config)
                {
                    throw new JsonException("配置根节点必须是对象");
                }
                MergeDefaults(config);
                Validate(config);
                return config;
            }
            catch (Exception)
            {
                WriteRecoveryCopy("corrupt", raw);
                var recovered = LoadLatestBackup();
                if (recovered is not null)
                {
                    WriteRaw(recovered);
                    return recovered;
                }
                var fallback = DefaultConfig();
                WriteRaw(fallback);
                return fallback;
            }
        }
    }

    public void Save(JsonObject config)
    {
        lock (_lock)
        {
            MergeDefaults(config);
            Validate(config);
            var raw = config.ToJsonString(Compact);
            var size = Encoding.UTF8.GetByteCount(raw);
            if (size > MaxConfigBytes)
            {
                throw new InvalidOperationException($"配置过大：{size} bytes（上限 {MaxConfigBytes} bytes）");
            }

            var existing = ReadRaw();
            if (existing is not null && existing != raw && DateTime.UtcNow - _lastBackup >= BackupInterval)
            {
                WriteRecoveryCopy("config", existing);
                _lastBackup = DateTime.UtcNow;
                PruneBackups();
            }
            WriteRawBytes(raw);
        }
    }

    private string? ReadRaw()
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = "SELECT value FROM app_state WHERE key = 'config'";
        return cmd.ExecuteScalar() as string;
    }

    private void WriteRaw(JsonObject config) => WriteRawBytes(config.ToJsonString(Compact));

    private void WriteRawBytes(string raw)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText =
            "INSERT INTO app_state(key, value, updated_at) VALUES('config', $value, CURRENT_TIMESTAMP) " +
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP";
        cmd.Parameters.AddWithValue("$value", raw);
        cmd.ExecuteNonQuery();
    }

    public static void MergeDefaults(JsonObject config)
    {
        MergeMissing(config, DefaultConfig());
        config["schemaVersion"] = 1;
        // 旧版前端曾把快捷键存成布尔值，启动时按默认组合纠正，避免全局快捷键失效
        if (config["settings"] is JsonObject settings &&
            !(settings["showWindowHotkey"] is JsonValue hotkey &&
              hotkey.TryGetValue<string>(out var text) && !string.IsNullOrWhiteSpace(text)))
        {
            settings["showWindowHotkey"] = "Ctrl+Shift+H";
        }
    }

    private static void MergeMissing(JsonObject target, JsonObject defaults)
    {
        foreach (var (key, defaultValue) in defaults.ToList())
        {
            if (!target.TryGetPropertyValue(key, out var current) || current is null)
            {
                target[key] = defaultValue?.DeepClone();
                continue;
            }
            if (current is JsonObject currentObject && defaultValue is JsonObject defaultObject)
            {
                MergeMissing(currentObject, defaultObject);
            }
        }
    }

    public static void Validate(JsonObject config)
    {
        foreach (var key in new[] { "categories", "items", "categoryOrder" })
        {
            if (config[key] is not JsonArray)
            {
                throw new InvalidOperationException($"配置字段 {key} 必须是数组");
            }
        }
        foreach (var key in new[] { "settings", "environment", "sortOrders", "usageStats" })
        {
            if (config[key] is not JsonObject)
            {
                throw new InvalidOperationException($"配置字段 {key} 必须是对象");
            }
        }
    }

    // ----- 备份 ---------------------------------------------------------
    private string WriteRecoveryCopy(string prefix, string data)
    {
        var name = $"{prefix}-{DateTime.Now:yyyyMMdd-HHmmss.fff}.json";
        var target = Path.Combine(BackupDir, name);
        var temp = target + ".tmp";
        File.WriteAllText(temp, data, new UTF8Encoding(false));
        File.Move(temp, target, overwrite: true);
        return name;
    }

    private List<string> BackupNames() =>
        Directory.EnumerateFiles(BackupDir, "config-*.json")
            .Select(Path.GetFileName)
            .Where(name => name is not null && name.StartsWith("config-", StringComparison.Ordinal))
            .Select(name => name!)
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToList();

    private void PruneBackups()
    {
        var names = BackupNames();
        while (names.Count > MaxConfigBackups)
        {
            try
            {
                File.Delete(Path.Combine(BackupDir, names[0]));
            }
            catch (IOException)
            {
                return;
            }
            names.RemoveAt(0);
        }
    }

    private JsonObject? LoadLatestBackup()
    {
        foreach (var name in Enumerable.Reverse(BackupNames()))
        {
            try
            {
                var config = JsonNode.Parse(File.ReadAllText(Path.Combine(BackupDir, name))) as JsonObject;
                if (config is null)
                {
                    continue;
                }
                MergeDefaults(config);
                Validate(config);
                return config;
            }
            catch (Exception)
            {
                continue;
            }
        }
        return null;
    }

    public JsonArray ListBackups()
    {
        lock (_lock)
        {
            var result = new JsonArray();
            foreach (var name in BackupNames())
            {
                var path = Path.Combine(BackupDir, name);
                try
                {
                    var info = new FileInfo(path);
                    if (JsonNode.Parse(File.ReadAllText(path)) is not JsonObject config)
                    {
                        continue;
                    }
                    MergeDefaults(config);
                    Validate(config);
                    result.Add(new JsonObject
                    {
                        ["name"] = name,
                        ["createdAt"] = new DateTimeOffset(info.LastWriteTime).ToString("o", CultureInfo.InvariantCulture),
                        ["size"] = info.Length,
                        ["itemCount"] = (config["items"] as JsonArray)?.Count ?? 0,
                    });
                }
                catch (Exception)
                {
                    continue;
                }
            }
            // 节点已挂在 result 上，直接放进新 JsonArray 会抛“node already has a parent”，需先克隆
            return new JsonArray(result
                .Select(node => node as JsonObject)
                .Where(node => node is not null)
                .OrderByDescending(node => node!["createdAt"]?.GetValue<string>() ?? "", StringComparer.Ordinal)
                .Select(node => node!.DeepClone())
                .ToArray());
        }
    }

    public void CreateBackup(JsonObject config)
    {
        lock (_lock)
        {
            MergeDefaults(config);
            Validate(config);
            WriteRecoveryCopy("config-manual", config.ToJsonString(Compact));
            PruneBackups();
        }
    }

    public JsonObject RestoreBackup(string name)
    {
        lock (_lock)
        {
            name = (name ?? "").Trim();
            if (Path.GetFileName(name) != name ||
                !name.StartsWith("config-", StringComparison.Ordinal) ||
                !name.EndsWith(".json", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("备份名称无效");
            }
            var config = JsonNode.Parse(File.ReadAllText(Path.Combine(BackupDir, name))) as JsonObject
                ?? throw new InvalidOperationException("备份内容无效");
            MergeDefaults(config);
            Validate(config);

            var existing = ReadRaw();
            if (existing is not null)
            {
                WriteRecoveryCopy("config-before-restore", existing);
            }
            WriteRaw(config);
            return config;
        }
    }

    // ----- 日志 ---------------------------------------------------------
    private static string NormalizeLevel(string? level)
    {
        var value = (level ?? "").Trim().ToUpperInvariant();
        return value switch
        {
            "ERROR" => "ERROR",
            "WARN" or "WARNING" => "WARN",
            _ => "INFO",
        };
    }

    private static string NowRfc3339() => DateTimeOffset.Now.ToString("o", CultureInfo.InvariantCulture);

    private static string Flatten(string? text) =>
        (text ?? "").Replace("\r\n", " ⏎ ").Replace("\n", " ⏎ ").Replace("\r", " ⏎ ");

    public void Logf(string level, string message)
    {
        WriteLogEntry(new JsonObject
        {
            ["timestamp"] = NowRfc3339(),
            ["level"] = NormalizeLevel(level),
            ["message"] = (message ?? "").Trim(),
        });
    }

    public void LogRunEvent(string level, string tool, string toolType, string status, string detail)
    {
        var message = $"运行审计 | 武器=\"{tool}\" | 类型={toolType} | 状态={status}";
        if (!string.IsNullOrEmpty(detail))
        {
            message += " | 详情=" + detail;
        }
        WriteLogEntry(new JsonObject
        {
            ["timestamp"] = NowRfc3339(),
            ["level"] = NormalizeLevel(level),
            ["message"] = message,
            ["category"] = "RUN",
            ["tool"] = tool,
            ["toolType"] = toolType,
            ["status"] = status,
            ["detail"] = detail,
        });
    }

    public void WriteLogEntry(JsonObject entry)
    {
        var message = Flatten(entry["message"]?.GetValue<string>()).Trim();
        var detail = Flatten(entry["detail"]?.GetValue<string>()).Trim();
        if (message.Length > MaxLogMessage)
        {
            message = message[..MaxLogMessage] + "…[已截断]";
        }
        if (detail.Length > MaxLogMessage)
        {
            detail = detail[..MaxLogMessage] + "…[已截断]";
        }
        entry["message"] = message;
        if (detail.Length > 0)
        {
            entry["detail"] = detail;
        }
        else
        {
            entry.Remove("detail");
        }

        var line = entry.ToJsonString(Compact) + "\n";
        lock (_logLock)
        {
            AppendLog("runtime", line);
            if (entry["level"]?.GetValue<string>() == "ERROR")
            {
                AppendLog("error", line);
            }
        }
    }

    private void AppendLog(string prefix, string line)
    {
        var data = Encoding.UTF8.GetBytes(line);
        var path = NextLogPath(prefix, data.Length);
        try
        {
            using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            stream.Write(data, 0, data.Length);
        }
        catch (IOException)
        {
            // 日志写入失败不影响主流程
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private string NextLogPath(string prefix, int incoming)
    {
        var baseName = $"{prefix}-{DateTime.Now:yyyy-MM-dd}";
        var segment = 1;
        while (true)
        {
            var suffix = segment == 1 ? "" : $"-{segment}";
            var path = Path.Combine(LogDir, $"{baseName}{suffix}.jsonl");
            if (!File.Exists(path))
            {
                return path;
            }
            try
            {
                if (new FileInfo(path).Length + incoming <= MaxLogFileBytes)
                {
                    return path;
                }
            }
            catch (IOException)
            {
                return path;
            }
            segment++;
        }
    }

    public JsonArray ReadLogs(string level, int limit)
    {
        if (limit <= 0 || limit > MaxLogRead)
        {
            limit = 300;
        }
        var normalized = (level ?? "").Trim().ToUpperInvariant();
        var prefix = normalized == "ERROR" ? "error-" : "runtime-";
        var result = new JsonArray();

        lock (_logLock)
        {
            var names = Directory.EnumerateFiles(LogDir, prefix + "*.jsonl")
                .Select(Path.GetFileName)
                .Where(name => name is not null)
                .Select(name => name!)
                .OrderByDescending(name => name, StringComparer.Ordinal);
            foreach (var name in names)
            {
                string raw;
                try
                {
                    raw = File.ReadAllText(Path.Combine(LogDir, name), Encoding.UTF8);
                }
                catch (IOException)
                {
                    continue;
                }
                var lines = raw.Trim().Split('\n');
                for (var index = lines.Length - 1; index >= 0; index--)
                {
                    if (result.Count >= limit)
                    {
                        return result;
                    }
                    var text = lines[index].Trim();
                    if (text.Length == 0)
                    {
                        continue;
                    }
                    try
                    {
                        if (JsonNode.Parse(text) is JsonObject entry)
                        {
                            if (normalized is not ("ALL" or "") &&
                                entry["level"]?.GetValue<string>() != normalized)
                            {
                                continue;
                            }
                            result.Add(entry);
                        }
                    }
                    catch (JsonException)
                    {
                        continue;
                    }
                }
            }
        }
        return result;
    }

    public int ClearLogs()
    {
        var removed = 0;
        lock (_logLock)
        {
            foreach (var path in Directory.EnumerateFiles(LogDir, "*.jsonl"))
            {
                try
                {
                    File.Delete(path);
                    removed++;
                }
                catch (IOException)
                {
                }
            }
        }
        return removed;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            try
            {
                _db.Dispose();
            }
            catch (Exception)
            {
                // 关闭失败无需处理
            }
        }
    }
}

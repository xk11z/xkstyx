using System.Globalization;
using System.Text.Json.Nodes;

namespace PlutoxShell.Builtin.Native;

/// <summary>原生功能请求。选项保持结构化，不再经过命令行字符串。</summary>
public sealed class NativeScanRequest
{
    public string Feature { get; set; } = "";
    public string Target { get; set; } = "";
    public string Output { get; set; } = "";
    public bool Debug { get; set; }
    public bool SaveResults => OptionBool("save", true);

    /// <summary>全局代理地址；为空表示直连。</summary>
    public string Proxy => Option("proxy", "").Trim();
    public Dictionary<string, JsonNode?> Options { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public static NativeScanRequest FromJson(JsonObject json)
    {
        var request = new NativeScanRequest
        {
            Feature = json["feature"]?.GetValue<string>()?.Trim() ?? "",
            Target = json["target"]?.GetValue<string>()?.Trim() ?? "",
            Output = json["output"]?.GetValue<string>()?.Trim() ?? "",
            Debug = json["debug"]?.GetValue<bool>() ?? false,
        };
        if (json["options"] is JsonObject options)
        {
            foreach (var pair in options)
            {
                request.Options[pair.Key] = pair.Value?.DeepClone();
            }
        }
        return request;
    }

    public string Option(string name, string fallback = "")
    {
        if (!Options.TryGetValue(name, out var node) || node is null) return fallback;
        if (node is JsonValue value)
        {
            if (value.TryGetValue<string>(out var text)) return text;
            return value.ToJsonString().Trim('"');
        }
        return node.ToJsonString();
    }

    public int OptionInt(string name, int fallback, int minimum = int.MinValue, int maximum = int.MaxValue)
    {
        var text = Option(name, fallback.ToString(CultureInfo.InvariantCulture));
        return int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            ? Math.Clamp(value, minimum, maximum)
            : fallback;
    }

    public bool OptionBool(string name, bool fallback = false)
    {
        if (!Options.TryGetValue(name, out var node) || node is null) return fallback;
        if (node is JsonValue value && value.TryGetValue<bool>(out var flag)) return flag;
        return bool.TryParse(Option(name), out var parsed) ? parsed : fallback;
    }
}

public sealed class NativeScanRecord
{
    public string Title { get; set; } = "";
    public string Value { get; set; } = "";
    public string Status { get; set; } = "info";
    public string Detail { get; set; } = "";
    public Dictionary<string, string> Data { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public JsonObject ToJson() => new()
    {
        ["title"] = Title,
        ["value"] = Value,
        ["status"] = Status,
        ["detail"] = Detail,
        ["data"] = new JsonObject(Data.Select(pair => new KeyValuePair<string, JsonNode?>(pair.Key, pair.Value))),
    };
}

public sealed class NativeScanResult
{
    public string Summary { get; set; } = "";
    public List<NativeScanRecord> Records { get; } = [];
    public List<string> Files { get; } = [];
}

public sealed class NativeExecutionContext
{
    private readonly Action<int, string> _progress;
    private readonly Action<string, string> _log;

    public NativeExecutionContext(string jobId, string outputDirectory, Action<int, string> progress, Action<string, string> log)
    {
        JobId = jobId;
        OutputDirectory = outputDirectory;
        _progress = progress;
        _log = log;
    }

    public string JobId { get; }
    public string OutputDirectory { get; }
    public void Progress(int percent, string message) => _progress(Math.Clamp(percent, 0, 100), message);
    public void Log(string message, string level = "info") => _log(level, message);
}

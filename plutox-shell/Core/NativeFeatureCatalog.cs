using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PlutoxShell.Core;

/// <summary>
/// 从内嵌的 builtin-seed.js 中解析内置功能目录（名称、分组、目标类型、参数），
/// 供 MCP 的 list_native_features 使用，避免在 C# 里再维护一份会漂移的元数据。
/// </summary>
public static class NativeFeatureCatalog
{
    private static readonly Regex IdPattern = new(@"\bid:\s*'([^']+)'", RegexOptions.Compiled);
    private static readonly Regex NamePattern = new(@"\bname:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex GroupPattern = new(@"\bgroup:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex TargetPattern = new(@"\btarget:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex DescPattern = new(@"\bdesc:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex KeyPattern = new(@"\bkey:\s*'([^']+)'", RegexOptions.Compiled);
    private static readonly Regex FlagPattern = new(@"\bflag:\s*'([^']+)'", RegexOptions.Compiled);
    private static readonly Regex LabelPattern = new(@"\blabel:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex TypePattern = new(@"\btype:\s*'([^']*)'", RegexOptions.Compiled);
    private static readonly Regex ValuePattern =
        new(@"\bvalue:\s*('([^']*)'|true|false|-?\d+(?:\.\d+)?)", RegexOptions.Compiled);
    private static readonly Regex OptionPair = new(@"\['([^']*)',\s*'([^']*)'\]", RegexOptions.Compiled);
    private static readonly Regex ParamStart = new(@"^\{\s*(?:flag|key):", RegexOptions.Compiled);

    /// <summary>返回内置功能目录；只保留当前已注册的功能 id。</summary>
    public static JsonArray Describe(IEnumerable<string> allowedIds)
    {
        var allowed = allowedIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var text = ReadSeed();
        if (text is null)
        {
            return new JsonArray(allowed.OrderBy(id => id)
                .Select(id => (JsonNode)new JsonObject { ["id"] = id, ["name"] = id })
                .ToArray());
        }

        var features = new List<JsonObject>();
        JsonObject? current = null;
        var parameters = new List<JsonObject>();
        var inParams = false;

        void Flush()
        {
            if (current is null) return;
            current["params"] = new JsonArray(parameters.Select(item => (JsonNode)item.DeepClone()).ToArray());
            features.Add(current);
            current = null;
            parameters.Clear();
            inParams = false;
        }

        foreach (var rawLine in text.Replace("\r", "").Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0) continue;

            var idMatch = IdPattern.Match(line);
            if (idMatch.Success && !inParams)
            {
                Flush();
                var id = idMatch.Groups[1].Value;
                if (!allowed.Contains(id)) continue;
                current = new JsonObject
                {
                    ["id"] = id,
                    ["name"] = NameMatch(line, id),
                };
                var group = GroupPattern.Match(line);
                if (group.Success) current["group"] = group.Groups[1].Value;
                var target = TargetPattern.Match(line);
                if (target.Success) current["target"] = target.Groups[1].Value;
                continue;
            }

            if (current is null) continue;

            if (!inParams)
            {
                var targetMatch = TargetPattern.Match(line);
                if (targetMatch.Success) current["target"] = targetMatch.Groups[1].Value;
                var descMatch = DescPattern.Match(line);
                if (descMatch.Success) current["description"] = descMatch.Groups[1].Value;
                if (line.StartsWith("params:", StringComparison.Ordinal)) inParams = true;
                continue;
            }

            if (line.StartsWith("]", StringComparison.Ordinal))
            {
                inParams = false;
                continue;
            }

            if (!ParamStart.IsMatch(line)) continue;
            var parameter = ParseParam(line);
            if (parameter is not null) parameters.Add(parameter);
        }
        Flush();

        var result = new JsonArray();
        foreach (var feature in features) result.Add(feature);
        return result;
    }

    private static string NameMatch(string line, string fallback)
    {
        var match = NamePattern.Match(line);
        return match.Success && match.Groups[1].Value.Length > 0 ? match.Groups[1].Value : fallback;
    }

    private static JsonObject? ParseParam(string line)
    {
        var keyMatch = KeyPattern.Match(line);
        var flagMatch = FlagPattern.Match(line);
        var key = keyMatch.Success
            ? keyMatch.Groups[1].Value
            : flagMatch.Success ? flagMatch.Groups[1].Value.TrimStart('-') : "";
        if (key.Length == 0) return null;

        var parameter = new JsonObject { ["key"] = key };
        var typeMatch = TypePattern.Match(line);
        if (typeMatch.Success) parameter["type"] = typeMatch.Groups[1].Value;
        var labelMatch = LabelPattern.Match(line);
        if (labelMatch.Success) parameter["label"] = labelMatch.Groups[1].Value;

        var valueMatch = ValuePattern.Match(line);
        if (valueMatch.Success)
        {
            var quoted = valueMatch.Groups[2];
            if (quoted.Success)
                parameter["default"] = quoted.Value;
            else if (valueMatch.Groups[1].Value is "true" or "false")
                parameter["default"] = valueMatch.Groups[1].Value == "true";
            else if (int.TryParse(valueMatch.Groups[1].Value, out var integer))
                parameter["default"] = integer;
            else if (double.TryParse(valueMatch.Groups[1].Value, out var number))
                parameter["default"] = number;
        }

        if (line.Contains("advanced: true", StringComparison.Ordinal)) parameter["advanced"] = true;

        var options = OptionPair.Matches(line);
        if (options.Count > 0)
        {
            var array = new JsonArray();
            foreach (Match option in options)
            {
                array.Add(new JsonObject
                {
                    ["value"] = option.Groups[1].Value,
                    ["label"] = option.Groups[2].Value,
                });
            }
            parameter["options"] = array;
        }
        return parameter;
    }

    private static string? ReadSeed()
    {
        try
        {
            using var stream = EmbeddedWeb.Open("js/builtin-seed.js");
            if (stream is null) return null;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            return reader.ReadToEnd();
        }
        catch (Exception)
        {
            return null;
        }
    }
}

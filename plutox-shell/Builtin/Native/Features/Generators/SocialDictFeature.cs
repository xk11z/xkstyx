using System.Globalization;
using System.Numerics;
using System.Text.Json.Nodes;

namespace PlutoxShell.Builtin.Native.Features.Generators;

/// <summary>pydictor 核心生成规则的 .NET 原生可视化封装，不启动 Python 或外部进程。</summary>
public sealed class SocialDictFeature : INativeFeature
{
    private static readonly HashSet<string> Modes = new(StringComparer.OrdinalIgnoreCase)
    {
        "sedb", "base", "char", "chunk", "extend", "conf", "pid4", "pid6", "pid8", "birthday"
    };

    private static readonly Dictionary<string, string> ModeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sedb"] = "社工信息组合", ["base"] = "基础字符", ["char"] = "自定义字符",
        ["chunk"] = "Chunk 组合", ["extend"] = "种子扩展", ["conf"] = "模板表达式",
        ["pid4"] = "身份证后 4 位", ["pid6"] = "身份证后 6 位", ["pid8"] = "身份证后 8 位",
        ["birthday"] = "生日范围",
    };

    public string Id => "socialdict";

    public async Task<NativeScanResult> ExecuteAsync(
        NativeScanRequest request,
        NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var options = ParseOptions(request);
        cancellationToken.ThrowIfCancellationRequested();
        SocialDictPipeline.Validate(options);

        context.Progress(2, "正在估算候选规模");
        var estimate = SocialDictRules.Estimate(options);
        if (estimate > options.MaxCandidates)
            throw new InvalidOperationException($"预计产生 {estimate} 个候选，超过上限 {options.MaxCandidates:N0}；请缩小范围或调整最大候选数");

        var outputPath = ResolveOutputPath(request.Output, context.OutputDirectory);
        var result = new NativeScanResult();
        context.Progress(5, $"开始生成 {ModeNames[options.Mode]}字典");
        var written = await SocialDictPipeline.WriteAsync(
            SocialDictRules.Generate(options), options, outputPath, context, estimate, cancellationToken).ConfigureAwait(false);

        result.Files.Add(outputPath);
        var size = new FileInfo(outputPath).Length;
        var suffix = written.Truncated ? "，已达到输出限额并停止" : "";
        result.Summary = $"{ModeNames[options.Mode]}字典已生成 {written.Lines:N0} 行，{FormatSize(size)}{suffix}";
        result.Records.Add(new NativeScanRecord
        {
            Title = "生成统计",
            Value = $"{written.Lines:N0} 行 / {FormatSize(size)}",
            Status = written.Truncated ? "warning" : "success",
            Detail = $"模式={options.Mode}，处理候选={written.Processed:N0}，过滤或去重={written.Skipped:N0}，预估上限={estimate}",
            Data =
            {
                ["mode"] = options.Mode,
                ["estimated"] = estimate.ToString(CultureInfo.InvariantCulture),
                ["processed"] = written.Processed.ToString(CultureInfo.InvariantCulture),
                ["lines"] = written.Lines.ToString(CultureInfo.InvariantCulture),
                ["bytes"] = size.ToString(CultureInfo.InvariantCulture),
                ["truncated"] = written.Truncated.ToString(),
                ["path"] = outputPath,
            },
        });
        result.Records.Add(new NativeScanRecord
        {
            Title = "样例预览（最多 5 条）",
            Value = written.Samples.Count > 0 ? string.Join(Environment.NewLine, written.Samples) : "没有候选通过当前过滤条件",
            Status = "code",
        });
        result.Records.Add(new NativeScanRecord
        {
            Title = "输出文件",
            Value = outputPath,
            Status = "success",
            Detail = "UTF-8 无 BOM，一行一个候选；点击下面文件按钮可直接打开",
        });
        context.Progress(100, "字典生成完成");
        context.Log($"字典已保存：{outputPath}（{written.Lines:N0} 行）", "success");
        return result;
    }

    internal static SocialDictOptions ParseOptions(NativeScanRequest request)
    {
        var mode = request.Option("mode", "sedb").Trim().ToLowerInvariant();
        if (!Modes.Contains(mode)) throw new InvalidOperationException("请选择有效的字典生成模式");
        var options = new SocialDictOptions
        {
            Mode = mode,
            BaseType = request.Option("base-type", "d").Trim(),
            Characters = request.Option("chars"),
            GenerationMin = ReadInt(request, "min-length", 1, 0, 32),
            GenerationMax = ReadInt(request, "max-length", 4, 0, 32),
            StartDate = request.Option("start-date", "19900101").Trim(),
            EndDate = request.Option("end-date", "19900101").Trim(),
            Sex = request.Option("sex", "all").Trim().ToLowerInvariant(),
            Level = ReadInt(request, "level", 3, 1, 5),
            ExtendPrefix = request.Option("extend-prefix"),
            ExtendMiddle = request.Option("extend-middle"),
            ExtendSuffix = request.Option("extend-suffix"),
            Head = request.Option("head"),
            Tail = request.Option("tail"),
            Encode = request.Option("encode", "none").Trim().ToLowerInvariant(),
            FilterLength = request.OptionBool("filter-length"),
            FilterMin = ReadInt(request, "filter-min", 0, 0, 10000),
            FilterMax = ReadInt(request, "filter-max", 64, 0, 10000),
            OccurLetter = request.Option("occur-letter", "<=99").Trim(),
            OccurDigital = request.Option("occur-digital", "<=99").Trim(),
            OccurSpecial = request.Option("occur-special", "<=99").Trim(),
            TypesLetter = request.Option("types-letter", ">=0").Trim(),
            TypesDigital = request.Option("types-digital", ">=0").Trim(),
            TypesSpecial = request.Option("types-special", ">=0").Trim(),
            Regex = request.Option("regex", ".*?"),
            MaxCandidates = ReadInt(request, "max-candidates", 1_000_000, 1, 10_000_000),
            MaxLines = ReadInt(request, "max-lines", 100_000, 1, 1_000_000),
            MaxFileBytes = (long)ReadInt(request, "max-file-mb", 64, 1, 1024) * 1024 * 1024,
            Dedup = request.OptionBool("dedup", true),
        };
        if (options.GenerationMin > options.GenerationMax)
            throw new InvalidOperationException("生成最小长度不能大于最大长度");
        if (options.FilterMin > options.FilterMax)
            throw new InvalidOperationException("过滤最小长度不能大于最大长度");
        if (!SocialDictRules.BaseCharsets.ContainsKey(options.BaseType))
            throw new InvalidOperationException("基础字符类型无效");
        if (options.Sex is not ("all" or "m" or "f")) throw new InvalidOperationException("身份证顺序码性别选项无效");

        options.LeetCodes.AddRange(ParseLeet(request.Option("leet")));
        options.Chunks.AddRange(ParseLines(request.Option("chunks"), splitComma: true));
        options.Seeds.AddRange(ReadSeeds(request.Option("seeds")));
        options.Conf = ReadConf(request.Option("conf"));
        if (mode == "char" && options.Characters.Length == 0) throw new InvalidOperationException("自定义字符不能为空");
        if (mode == "chunk" && options.Chunks.Count < 2) throw new InvalidOperationException("Chunk 组合至少需要两个非空片段");
        if (mode == "extend" && options.Seeds.Count == 0) throw new InvalidOperationException("种子扩展至少需要一个种子或有效种子文件");
        if (mode == "conf" && string.IsNullOrWhiteSpace(options.Conf)) throw new InvalidOperationException("模板表达式或配置文件路径不能为空");
        if (mode == "birthday")
        {
            options.Start = ParseDate(options.StartDate, "开始日期");
            options.End = ParseDate(options.EndDate, "结束日期");
            if (options.Start > options.End) throw new InvalidOperationException("开始日期不能晚于结束日期");
        }

        ParseSocial(request.Option("social", "[]"), options.Social);
        foreach (var date in options.Social["birth"].Concat(options.Social["otherdate"]))
            _ = ParseDate(date, "社工日期");
        if (options.Social["idcard"].Any(value => value.Length < 15))
            throw new InvalidOperationException("身份证号长度至少为 15 位");

        var selected = request.Option("rules", "all").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (selected.Length == 0 || selected.Any(x => x.Equals("all", StringComparison.OrdinalIgnoreCase)))
            options.Rules.UnionWith(SocialDictRules.RuleNames);
        else
        {
            foreach (var rule in selected)
            {
                var normalized = rule.ToLowerInvariant();
                if (!SocialDictRules.RuleNames.Contains(normalized)) throw new InvalidOperationException($"未知 SEDB 规则：{rule}");
                options.Rules.Add(normalized);
            }
        }
        return options;
    }

    private static int ReadInt(NativeScanRequest request, string name, int fallback, int minimum, int maximum)
    {
        var text = request.Option(name, fallback.ToString(CultureInfo.InvariantCulture)).Trim();
        if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) || value < minimum || value > maximum)
            throw new InvalidOperationException($"参数 {name} 必须是 {minimum} 到 {maximum} 之间的整数");
        return value;
    }

    private static IReadOnlyList<int> ParseLeet(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Array.Empty<int>();
        var result = new List<int>();
        foreach (var part in text.Split(new[] { ',', ' ', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!int.TryParse(part, out var code) || !(code is >= 0 and <= 2 or >= 11 and <= 19 or >= 21 and <= 29))
                throw new InvalidOperationException("leet 仅支持 0、1、2、11-19、21-29");
            result.Add(code);
        }
        return result.Distinct().ToArray();
    }

    private static IReadOnlyList<string> ParseLines(string text, bool splitComma = false)
    {
        if (string.IsNullOrWhiteSpace(text)) return Array.Empty<string>();
        var lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (splitComma && lines.Length == 1 && lines[0].Contains(','))
            lines = lines[0].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return lines.Where(x => x.Length > 0).ToArray();
    }

    private static IReadOnlyList<string> ReadSeeds(string text)
    {
        var result = new List<string>();
        foreach (var line in ParseLines(text))
        {
            if (File.Exists(line)) result.AddRange(File.ReadLines(line).Select(x => x.Trim()).Where(x => x.Length > 0));
            else result.Add(line);
        }
        return result;
    }

    private static string ReadConf(string text)
    {
        if (!string.IsNullOrWhiteSpace(text) && File.Exists(text.Trim()))
            return string.Join('\n', File.ReadLines(text.Trim()).Where(line => !line.TrimStart().StartsWith('#')));
        return text;
    }

    private static void ParseSocial(string json, Dictionary<string, List<string>> fields)
    {
        if (string.IsNullOrWhiteSpace(json)) return;
        JsonNode? root;
        try { root = JsonNode.Parse(json); }
        catch (Exception error) { throw new InvalidOperationException("社工信息格式无效", error); }
        if (root is not JsonArray rows) throw new InvalidOperationException("社工信息必须是动态行数组");
        foreach (var row in rows)
        {
            string key, value;
            if (row is JsonObject item)
            {
                key = item["key"]?.GetValue<string>()?.Trim().ToLowerInvariant() ?? "";
                value = item["value"]?.GetValue<string>()?.Trim() ?? "";
            }
            else if (row is JsonArray pair && pair.Count >= 2)
            {
                key = pair[0]?.GetValue<string>()?.Trim().ToLowerInvariant() ?? "";
                value = pair[1]?.GetValue<string>()?.Trim() ?? "";
            }
            else throw new InvalidOperationException("社工信息行必须包含信息类型和值");
            if (string.IsNullOrWhiteSpace(value)) continue;
            if (!fields.TryGetValue(key, out var values)) throw new InvalidOperationException($"不支持的社工信息类型：{key}");
            values.Add(value);
        }
    }

    private static DateTime ParseDate(string value, string name)
    {
        if (!DateTime.TryParseExact(value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
            throw new InvalidOperationException($"{name}必须是有效的 YYYYMMDD 日期");
        return date;
    }

    private static string ResolveOutputPath(string requested, string fallback)
    {
        var fileName = $"socialdict_{DateTime.Now:yyyyMMdd_HHmmss}.txt";
        if (string.IsNullOrWhiteSpace(requested)) return Path.Combine(fallback, fileName);
        requested = Path.GetFullPath(requested.Trim());
        if (Directory.Exists(requested) || requested.EndsWith(Path.DirectorySeparatorChar) || requested.EndsWith(Path.AltDirectorySeparatorChar))
            return Path.Combine(requested, fileName);
        return string.IsNullOrEmpty(Path.GetExtension(requested)) ? requested + ".txt" : requested;
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        >= 1024 * 1024 => $"{bytes / 1024d / 1024d:F2} MB",
        >= 1024 => $"{bytes / 1024d:F1} KB",
        _ => $"{bytes} B",
    };
}

internal sealed class SocialDictOptions
{
    public string Mode { get; set; } = "sedb";
    public string BaseType { get; set; } = "d";
    public string Characters { get; set; } = "";
    public int GenerationMin { get; set; } = 1;
    public int GenerationMax { get; set; } = 4;
    public List<string> Chunks { get; } = [];
    public List<string> Seeds { get; } = [];
    public string Conf { get; set; } = "";
    public string StartDate { get; set; } = "";
    public string EndDate { get; set; } = "";
    public DateTime Start { get; set; }
    public DateTime End { get; set; }
    public string Sex { get; set; } = "all";
    public Dictionary<string, List<string>> Social { get; } =
        SocialDictRules.FieldNames.ToDictionary(name => name, _ => new List<string>(), StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int Level { get; set; } = 3;
    public List<int> LeetCodes { get; } = [];
    public string ExtendPrefix { get; set; } = "";
    public string ExtendMiddle { get; set; } = "";
    public string ExtendSuffix { get; set; } = "";
    public string Head { get; set; } = "";
    public string Tail { get; set; } = "";
    public string Encode { get; set; } = "none";
    public bool FilterLength { get; set; }
    public int FilterMin { get; set; }
    public int FilterMax { get; set; } = 64;
    public string OccurLetter { get; set; } = "<=99";
    public string OccurDigital { get; set; } = "<=99";
    public string OccurSpecial { get; set; } = "<=99";
    public string TypesLetter { get; set; } = ">=0";
    public string TypesDigital { get; set; } = ">=0";
    public string TypesSpecial { get; set; } = ">=0";
    public string Regex { get; set; } = ".*?";
    public int MaxCandidates { get; set; } = 1_000_000;
    public int MaxLines { get; set; } = 100_000;
    public long MaxFileBytes { get; set; } = 64L * 1024 * 1024;
    public bool Dedup { get; set; } = true;
}

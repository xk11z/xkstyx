using System.Globalization;
using System.Text.Json;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>地图 API Key 归属识别与有效性验证，覆盖腾讯、高德、百度与天地图。</summary>
public sealed class MapKeyFeature : INativeFeature
{
    private const string Tencent = "腾讯地图";
    private const string Amap = "高德地图";
    private const string Baidu = "百度地图";
    private const string Tianditu = "天地图";

    /// <summary>各平台固定的轻量逆地理编码接口，{0} 为经过转义的 Key。</summary>
    private static readonly (string Name, string Url)[] Platforms =
    [
        (Tencent, "https://apis.map.qq.com/ws/geocoder/v1?location=39.9087,116.3975&key={0}"),
        (Amap, "https://restapi.amap.com/v3/geocode/regeo?location=116.3975,39.9087&key={0}"),
        (Baidu, "https://api.map.baidu.com/reverse_geocoding/v3/?ak={0}&output=json&location=39.9087,116.3975"),
        (Tianditu, "https://api.tianditu.gov.cn/geocoder?postStr=%7B%22lon%22%3A116.3975%2C%22lat%22%3A39.9087%2C%22ver%22%3A1%7D&type=geocode&tk={0}"),
    ];

    public string Id => "mapkey";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var key = request.Option("key").Trim();
        if (string.IsNullOrWhiteSpace(key)) key = request.Target.Trim();
        if (string.IsNullOrWhiteSpace(key)) throw new InvalidOperationException("请填写地图 API Key");
        var timeout = request.OptionInt("timeout", 8, 1, 30);
        var masked = MaskKey(key);
        var result = new NativeScanResult();
        context.Progress(5, $"开始验证地图 API Key {masked}");
        context.Log($"开始验证地图 API Key {masked}，依次检测腾讯地图、高德地图、百度地图、天地图");

        // 各平台独立请求，单个平台异常只影响自身记录。
        var tasks = Platforms
            .Select(platform => CheckAsync(platform.Name, platform.Url, key, masked, timeout, cancellationToken))
            .ToArray();
        var records = await Task.WhenAll(tasks).ConfigureAwait(false);
        result.Records.AddRange(records);

        foreach (var record in records.Where(record => record.Status == "error"))
            context.Log($"{record.Title} 请求异常：{record.Detail}", "warn");

        var path = await NativeOutput.WriteCsvAsync(request, context, "mapkey-check",
            ["platform", "valid", "code", "message"],
            records.Select(record => (IEnumerable<object?>)
            [
                record.Data.GetValueOrDefault("platform", ""),
                record.Data.GetValueOrDefault("valid", ""),
                record.Data.GetValueOrDefault("code", ""),
                record.Data.GetValueOrDefault("message", ""),
            ]), cancellationToken).ConfigureAwait(false);
        result.Files.Add(path);

        var valid = records
            .Where(record => record.Data.GetValueOrDefault("valid") == "true")
            .Select(record => record.Title)
            .ToArray();
        result.Summary = valid.Length switch
        {
            0 => "未识别到有效地图 Key",
            1 => $"识别为{valid[0]} Key，接口可用",
            _ => "同时被多个平台接受（可能为通用 Key）",
        };
        context.Progress(100, result.Summary);
        context.Log(path.Length > 0 ? $"验证结果已保存：{path}" : result.Summary, "success");
        return result;
    }

    private static async Task<NativeScanRecord> CheckAsync(string platform, string urlTemplate, string key,
        string masked, int timeout, CancellationToken cancellationToken)
    {
        var record = new NativeScanRecord { Title = platform };
        record.Data["platform"] = platform;
        var url = string.Format(CultureInfo.InvariantCulture, urlTemplate, Uri.EscapeDataString(key));
        try
        {
            var response = await NativeHttp.GetAsync(url, null, false, timeout, cancellationToken).ConfigureAwait(false);
            var (valid, code, message) = Judge(platform, response.StatusCode, response.Text);
            record.Value = valid ? "有效" : "无效";
            record.Status = valid ? "success" : "info";
            record.Detail = Truncate(Sanitize(
                $"HTTP {response.StatusCode} · 返回码 {code} · {message}", key, masked), 200);
            record.Data["valid"] = valid ? "true" : "false";
            record.Data["code"] = code;
            record.Data["message"] = Sanitize(message, key, masked);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            var detail = error is OperationCanceledException
                ? $"请求超时（{timeout} 秒）"
                : Sanitize(error.Message, key, masked);
            record.Value = "无效";
            record.Status = "error";
            record.Detail = Truncate(detail, 200);
            record.Data["valid"] = "false";
            record.Data["code"] = "network_error";
            record.Data["message"] = record.Detail;
        }
        return record;
    }

    private static (bool Valid, string Code, string Message) Judge(string platform, int httpStatus, string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return (false, "empty", $"HTTP {httpStatus} 未返回内容，按平台不匹配处理");
        JsonDocument document;
        try { document = JsonDocument.Parse(text); }
        catch (JsonException) { return (false, "parse_error", "响应不是有效 JSON，按平台不匹配处理"); }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return (false, "parse_error", "响应不是 JSON 对象，按平台不匹配处理");
            return platform switch
            {
                Tencent => JudgeTencent(root),
                Amap => JudgeAmap(root),
                Baidu => JudgeBaidu(root),
                Tianditu => JudgeTianditu(root),
                _ => (false, "unknown", "未知平台"),
            };
        }
    }

    private static (bool Valid, string Code, string Message) JudgeTencent(JsonElement root)
    {
        var code = Raw(root, "status");
        var message = Raw(root, "message");
        return code switch
        {
            "0" => (true, code, Default(message, "逆地理编码查询成功")),
            "311" or "110" or "111" => (false, code, Default(message, "Key 无效或未授权")),
            _ => (false, Default(code, "unknown"), Default(message, "接口返回不可用状态")),
        };
    }

    private static (bool Valid, string Code, string Message) JudgeAmap(JsonElement root)
    {
        var status = Raw(root, "status");
        var infoCode = Raw(root, "infocode");
        var info = Raw(root, "info");
        if (status == "1") return (true, Default(infoCode, status), Default(info, "逆地理编码查询成功"));
        return infoCode switch
        {
            "10001" => (false, infoCode, "Key 无效"),
            "10003" => (false, infoCode, Default(info, "日配额已超限")),
            "10044" => (false, infoCode, Default(info, "日调用量已超限")),
            _ => (false, Default(infoCode, Default(status, "unknown")), Default(info, "接口返回不可用状态")),
        };
    }

    private static (bool Valid, string Code, string Message) JudgeBaidu(JsonElement root)
    {
        var status = Raw(root, "status");
        var message = Default(Raw(root, "message"), Raw(root, "msg"));
        return status switch
        {
            "0" => (true, status, Default(message, "逆地理编码查询成功")),
            "5" or "302" or "401" => (false, status, Default(message, "Key 无效或权限不足")),
            _ => (false, Default(status, "unknown"), Default(message, "接口返回不可用状态")),
        };
    }

    private static (bool Valid, string Code, string Message) JudgeTianditu(JsonElement root)
    {
        var code = Raw(root, "error_code");
        var message = Default(Raw(root, "msg"), Raw(root, "message"));
        return code == "0"
            ? (true, code, Default(message, "逆地理编码查询成功"))
            : (false, Default(code, "unknown"), Default(message, "Key 无效"));
    }

    /// <summary>读取 JSON 字段的原始文本，兼容字符串与数字两种返回形式。</summary>
    private static string Raw(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value)) return "";
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Null or JsonValueKind.Undefined => "",
            _ => value.GetRawText(),
        };
    }

    private static string Default(string value, string fallback) => string.IsNullOrWhiteSpace(value) ? fallback : value;

    /// <summary>长度大于等于 8 时保留前 4 位与后 4 位，其余全部打码。</summary>
    private static string MaskKey(string key) => key.Length >= 8 ? key[..4] + "****" + key[^4..] : "****";

    /// <summary>防止接口回显的完整 Key 出现在记录、日志或 CSV 中。</summary>
    private static string Sanitize(string text, string key, string masked) =>
        string.IsNullOrEmpty(text) || string.IsNullOrEmpty(key)
            ? text
            : text.Replace(key, masked, StringComparison.Ordinal);

    private static string Truncate(string text, int limit) => text.Length <= limit ? text : text[..limit];
}

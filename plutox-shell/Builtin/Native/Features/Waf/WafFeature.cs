using System.Globalization;
using System.Net;
using System.Text;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Waf;

/// <summary>WAF 模块专用响应，额外保留共享模型未包含的 HTTP 原因短语。</summary>
public sealed class WafHttpResponse
{
    public required Uri Uri { get; init; }
    public required int StatusCode { get; init; }
    public required string ReasonPhrase { get; init; }
    public required byte[] Body { get; init; }
    public required IReadOnlyDictionary<string, string> Headers { get; init; }
    public string Text => Encoding.UTF8.GetString(Body);
    public int Length => Text.Length;
    public string Header(string name) => Headers.TryGetValue(name, out var value) ? value : "";
}

/// <summary>进程内 HTTP 采集器；配置与共享 NativeHttp 一致，不启动外部进程。</summary>
internal static class WafHttp
{
    private static HttpClient Redirecting => NativeHttp.Redirecting;

    public static async Task<WafHttpResponse> GetAsync(Uri uri, bool includeUserAgent, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 300)));
        using var message = new HttpRequestMessage(HttpMethod.Get, uri);
        if (includeUserAgent) message.Headers.TryAddWithoutValidation("User-Agent", NativeHttp.DefaultUserAgent);
        using var response = await Redirecting.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in response.Headers) headers[pair.Key] = string.Join(", ", pair.Value);
        foreach (var pair in response.Content.Headers) headers[pair.Key] = string.Join(", ", pair.Value);
        return new WafHttpResponse
        {
            Uri = response.RequestMessage?.RequestUri ?? uri,
            StatusCode = (int)response.StatusCode,
            ReasonPhrase = response.ReasonPhrase ?? "",
            Body = body,
            Headers = headers,
        };
    }
}

/// <summary>WAF 识别、链式载荷改写及逐项绕过验证。</summary>
public sealed class WafFeature : INativeFeature
{
    public const string XssPayload = "<script>alert(\"XSS\");</script>";
    public const string SqlPayload = "UNION SELECT ALL FROM information_schema AND \" or SLEEP(5) or \"";
    public const string LfiPayload = "../../etc/passwd";

    public string Id => "waf";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var mode = request.Option("waf-mode", "identify").Trim().ToLowerInvariant();
        return mode switch
        {
            "identify" => await IdentifyAsync(request, context, cancellationToken).ConfigureAwait(false),
            "tamper" => Tamper(request, context),
            "bypass" => await BypassAsync(request, context, cancellationToken).ConfigureAwait(false),
            "probe" => await ProbeAsync(request, context, cancellationToken).ConfigureAwait(false),
            _ => throw new InvalidOperationException("waf-mode 仅支持 identify、tamper、bypass、probe"),
        };
    }

    /// <summary>主动探测：逐类发送攻击载荷，根据状态码与响应差异判断拦截行为。</summary>
    private static async Task<NativeScanResult> ProbeAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        if (!request.OptionBool("confirm"))
            throw new InvalidOperationException("probe 会向目标发送攻击载荷，必须显式设置 options.confirm=true");
        var target = NativeHttp.Url(request.Target);
        var timeout = request.OptionInt("timeout", 10, 1, 300);
        context.Progress(10, "发送正常基线请求");
        var normal = await WafHttp.GetAsync(target, true, timeout, cancellationToken).ConfigureAwait(false);
        var parameter = RandomParameter();
        var cases = new (string Name, string Payload)[]
        {
            ("SQL 注入", SqlPayload),
            ("XSS", XssPayload),
            ("路径遍历", LfiPayload),
            ("命令注入", ";cat /etc/passwd"),
        };
        var result = new NativeScanResult();
        var blocked = 0;
        var failed = 0;
        var index = 0;
        foreach (var item in cases)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var uri = WithParameters(target, (parameter, item.Payload));
            try
            {
                var response = await WafHttp.GetAsync(uri, true, timeout, cancellationToken).ConfigureAwait(false);
                var filtered = response.StatusCode is 403 or 406 or 419 or 429 or 501 or 503
                    || (response.StatusCode == normal.StatusCode && response.Text != normal.Text && response.Length < normal.Length / 2);
                if (filtered) blocked++;
                result.Records.Add(new NativeScanRecord
                {
                    Title = item.Name, Value = uri.ToString(), Status = filtered ? "warning" : "info",
                    Detail = $"HTTP {response.StatusCode} · {response.Length} 字节" + (filtered ? " · 疑似拦截" : " · 未拦截"),
                    Data = { ["type"] = item.Name, ["status"] = response.StatusCode.ToString(), ["blocked"] = filtered.ToString(), ["length"] = response.Length.ToString() },
                });
                context.Log($"{item.Name}：HTTP {response.StatusCode}" + (filtered ? "，疑似拦截" : "，未拦截"), filtered ? "warning" : "success");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or OperationCanceledException)
            {
                failed++;
                result.Records.Add(new NativeScanRecord { Title = item.Name, Value = uri.ToString(), Status = "error", Detail = error.Message });
            }
            index++;
            context.Progress(10 + index * 90 / cases.Length, $"主动探测 {index}/{cases.Length}");
        }
        result.Summary = $"发送 {cases.Length} 类攻击载荷，疑似拦截 {blocked} 类" + (failed > 0 ? $"，失败 {failed} 类" : "") + (blocked == 0 && failed < cases.Length ? "，未发现拦截行为" : "");
        return result;
    }

    private static async Task<NativeScanResult> IdentifyAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var target = NativeHttp.Url(request.Target);
        var timeout = request.OptionInt("timeout", 10, 1, 300);
        var requests = 0;
        context.Progress(10, "发送正常请求");
        var normal = await WafHttp.GetAsync(target, true, timeout, cancellationToken).ConfigureAwait(false);
        requests++;
        context.Progress(30, "发送 XSS 与 SQLi 集中攻击请求");
        var parameter = RandomParameter();
        var attackUri = WithParameters(target, (parameter, XssPayload), (parameter + "2", SqlPayload));
        var attack = await WafHttp.GetAsync(attackUri, true, timeout, cancellationToken).ConfigureAwait(false);
        requests++;
        var inspection = new WafInspection { Normal = normal, Attack = attack };
        var detected = new List<WafSignature>();
        var index = 0;
        foreach (var signature in WafSignatures.All)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (signature.Matches(inspection)) detected.Add(signature);
            index++;
            if (index % 24 == 0) context.Progress(30 + index * 45 / WafSignatures.SignatureCount, $"正在匹配 WAF 签名（{index}/{WafSignatures.SignatureCount}）");
        }

        var result = new NativeScanResult();
        foreach (var signature in detected)
        {
            result.Records.Add(new NativeScanRecord
            {
                Title = signature.Product,
                Value = signature.Id,
                Status = "warning",
                Detail = "源插件的完整检测条件已命中",
                Data = { ["plugin"] = signature.Id, ["product"] = signature.Product },
            });
        }

        if (detected.Count == 0)
        {
            context.Progress(80, "执行通用响应差异检测");
            var noUserAgent = await WafHttp.GetAsync(target, false, timeout, cancellationToken).ConfigureAwait(false);
            requests++;
            foreach (var reason in GenericReasons(normal, attack, noUserAgent))
                result.Records.Add(new NativeScanRecord { Title = "疑似 WAF（通用检测）", Value = reason, Status = "warning" });
        }

        AddResponseData(result, normal, attack, WafSignatures.SignatureCount, requests);
        result.Summary = detected.Count > 0
            ? $"检测到 {detected.Count} 条 WAF 签名，共匹配 {WafSignatures.SignatureCount} 条规则"
            : result.Records.Any(record => record.Title.StartsWith("疑似 WAF", StringComparison.Ordinal))
                ? "未发现具体厂商签名，通用检测发现疑似 WAF 行为"
                : $"未检测到 WAF，已完整匹配 {WafSignatures.SignatureCount} 条规则";
        context.Progress(100, result.Summary);
        return result;
    }

    private static NativeScanResult Tamper(NativeScanRequest request, NativeExecutionContext context)
    {
        var payload = ResolvePayload(request);
        var names = request.Option("tampers").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (names.Length == 0)
            throw new InvalidOperationException($"请通过 tampers 指定逗号分隔的变换器名称；当前共 {WafTampers.TamperCount} 个可用变换器");
        var options = StructuredOptions(request);
        var result = new NativeScanResult();
        var current = payload;
        for (var index = 0; index < names.Length; index++)
        {
            context.Progress(10 + (index + 1) * 80 / names.Length, $"应用 {names[index]}");
            current = WafTampers.Apply(current, [names[index]], options);
            result.Records.Add(new NativeScanRecord
            {
                Title = $"第 {index + 1} 步：{names[index]}",
                Value = current,
                Status = "code",
                Data = { ["tamper"] = names[index], ["step"] = (index + 1).ToString(CultureInfo.InvariantCulture) },
            });
        }
        result.Records.Add(new NativeScanRecord
        {
            Title = "链式改写结果",
            Value = current,
            Status = "success",
            Detail = "严格按 tampers 选项中的顺序执行",
            Data = { ["original"] = payload, ["tampers"] = string.Join(",", names), ["steps"] = names.Length.ToString(CultureInfo.InvariantCulture) },
        });
        result.Summary = $"已按顺序应用 {names.Length} 个 tamper";
        context.Progress(100, result.Summary);
        return result;
    }

    private static async Task<NativeScanResult> BypassAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var target = NativeHttp.Url(request.Target);
        var timeout = request.OptionInt("timeout", 10, 1, 300);
        var requests = 0;
        context.Progress(5, "建立正常与攻击响应基线");
        var normal = await WafHttp.GetAsync(target, true, timeout, cancellationToken).ConfigureAwait(false);
        requests++;
        var parameter = RandomParameter();
        var attack = await WafHttp.GetAsync(WithParameters(target, (parameter, XssPayload), (parameter + "2", SqlPayload)), true, timeout, cancellationToken).ConfigureAwait(false);
        requests++;
        var inspection = new WafInspection { Normal = normal, Attack = attack };
        var detected = WafSignatures.All.FirstOrDefault(signature => signature.Matches(inspection));
        var generic = new List<string>();
        if (detected is null)
        {
            var noUserAgent = await WafHttp.GetAsync(target, false, timeout, cancellationToken).ConfigureAwait(false);
            requests++;
            generic = GenericReasons(normal, attack, noUserAgent);
            if (generic.Count == 0)
            {
                var clean = new NativeScanResult { Summary = "未检测到 WAF，无需执行绕过验证" };
                AddResponseData(clean, normal, attack, WafSignatures.SignatureCount, requests);
                context.Progress(100, clean.Summary);
                return clean;
            }
        }

        var payload = ResolvePayload(request);
        var selected = request.Option("tampers").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var tampers = selected.Length == 0 ? WafTampers.All : selected.Select(name =>
        {
            var tamper = WafTampers.All.FirstOrDefault(item => item.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            return tamper ?? throw new InvalidOperationException($"未知 tamper：{name}");
        }).ToArray();
        var options = StructuredOptions(request);
        var result = new NativeScanResult();
        result.Records.Add(new NativeScanRecord
        {
            Title = "拦截基线",
            Value = detected?.Product ?? "疑似 WAF（通用检测）",
            Status = "warning",
            Detail = string.Join("；", generic),
            Data = { ["status_code"] = attack.StatusCode.ToString(CultureInfo.InvariantCulture), ["length"] = attack.Length.ToString(CultureInfo.InvariantCulture), ["payload"] = payload },
        });

        var tested = 0;
        var succeeded = 0;
        for (var index = 0; index < tampers.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var tamper = tampers[index];
            context.Progress(10 + (index + 1) * 85 / tampers.Count, $"验证 {tamper.Name}（{index + 1}/{tampers.Count}）");
            string changed;
            try { changed = tamper.Transform(payload, options); }
            catch (Exception exception)
            {
                result.Records.Add(ErrorRecord(tamper.Name, exception));
                continue;
            }
            if (changed == payload)
            {
                result.Records.Add(new NativeScanRecord { Title = tamper.Name, Value = changed, Status = "info", Detail = "变换结果未变化，按原流程跳过", Data = { ["tested"] = "false", ["bypass"] = "false" } });
                continue;
            }

            tested++;
            try
            {
                var response = await WafHttp.GetAsync(WithParameters(target, (RandomParameter(), changed)), true, timeout, cancellationToken).ConfigureAwait(false);
                requests++;
                var blocked = response.StatusCode == 403 || response.StatusCode == attack.StatusCode && response.Length <= attack.Length * 1.2;
                if (!blocked) succeeded++;
                result.Records.Add(new NativeScanRecord
                {
                    Title = tamper.Name,
                    Value = changed,
                    Status = blocked ? "warning" : "success",
                    Detail = blocked ? "仍被拦截" : "绕过判定成功",
                    Data =
                    {
                        ["tamper"] = tamper.Name,
                        ["status_code"] = response.StatusCode.ToString(CultureInfo.InvariantCulture),
                        ["length"] = response.Length.ToString(CultureInfo.InvariantCulture),
                        ["tested"] = "true",
                        ["bypass"] = (!blocked).ToString().ToLowerInvariant(),
                    },
                });
            }
            catch (Exception exception)
            {
                result.Records.Add(ErrorRecord(tamper.Name, exception));
            }
        }
        result.Summary = $"绕过验证完成：测试 {tested} 项，成功 {succeeded} 项，共发送 {requests} 次请求";
        result.Records.Add(new NativeScanRecord
        {
            Title = "绕过统计",
            Value = $"{succeeded}/{tested}",
            Status = succeeded > 0 ? "success" : "info",
            Data = { ["tested"] = tested.ToString(CultureInfo.InvariantCulture), ["succeeded"] = succeeded.ToString(CultureInfo.InvariantCulture), ["requests"] = requests.ToString(CultureInfo.InvariantCulture) },
        });
        context.Progress(100, result.Summary);
        return result;
    }

    private static NativeScanRecord ErrorRecord(string name, Exception exception) => new()
    {
        Title = name,
        Value = exception.Message,
        Status = "error",
        Detail = "变换或验证请求失败",
        Data = { ["tested"] = "false", ["bypass"] = "false" },
    };

    private static Dictionary<string, string> StructuredOptions(NativeScanRequest request) =>
        request.Options.Keys.ToDictionary(key => key, key => request.Option(key), StringComparer.OrdinalIgnoreCase);

    private static string ResolvePayload(NativeScanRequest request)
    {
        var payload = request.Option("payload");
        if (!string.IsNullOrEmpty(payload)) return payload;
        return request.Option("attack-type", "sqli").Trim().ToLowerInvariant() switch
        {
            "xss" => XssPayload,
            "lfi" or "path" => LfiPayload,
            "sqli" or "sql" => SqlPayload,
            var type => throw new InvalidOperationException($"不支持的 attack-type：{type}；可选 sqli、xss、lfi"),
        };
    }

    private static List<string> GenericReasons(WafHttpResponse normal, WafHttpResponse attack, WafHttpResponse noUserAgent)
    {
        var reasons = new List<string>();
        if (noUserAgent.StatusCode != normal.StatusCode) reasons.Add($"无User-Agent请求返回不同状态码({normal.StatusCode}→{noUserAgent.StatusCode})");
        if (attack.StatusCode != normal.StatusCode) reasons.Add($"攻击请求返回不同状态码({normal.StatusCode}→{attack.StatusCode})");
        var normalServer = normal.Header("Server");
        var attackServer = attack.Header("Server");
        if (normalServer != attackServer && attackServer.Length > 0) reasons.Add($"攻击响应Server头变化({normalServer}→{attackServer})");
        return reasons;
    }

    private static void AddResponseData(NativeScanResult result, WafHttpResponse normal, WafHttpResponse attack, int signatures, int requests)
    {
        result.Records.Add(new NativeScanRecord
        {
            Title = "请求统计",
            Value = $"{requests} 次请求 / {signatures} 条签名",
            Status = "info",
            Data =
            {
                ["requests"] = requests.ToString(CultureInfo.InvariantCulture),
                ["signatures"] = signatures.ToString(CultureInfo.InvariantCulture),
                ["normal_status"] = normal.StatusCode.ToString(CultureInfo.InvariantCulture),
                ["attack_status"] = attack.StatusCode.ToString(CultureInfo.InvariantCulture),
                ["normal_reason"] = normal.ReasonPhrase,
                ["attack_reason"] = attack.ReasonPhrase,
            },
        });
    }

    private static string RandomParameter() => string.Concat(Enumerable.Range(0, 8).Select(_ => (char)Random.Shared.Next('a', 'z' + 1)));

    private static Uri WithParameters(Uri target, params (string Name, string Value)[] parameters)
    {
        var query = string.Join("&", parameters.Select(parameter => FormEncode(parameter.Name) + "=" + FormEncode(parameter.Value)));
        var builder = new UriBuilder(target);
        builder.Query = string.IsNullOrEmpty(builder.Query) ? query : builder.Query.TrimStart('?') + "&" + query;
        return builder.Uri;
    }

    private static string FormEncode(string value)
    {
        var output = new StringBuilder(value.Length * 3);
        foreach (var item in Encoding.UTF8.GetBytes(value))
        {
            var character = (char)item;
            if (character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' || "_.-~".Contains(character, StringComparison.Ordinal)) output.Append(character);
            else if (item == 0x20) output.Append('+');
            else output.Append('%').Append(item.ToString("X2", CultureInfo.InvariantCulture));
        }
        return output.ToString();
    }
}

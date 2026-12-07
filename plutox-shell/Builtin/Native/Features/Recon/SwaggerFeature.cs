using System.Collections.Concurrent;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>
/// Swagger / OpenAPI 文档发现与接口测试：文档递归发现、参数自动填充、未授权访问与路径认证绕过检测。
/// 对应 swagger-exp 的扫描能力，Swagger UI 与本地代理因依赖外部浏览器未迁移。
/// </summary>
public sealed class SwaggerFeature : INativeFeature
{
    private static readonly string[] DocSuffixes =
        ["/v2/api-docs", "/v3/api-docs", "/openapi.json", "/swagger.json", "/api-docs", "/swagger-resources"];

    private static readonly string[] DocPrefixes = ["", "/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/v3"];

    private static readonly string[] DocPages =
        ["/swagger-ui.html", "/swagger-ui/index.html", "/doc.html", "/swagger/index.html", "/api/swagger-ui.html"];

    private static readonly Dictionary<string, HttpMethod> Methods = new(StringComparer.OrdinalIgnoreCase)
    {
        ["get"] = HttpMethod.Get,
        ["post"] = HttpMethod.Post,
        ["put"] = HttpMethod.Put,
    };

    private static readonly string[] SensitiveKeywords = ["url", "uri", "path", "redirect", "callback", "webhook"];

    private static readonly Regex PathVariable = new(@"\{[^}]+\}", RegexOptions.Compiled);
    private static readonly Regex UiConfigUrl = new(@"(?i)configUrl\s*[:=]\s*[""']([^""']+)[""']", RegexOptions.Compiled);
    private static readonly Regex UiDocUrl = new(@"(?i)\burl\s*:\s*[""']([^""']+)[""']", RegexOptions.Compiled);

    private static readonly Dictionary<string, string> JsonHeaders =
        new(StringComparer.OrdinalIgnoreCase) { ["Accept"] = "application/json, text/plain, */*" };

    private sealed record ApiParam(string Name, string Location, bool Required, string Type, string Format);

    private sealed record Endpoint(string Method, string Path, string Display, string Params,
        IReadOnlyList<string> Sensitive, IReadOnlyList<ApiParam> Parameters, string BaseUrl, string DocUrl);

    private sealed record DocSet(string Url, JsonObject Json);

    private sealed record EndpointResult(Endpoint Endpoint, string Url, int Status, string ContentType, long Length,
        string Verdict, int? BypassStatus, string BypassUrl);

    public string Id => "swagger";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var target = request.Target.Trim();
        if (string.IsNullOrWhiteSpace(target)) throw new InvalidOperationException("请填写目标地址");
        var uri = NativeHttp.Url(target);
        var root = uri.GetLeftPart(UriPartial.Authority);
        var timeout = request.OptionInt("timeout", 8, 1, 30);
        var manual = request.Option("doc-path", "").Trim();
        var threads = request.OptionInt("t", 5, 1, 20);
        var maxApis = request.OptionInt("max-api", 100, 1, 500);

        context.Progress(5, "探测 Swagger / OpenAPI 文档");
        var pages = new List<string>();
        var docs = await DiscoverAsync(uri.ToString(), root, manual, timeout, pages, context, cancellationToken)
            .ConfigureAwait(false);

        var result = new NativeScanResult();
        foreach (var page in pages)
        {
            result.Records.Add(new NativeScanRecord
            {
                Title = "Swagger UI 页面",
                Value = page,
                Status = "warning",
                Detail = "文档页面可直接交互调试接口",
                Data =
                {
                    ["category"] = "接口文档",
                    ["suggestion"] = "生产环境关闭 Swagger UI，或为文档路径增加鉴权。",
                },
            });
        }

        foreach (var doc in docs)
        {
            result.Records.Add(new NativeScanRecord
            {
                Title = "接口文档暴露",
                Value = doc.Url,
                Status = "warning",
                Detail = $"{PathCount(doc.Json)} 个接口 · {DocVersion(doc.Json)}",
                Data =
                {
                    ["category"] = "接口文档",
                    ["suggestion"] = "生产环境关闭 Swagger / OpenAPI 文档，或为文档路径增加鉴权。",
                },
            });
        }

        if (docs.Count == 0)
        {
            result.Summary = pages.Count == 0
                ? "未发现 Swagger / OpenAPI 文档"
                : $"发现 {pages.Count} 个 Swagger UI 页面，但未获取到文档 JSON";
            context.Progress(100, "完成");
            return result;
        }

        context.Progress(25, "解析接口与参数");
        var endpoints = new List<Endpoint>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var doc in docs)
        {
            var baseUrl = BaseUrl(doc.Json, doc.Url);
            if (doc.Json["paths"] is not JsonObject paths) continue;
            foreach (var (rawPath, pathNode) in paths)
            {
                if (pathNode is not JsonObject operations) continue;
                foreach (var (methodName, operationNode) in operations)
                {
                    if (!Methods.TryGetValue(methodName, out var method) || operationNode is not JsonObject operation) continue;
                    var parameters = ReadParams(doc.Json, operation);
                    var requestPath = PathVariable.Replace(rawPath, "1");
                    if (!requestPath.StartsWith('/')) requestPath = "/" + requestPath;
                    var url = baseUrl + requestPath;
                    if (!seen.Add(method.Method.ToUpperInvariant() + " " + url)) continue;
                    endpoints.Add(new Endpoint(method.Method.ToUpperInvariant(), requestPath, rawPath,
                        string.Join("&", parameters.Select(p => p.Name + "=" + Placeholder(p))),
                        parameters.Where(IsSensitive).Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                        parameters, baseUrl, doc.Url));
                }
            }
        }

        var skipped = Math.Max(0, endpoints.Count - maxApis);
        if (skipped > 0)
        {
            endpoints = endpoints.Take(maxApis).ToList();
            context.Log($"接口数量超过上限，已跳过 {skipped} 个", "warning");
        }

        var sensitiveEndpoints = endpoints.Where(endpoint => endpoint.Sensitive.Count > 0).ToArray();
        foreach (var endpoint in sensitiveEndpoints)
        {
            result.Records.Add(new NativeScanRecord
            {
                Title = "疑似 SSRF / 开放重定向参数",
                Value = $"{endpoint.Method} {endpoint.Display} → {string.Join("、", endpoint.Sensitive)}",
                Status = "warning",
                Detail = "参数名包含 url / path / redirect 等关键字，可尝试替换为外部地址验证回连",
                Data =
                {
                    ["category"] = "敏感参数",
                    ["path"] = endpoint.Display,
                    ["params"] = string.Join(",", endpoint.Sensitive),
                    ["suggestion"] = "对 URL / 路径类参数做协议与域名白名单校验，禁止请求内网地址。",
                },
            });
        }

        context.Progress(40, $"测试 {endpoints.Count} 个接口");
        var findings = new ConcurrentBag<EndpointResult>();
        var completed = 0;
        var lastProgress = 39;
        await Parallel.ForEachAsync(endpoints,
            new ParallelOptions { MaxDegreeOfParallelism = threads, CancellationToken = cancellationToken },
            async (endpoint, ct) =>
            {
                var finding = await ProbeOneAsync(endpoint.BaseUrl, endpoint, timeout, ct).ConfigureAwait(false);
                if (finding is not null) findings.Add(finding);
                var done = Interlocked.Increment(ref completed);
                var percent = endpoints.Count == 0 ? 95 : 40 + done * 55 / endpoints.Count;
                if (percent != lastProgress)
                {
                    lastProgress = percent;
                    context.Progress(percent, $"测试接口 {done}/{endpoints.Count}");
                }
            }).ConfigureAwait(false);

        var ordered = findings.OrderBy(finding => finding.Endpoint.Path, StringComparer.OrdinalIgnoreCase)
            .ThenBy(finding => finding.Endpoint.Method, StringComparer.Ordinal).ToArray();
        foreach (var finding in ordered)
        {
            result.Records.Add(new NativeScanRecord
            {
                Title = $"{finding.Endpoint.Method} {finding.Endpoint.Display}",
                Value = finding.Url,
                Status = finding.Status is >= 200 and < 300 ? "warning" : "info",
                Detail = $"HTTP {finding.Status} · {finding.ContentType} · {finding.Length} 字节 · {finding.Verdict}",
                Data =
                {
                    ["category"] = "接口未授权检测",
                    ["method"] = finding.Endpoint.Method,
                    ["path"] = finding.Endpoint.Display,
                    ["status"] = finding.Status.ToString(),
                    ["content_type"] = finding.ContentType,
                    ["length"] = finding.Length.ToString(),
                    ["verdict"] = finding.Verdict,
                    ["params"] = finding.Endpoint.Params,
                    ["sensitive"] = string.Join(",", finding.Endpoint.Sensitive),
                    ["doc"] = finding.Endpoint.DocUrl,
                },
            });

            if (finding.BypassStatus is null) continue;
            result.Records.Add(new NativeScanRecord
            {
                Title = "路径认证绕过",
                Value = finding.BypassUrl,
                Status = "success",
                Detail = $"原请求 HTTP {finding.Status}，改用 // 前缀后 HTTP {finding.BypassStatus}",
                Data =
                {
                    ["category"] = "未授权访问",
                    ["status"] = finding.BypassStatus.Value.ToString(),
                    ["suggestion"] = "修正网关 / 框架对重复斜杠路径的鉴权匹配逻辑。",
                },
            });
        }

        var unauthorized = ordered.Count(finding => finding.Status is >= 200 and < 300);
        var bypasses = ordered.Count(finding => finding.BypassStatus is not null);
        result.Summary = $"发现 {docs.Count} 个文档、{endpoints.Count} 个接口；测试 {ordered.Length} 个，" +
            $"疑似未授权 {unauthorized} 个，认证绕过 {bypasses} 个，敏感参数 {sensitiveEndpoints.Length} 个";
        if (skipped > 0) result.Summary += $"，已跳过 {skipped} 个接口（超过上限）";

        context.Progress(96, "导出结果");
        var csv = await NativeOutput.WriteCsvAsync(request, context, "swagger",
            ["序号", "方法", "接口路径", "请求地址", "状态码", "Content-Type", "内容长度", "判定", "参数", "敏感参数", "来源文档"],
            ordered.Select((finding, index) => (IEnumerable<object?>)
            [
                index + 1, finding.Endpoint.Method, finding.Endpoint.Display, finding.Url,
                finding.Status, finding.ContentType, finding.Length, finding.Verdict,
                finding.Endpoint.Params, string.Join(",", finding.Endpoint.Sensitive), finding.Endpoint.DocUrl,
            ]),
            cancellationToken).ConfigureAwait(false);
        if (csv.Length > 0) result.Files.Add(csv);

        context.Progress(100, "完成");
        return result;
    }

    private static async Task<List<DocSet>> DiscoverAsync(string targetUrl, string root, string manual, int timeout,
        List<string> pages, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var docs = new List<DocSet>();
        var docUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pagesSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var frontier = new List<string>();

        // 先访问目标本身，取重定向后的真实站点，兼容 http -> https 与端口跳转。
        var origin = root;
        try
        {
            var probe = await NativeHttp.GetAsync(targetUrl, JsonHeaders, true, timeout, cancellationToken)
                .ConfigureAwait(false);
            origin = probe.Uri.GetLeftPart(UriPartial.Authority);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch
        {
            if (root.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                var httpsRoot = "https://" + root[7..];
                try
                {
                    await NativeHttp.GetAsync(httpsRoot, JsonHeaders, true, timeout, cancellationToken)
                        .ConfigureAwait(false);
                    origin = httpsRoot;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch { }
            }
        }

        void Add(string url)
        {
            if (url.Length == 0) return;
            var hash = url.IndexOf('#');
            if (hash >= 0) url = url[..hash];
            if (url.Length > 0) frontier.Add(url);
        }

        Add(targetUrl);
        if (manual.Length > 0)
        {
            Add(Resolve(origin, manual));
        }
        else
        {
            foreach (var prefix in DocPrefixes)
                foreach (var suffix in DocSuffixes)
                    Add(Resolve(origin, prefix + suffix));
            foreach (var page in DocPages) Add(Resolve(origin, page));
            Add(Resolve(origin, "/v3/api-docs/swagger-config"));
            Add(Resolve(origin, "/swagger-resources/"));
        }

        // 广度优先，最多 3 层；候选较多时并发探测，避免逐个超时拖慢。
        for (var depth = 0; depth <= 2 && frontier.Count > 0; depth++)
        {
            var batch = new List<string>();
            foreach (var url in frontier)
            {
                if (batch.Count >= 120) break;
                if (seen.Add(url)) batch.Add(url);
            }
            frontier = new List<string>();

            var results = new ConcurrentBag<(string Url, NativeHttpResponse? Response)>();
            await Parallel.ForEachAsync(batch,
                new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = cancellationToken },
                async (url, ct) =>
                {
                    try
                    {
                        var response = await NativeHttp.GetAsync(url, JsonHeaders, true, timeout, ct).ConfigureAwait(false);
                        results.Add((url, response));
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch { results.Add((url, null)); }
                }).ConfigureAwait(false);

            foreach (var (_, response) in results)
            {
                if (response is null || response.StatusCode != 200 || response.Length == 0 || response.Length > 8_000_000)
                    continue;
                var url = response.Uri.ToString();
                var text = response.Text;
                var json = TryParse(text);
                if (json is JsonObject doc)
                {
                    if (doc["paths"] is JsonObject)
                    {
                        if (docUrls.Add(url))
                        {
                            docs.Add(new DocSet(url, doc));
                            context.Log($"发现接口文档：{url} · {DocVersion(doc)}", "success");
                        }
                        continue;
                    }

                    if (doc["urls"] is JsonArray urls)
                    {
                        foreach (var item in urls)
                        {
                            var value = Text(Prop(item, "url"));
                            if (value.Length > 0) Add(Resolve(url, value));
                        }
                    }

                    var single = Text(Prop(doc, "url"));
                    if (single.Length > 0) Add(Resolve(url, single));
                    continue;
                }

                if (json is JsonArray array)
                {
                    foreach (var item in array)
                    {
                        var location = Text(Prop(item, "location"));
                        if (location.Length == 0) location = Text(Prop(item, "url"));
                        if (location.Length > 0) Add(Resolve(url, location));
                    }
                    continue;
                }

                if (!text.Contains("swagger-ui", StringComparison.OrdinalIgnoreCase) &&
                    !text.Contains("SwaggerUIBundle", StringComparison.Ordinal)) continue;
                if (pagesSeen.Add(url)) pages.Add(url);
                foreach (var pattern in new[] { UiConfigUrl, UiDocUrl })
                {
                    var match = pattern.Match(text);
                    if (match.Success) Add(Resolve(url, match.Groups[1].Value));
                }
            }
        }

        return docs;
    }

    private static List<ApiParam> ReadParams(JsonObject doc, JsonObject operation)
    {
        var parameters = new List<ApiParam>();
        if (operation["parameters"] is JsonArray entries)
        {
            foreach (var node in entries)
            {
                if (node is not JsonObject entry) continue;
                var parameter = entry;
                var reference = Text(Prop(entry, "$ref"));
                if (reference.Length > 0) parameter = ResolveRef(doc, reference) as JsonObject ?? entry;

                var name = Text(Prop(parameter, "name"));
                if (name.Length == 0) continue;
                var location = Text(Prop(parameter, "in"));
                var required = Prop(parameter, "required") is JsonValue requiredValue &&
                    requiredValue.TryGetValue<bool>(out var flag) && flag;
                var schema = Prop(parameter, "schema");
                if (schema is not null &&
                    (Text(Prop(schema, "$ref")).Length > 0 || Prop(schema, "properties") is JsonObject))
                {
                    var expanded = ExpandSchema(doc, schema, required).ToArray();
                    if (expanded.Length > 0)
                    {
                        parameters.AddRange(expanded);
                        continue;
                    }
                }

                var type = Text(Prop(schema, "type"));
                if (type.Length == 0) type = Text(Prop(parameter, "type"));
                var format = Text(Prop(schema, "format"));
                if (format.Length == 0) format = Text(Prop(parameter, "format"));
                parameters.Add(new ApiParam(name, location, required, type, format));
            }
        }

        if (operation["requestBody"] is JsonObject body)
        {
            var required = Prop(body, "required") is JsonValue requiredValue &&
                requiredValue.TryGetValue<bool>(out var flag) && flag;
            var schema = Prop(Prop(Prop(body, "content"), "application/json"), "schema");
            parameters.AddRange(ExpandSchema(doc, schema, required));
        }

        return parameters;
    }

    private static IEnumerable<ApiParam> ExpandSchema(JsonObject doc, JsonNode? schemaNode, bool required)
    {
        if (schemaNode is not JsonObject schema) yield break;
        var reference = Text(Prop(schema, "$ref"));
        if (reference.Length > 0) schema = ResolveRef(doc, reference) as JsonObject ?? schema;
        if (Prop(schema, "properties") is JsonObject properties)
        {
            foreach (var (name, node) in properties)
                yield return new ApiParam(name, "body", required, Text(Prop(node, "type")), Text(Prop(node, "format")));
            yield break;
        }

        var type = Text(Prop(schema, "type"));
        if (type.Length > 0) yield return new ApiParam("body", "body", required, type, Text(Prop(schema, "format")));
    }

    private static JsonNode? ResolveRef(JsonObject doc, string reference)
    {
        if (!reference.StartsWith("#/", StringComparison.Ordinal)) return null;
        JsonNode? current = doc;
        foreach (var segment in reference[2..].Split('/'))
        {
            current = Prop(current, segment.Replace("~1", "/").Replace("~0", "~"));
            if (current is null) return null;
        }
        return current;
    }

    private static async Task<EndpointResult?> ProbeOneAsync(string baseUrl, Endpoint endpoint, int timeout,
        CancellationToken cancellationToken)
    {
        var url = baseUrl + endpoint.Path;
        var body = endpoint.Parameters.Where(p => p.Location == "body").ToArray();
        var queryParams = endpoint.Method == "GET"
            ? endpoint.Parameters.Where(p => p.Location is not ("header" or "cookie" or "path")).ToArray()
            : endpoint.Parameters.Where(p => p.Location == "query").ToArray();
        var query = string.Join("&", queryParams.Select(p =>
            $"{Uri.EscapeDataString(p.Name)}={Uri.EscapeDataString(Placeholder(p))}"));
        if (query.Length > 0) url += (url.Contains('?') ? "&" : "?") + query;

        HttpContent? BuildContent()
        {
            if (endpoint.Method == "GET") return null;
            if (body.Length > 0)
            {
                var json = new JsonObject();
                foreach (var parameter in body) json[parameter.Name] = Placeholder(parameter);
                return new StringContent(json.ToJsonString(), Encoding.UTF8, "application/json");
            }

            var form = endpoint.Parameters.Where(p => p.Location is "formData" or "").ToArray();
            return form.Length == 0
                ? null
                : NativeHttp.Form(form.Select(p => new KeyValuePair<string, string>(p.Name, Placeholder(p))));
        }

        NativeHttpResponse response;
        try
        {
            response = await NativeHttp.SendAsync(url, Methods[endpoint.Method], null, BuildContent(), false, timeout,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch { return null; }

        var length = long.TryParse(response.Header("Content-Length"), out var size) ? size : response.Length;
        var contentType = response.Header("Content-Type").Split(';')[0].Trim();
        int? bypassStatus = null;
        var bypassUrl = "";
        if (response.StatusCode is 401 or 403)
        {
            bypassUrl = baseUrl + "/" + endpoint.Path;
            if (query.Length > 0) bypassUrl += "?" + query;
            try
            {
                var retry = await NativeHttp.SendAsync(bypassUrl, Methods[endpoint.Method], null, BuildContent(), false,
                    timeout, cancellationToken).ConfigureAwait(false);
                if (retry.StatusCode is not (401 or 403)) bypassStatus = retry.StatusCode;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch { }
        }

        return new EndpointResult(endpoint, url, response.StatusCode, contentType, length,
            Verdict(response.StatusCode), bypassStatus, bypassUrl);
    }

    private static string Verdict(int status) => status switch
    {
        >= 200 and < 300 => "疑似未授权访问",
        >= 300 and < 400 => "重定向",
        401 or 403 => "需要鉴权",
        >= 500 => "服务端异常",
        _ => "其他响应",
    };

    private static string Placeholder(ApiParam parameter) => parameter.Type.ToLowerInvariant() switch
    {
        "integer" or "number" or "int" or "int32" or "int64" or "long" or "float" or "double" => "1",
        "boolean" or "bool" => "true",
        "array" => "test",
        _ => parameter.Format.ToLowerInvariant() switch
        {
            "date" => "2024-01-01",
            "date-time" => "2024-01-01T00:00:00Z",
            _ => "test",
        },
    };

    private static bool IsSensitive(ApiParam parameter)
    {
        var name = parameter.Name.ToLowerInvariant();
        return SensitiveKeywords.Any(word => name.Contains(word, StringComparison.Ordinal));
    }

    private static string BaseUrl(JsonObject doc, string docUrl)
    {
        var docUri = new Uri(docUrl);
        var origin = docUri.GetLeftPart(UriPartial.Authority);
        if (doc["servers"] is JsonArray servers)
        {
            foreach (var server in servers)
            {
                var value = Text(Prop(server, "url"));
                if (value.Length == 0) continue;
                var resolved = Resolve(origin + "/", value);
                if (resolved.Length > 0) return resolved.TrimEnd('/');
            }
        }

        var host = Text(Prop(doc, "host"));
        if (host.Length > 0)
        {
            var scheme = docUri.Scheme;
            if (doc["schemes"] is JsonArray schemes && schemes.Count > 0)
            {
                var text = Text(schemes[0]);
                if (text.Length > 0) scheme = text;
            }
            return $"{scheme}://{host}" + Text(Prop(doc, "basePath")).TrimEnd('/');
        }

        return origin;
    }

    private static int PathCount(JsonObject doc) => doc["paths"] is JsonObject paths ? paths.Count : 0;

    private static string DocVersion(JsonObject doc)
    {
        var openapi = Text(Prop(doc, "openapi"));
        if (openapi.Length > 0) return "OpenAPI " + openapi;
        var swagger = Text(Prop(doc, "swagger"));
        return swagger.Length > 0 ? "Swagger " + swagger : "未知版本";
    }

    private static string Resolve(string baseUrl, string value)
    {
        value = value.Trim();
        if (value.Length == 0) return "";
        try
        {
            return NativeHttp.Combine(baseUrl, value);
        }
        catch
        {
            return "";
        }
    }

    private static JsonNode? TryParse(string text)
    {
        var trimmed = text.TrimStart();
        if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '[')) return null;
        try
        {
            return JsonNode.Parse(text);
        }
        catch
        {
            return null;
        }
    }

    private static JsonNode? Prop(JsonNode? node, string name) =>
        node is JsonObject obj && obj.TryGetPropertyValue(name, out var value) ? value : null;

    private static string Text(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) ? text : "";
}

using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>JSFinder 与 APIFinder 的进程内实现，负责页面/JS 提取、递归爬取与敏感端点识别。</summary>
public sealed class WebScanFeature : INativeFeature
{
    private static readonly Regex UrlPattern = new(
        """(?:"|')((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,}|(?:/|\.\./|\./)[^"'><,;| *()(%$^/\\\[\]]{1,}[^"'><,;|()]{1,}|[a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|/][^"|']{0,}|)|[a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:\?[^"|']{0,}|))(?:"|')""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
    private static readonly Regex ScriptPattern = AttributePattern("script", "src");
    private static readonly Regex AnchorPattern = AttributePattern("a", "href");
    private static readonly Regex AllLinksPattern = new("""<(?<tag>a|img|script|link)\b[^>]*?\b(?:href|src)\s*=\s*["'](?<value>[^"']+)["'][^>]*>""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex WebpackModulePattern = new(@"\d+:\s*function\s*\(\w+,\s*\w+,\s*\w+\)\s*\{\s*(.*?)\s*\}", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex StringPattern = new("\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'",
        RegexOptions.Compiled | RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(3));
    private static readonly string[] StaticExtensions = [".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".bmp", ".tif", ".tiff", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".flv", ".mkv", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"];
    private static readonly string[] ExcludedPaths = ["/static/", "/public/", "/assets/", "/cdn/", "/dist/", "/build/", "/media/", "/uploads/"];

    private static readonly (string Type, string Pattern)[] SensitivePatterns =
    [
        ("download", @"(download|dload|down|dl\b|getfile|fileget|fileDownload|export)(/[^/]*)?$"),
        ("upload", @"(upload|up\b|import|filepost|filePush|fileput|attachment)(/[^/]*)?$"),
        ("secret", @"secret|key|password|pwd|passwd|credential|token|auth|private"),
        ("backup", @"backup|bak|dump|archive"), ("config", @"config|cfg|setting|conf"),
        ("database", @"(^|/)(db|database|sql|mongo|redis|es)($|/)"),
        ("admin", @"(^|/)(admin|manage|super|root|controller)($|/)"),
        ("aes_key", "aes[_-]?key[=:]\\s*['\"]([a-f0-9]{16,64})['\"]"),
        ("aes_iv", "aes[_-]?iv[=:]\\s*['\"]([a-f0-9]{8,32})['\"]"),
        ("swagger", @"swagger-ui|swagger\.json|/v2/api-docs"), ("spring_boot", @"/actuator|/heapdump|/env|/metrics|/trace"),
        ("app_credentials", "app(lication)?[_-]?(id|secret|key)[=:]\\s*['\"]([a-f0-9]{8,64})['\"]"),
        ("cloud_key", "(aliyun|tencent|aws|azure|gcp)[_-]?(access|secret)[_-]?key[=:]\\s*['\"]([a-f0-9]{20,60})['\"]"),
        ("phone_number", @"1[3-9]\d{9}"), ("druid", @"druid/index.html"), ("prometheus", @"/metrics|/prometheus"),
        ("docker", @"/containers/json|/images/json"), ("graphql", @"graphql"), ("jdbc", @"jdbc:(mysql|postgresql|sqlserver):"),
        ("elasticsearch", @"_search\?|/_cat"),
        ("api_key", "(?:api[_-]?key|access[_-]?token|secret[_-]?key)[=:]\\s*['\"]([a-f0-9]{32,64})['\"]"),
        ("oauth", "(client[_-]?(id|secret)|redirect[_-]?uri)[=:]\\s*['\"]([^'\"]+)['\"]"),
    ];

    /// <summary>Packer-Fuzzer 风格 API 正则集：覆盖 axios、fetch、小程序请求与链式调用。</summary>
    private static readonly Regex[] PackerApiRegexes =
    [
        new("""axios\s*\.\s*(?:get|post|put|delete|patch|head|request)\s*\(\s*['"`]([^'"`]{3,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""fetch\s*\(\s*['"`]([^'"`]{3,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""(?:uni|wx)\s*\.\s*(?:request|uploadFile|downloadFile|connectSocket)\s*\([^)]{0,200}?url\s*:\s*['"`]([^'"`]{3,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""(?:url|baseURL|apiUrl|path)\s*[:=]\s*['"`]([^'"`]{3,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""\$?\w+\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(\s*['"`]([^'"`]{3,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""['"`](/(?:api|v\d+|rest|open|service|gateway|admin|user|auth)[/'"`]?[^'"`\s]{2,200})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""['"`](https?://[^'"`\s]{6,300})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""['"`](\$\{[^}'"`]{1,80}\}/[^'"`\s]{2,200})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
    ];

    /// <summary>BaseURL 推断正则，用于把相对接口拼成完整地址。</summary>
    private static readonly Regex[] PackerBaseUrlRegexes =
    [
        new("""baseURL\s*[:=]\s*['"`]([^'"`]{4,200})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""(?:apiUrl|api_url|baseUrl|base_url|serverUrl|server_url|host)\s*[:=]\s*['"`]([^'"`]{4,200})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""['"`](https?://[a-zA-Z0-9.\-]+(?::\d+)?(?:/[^'"`\s]{0,120})?)['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
        new("""(?:VUE_APP|REACT_APP|VITE)_[A-Z0-9_]+\s*[:=]\s*['"`]([^'"`]{4,200})['"`]""", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)),
    ];

    /// <summary>暴力补全用：抓取任意引号包裹的字符串。</summary>
    private static readonly Regex PackerQuotePattern = new(
        """"([^"\\\r\n]{2,300})"|'([^'\\\r\n]{2,300})'|`([^`\\\r\n]{2,300})`"""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    /// <summary>从 params/data/query/config 对象中提取参数名。</summary>
    private static readonly Regex PackerParamObjectPattern = new(
        """(?:params|data|query|config|body)\s*:\s*\{([^{}]{0,600})\}""",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    private static readonly Regex PackerParamKeyPattern = new(
        """([a-zA-Z_$][\w$]{0,40})\s*:""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public string Id => "webscan";

    private static Regex AttributePattern(string tag, string attribute) => new(
        $"<{tag}\\b[^>]*?\\b{attribute}\\s*=\\s*[\"'](?<value>[^\"']+)[\"'][^>]*>",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static IReadOnlyList<string> ExtractUrls(string content) => UrlPattern.Matches(content)
        .Select(match => match.Groups[1].Value.Trim().Trim('"', '\''))
        .Where(value => value.Length > 0).Distinct(StringComparer.Ordinal).ToArray();

    public static IReadOnlyList<string> DetectSensitiveInfo(string url, string content)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return [];
        var path = uri.AbsolutePath.ToLowerInvariant();
        if (StaticExtensions.Any(path.EndsWith) || ExcludedPaths.Any(path.Contains)) return [];
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in SensitivePatterns)
        {
            try { if (Regex.IsMatch(url, item.Pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250))) found.Add(item.Type); }
            catch (RegexMatchTimeoutException) { }
        }
        var lower = content.ToLowerInvariant();
        if (lower.Contains("swagger-ui") || lower.Contains("/v2/api-docs")) found.Add("swagger");
        if (lower.Contains("spring boot") || url.Contains("/actuator", StringComparison.OrdinalIgnoreCase)) found.Add("spring_boot");
        if (Regex.IsMatch(content, """api[_-]?key|password\s*[=:]\s*['"]?[a-z0-9]{12,}['"]?|secret\s*[=:]\s*['"]?[a-z0-9]{12,}['"]?""", RegexOptions.IgnoreCase)) found.Add("secret");
        if (Regex.IsMatch(content, """href=["'][^"']*\.(zip|tar|gz|rar|sql|bak|db|dump)["']""", RegexOptions.IgnoreCase)) { found.Add("download"); found.Add("backup"); }
        return found.Order().ToArray();
    }

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var finder = request.Option("webscan-mode", "jsfinder").ToLowerInvariant();
        if (finder == "packer") return await ExecutePackerAsync(request, context, cancellationToken).ConfigureAwait(false);
        if (finder is not ("jsfinder" or "apifinder")) throw new InvalidOperationException("Web 扫描模式仅支持 jsfinder、apifinder、packer");
        var deep = request.Option("scan-mode", "simple").Equals("deep", StringComparison.OrdinalIgnoreCase);
        var maxDepth = request.OptionInt("depth", finder == "jsfinder" ? 2 : 3, 1, 5);
        var maxPages = request.OptionInt("max-pages", 100, 1, 1000);
        var delay = request.OptionInt("delay", 0, 0, 60000);
        var cookie = request.Option("cookie");
        var headers = cookie.Length > 0 ? new Dictionary<string, string> { ["Cookie"] = cookie } : null;
        var start = NativeHttp.Url(request.Target);
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sensitive = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var fetchedScripts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string Url, int Depth)>();
        queue.Enqueue((start.ToString(), 1));

        async Task ProcessContent(string url, string content, int depth)
        {
            foreach (var raw in ExtractUrls(content))
            {
                var normalized = Normalize(url, raw);
                if (normalized is not null) found.Add(normalized);
            }
            if (finder == "apifinder")
            {
                var types = DetectSensitiveInfo(url, content);
                if (types.Count > 0) sensitive[url] = types;
                // 现代站点的接口多写在 JS 里：不再要求内容包含 webpack 标记，直接提取引号字符串。
                if (url.EndsWith(".js", StringComparison.OrdinalIgnoreCase))
                {
                    var modules = content.Contains("webpack", StringComparison.OrdinalIgnoreCase)
                        ? WebpackModulePattern.Matches(content).Select(match => match.Groups[1].Value).ToArray()
                        : Array.Empty<string>();
                    if (modules.Length == 0) ExtractApiStrings(url, content, found);
                    else foreach (var module in modules) ExtractApiStrings(url, module, found);
                }
            }
            await Task.CompletedTask;
        }

        while (queue.Count > 0 && visited.Count < maxPages)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (url, depth) = queue.Dequeue();
            if (!visited.Add(url)) continue;
            if (delay > 0) await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            try
            {
                var response = await NativeHttp.GetAsync(url, headers, true, 10, cancellationToken).ConfigureAwait(false);
                if (finder == "apifinder" && response.StatusCode >= 400) continue;
                var content = response.Text;
                var finalUrl = response.Uri.ToString();
                await ProcessContent(finalUrl, content, depth).ConfigureAwait(false);

                // 两种模式都需要抓取外链 JS：APIFinder 的接口与敏感信息几乎都在 JS 中。
                foreach (Match match in ScriptPattern.Matches(content))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var jsUrl = Normalize(finalUrl, match.Groups["value"].Value);
                    if (jsUrl is null) continue;
                    if (!fetchedScripts.Add(jsUrl)) continue;
                    try
                    {
                        var js = await NativeHttp.GetAsync(jsUrl, headers, true, 10, cancellationToken).ConfigureAwait(false);
                        await ProcessContent(js.Uri.ToString(), js.Text, depth).ConfigureAwait(false);
                    }
                    catch (HttpRequestException error) { if (request.Debug) context.Log($"JS 获取失败 {jsUrl}：{error.Message}", "warning"); }
                }

                if (deep && depth < maxDepth)
                {
                    var matches = finder == "jsfinder" ? AnchorPattern.Matches(content) : AllLinksPattern.Matches(content);
                    foreach (Match match in matches)
                    {
                        var linked = Normalize(finalUrl, match.Groups["value"].Value);
                        if (linked is null || visited.Contains(linked) || !SameHost(start, linked)) continue;
                        queue.Enqueue((linked, depth + 1));
                        if (queue.Count + visited.Count >= maxPages) break;
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException)
            {
                if (request.Debug) context.Log($"获取 {url} 失败：{error.Message}", "warning");
            }
            context.Progress(Math.Min(89, visited.Count * 90 / Math.Max(1, Math.Min(maxPages, visited.Count + queue.Count))), $"{finder} 已处理 {visited.Count} 个页面，提取 {found.Count} 个 URL");
        }

        if (finder == "apifinder" && request.OptionBool("bruteforce"))
        {
            context.Log("开始 API 路径推测验证");
            var generated = GenerateBrutePaths(found);
            var tested = 0;
            foreach (var path in generated)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var url = start.GetLeftPart(UriPartial.Authority) + path;
                if (!visited.Add(url)) continue;
                if (delay > 0) await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                try
                {
                    var response = await NativeHttp.GetAsync(url, headers, false, 5, cancellationToken).ConfigureAwait(false);
                    if (response.StatusCode < 400)
                    {
                        found.Add(response.Uri.ToString());
                        var types = DetectSensitiveInfo(url, response.Text);
                        if (types.Count > 0) sensitive[url] = types;
                    }
                }
                catch (HttpRequestException) { }
                tested++;
                context.Progress(90 + tested * 9 / Math.Max(1, generated.Count), $"API 路径推测 {tested}/{generated.Count}");
            }
        }

        var mainDomain = MainDomain(start.Host);
        var subdomains = found.Select(x => Uri.TryCreate(x, UriKind.Absolute, out var uri) ? uri.Host : "")
            .Where(host => host.Length > 0 && host.Contains(mainDomain, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase).Order().ToArray();
        var result = new NativeScanResult { Summary = $"{finder} 提取 {found.Count} 个 URL、{subdomains.Length} 个关联域名、{sensitive.Count} 处敏感信息" };
        result.Records.AddRange(found.Order().Select(url => new NativeScanRecord { Title = "URL", Value = url, Status = "info" }));
        result.Records.AddRange(subdomains.Select(host => new NativeScanRecord { Title = "关联域名", Value = host, Status = "success" }));
        result.Records.AddRange(sensitive.OrderBy(x => x.Key).Select(pair => new NativeScanRecord { Title = "敏感信息", Value = pair.Key, Status = "warning", Detail = string.Join("、", pair.Value) }));
        if (!string.IsNullOrWhiteSpace(request.Output))
        {
            var file = await NativeOutput.WriteCsvAsync(request, context, "webscan", ["类型", "值", "说明"],
                result.Records.Select(record => (IEnumerable<object?>) [record.Title, record.Value, record.Detail]), cancellationToken).ConfigureAwait(false);
            result.Files.Add(file);
        }
        context.Progress(100, "Web 信息提取完成");
        return result;
    }

    /// <summary>
    /// Packer 模式：先预取首页与同源 JS 收集 BaseURL，再做精准 + 暴力 + 参数名三合一提取。
    /// 预取结果先暂存于列表，BaseURL 就绪后才解析，避免提前登记导致主流程无内容可处理。
    /// </summary>
    private static async Task<NativeScanResult> ExecutePackerAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var start = NativeHttp.Url(request.Target);
        var cookie = request.Option("cookie");
        var headers = cookie.Length > 0 ? new Dictionary<string, string> { ["Cookie"] = cookie } : null;
        var delay = request.OptionInt("delay", 0, 0, 60000);
        var maxJs = request.OptionInt("max-pages", 60, 1, 500);

        var prefetched = new List<(string Url, string Content)>();
        context.Progress(3, "预取首页");
        try
        {
            var home = await NativeHttp.GetAsync(start.ToString(), headers, true, 10, cancellationToken).ConfigureAwait(false);
            prefetched.Add((home.Uri.ToString(), home.Text));
            var jsUrls = ScriptPattern.Matches(home.Text)
                .Select(match => Normalize(home.Uri.ToString(), match.Groups["value"].Value))
                .Where(url => url is not null && SameHost(start, url))
                .Select(url => url!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(maxJs)
                .ToList();
            for (var i = 0; i < jsUrls.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (delay > 0) await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                try
                {
                    var js = await NativeHttp.GetAsync(jsUrls[i], headers, true, 10, cancellationToken).ConfigureAwait(false);
                    prefetched.Add((js.Uri.ToString(), js.Text));
                }
                catch (HttpRequestException error)
                {
                    if (request.Debug) context.Log($"JS 预取失败 {jsUrls[i]}：{error.Message}", "warning");
                }
                context.Progress(5 + (i + 1) * 45 / Math.Max(1, jsUrls.Count), $"预取 JS {i + 1}/{jsUrls.Count}");
            }
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException)
        {
            context.Log($"首页预取失败：{error.Message}", "warning");
        }

        context.Progress(55, "推断 BaseURL");
        var baseUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, content) in prefetched)
        foreach (var regex in PackerBaseUrlRegexes)
        {
            try
            {
                foreach (Match match in regex.Matches(content))
                {
                    var value = match.Groups[1].Value.Trim();
                    if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                        || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                        || value.StartsWith('/')) baseUrls.Add(value);
                }
            }
            catch (RegexMatchTimeoutException) { }
        }

        context.Progress(65, "提取接口");
        var apis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var parameters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, content) in prefetched) ExtractPackerApis(content, apis, parameters);
        if (apis.Count < 30) BrutePackerStrings(apis, prefetched);

        var expanded = ExpandWithBaseUrls(apis, baseUrls, start);
        var parameterHint = parameters.Count == 0 ? "" : $"常见参数：{string.Join(',', parameters.Take(12))}";
        var result = new NativeScanResult
        {
            Summary = $"Packer 模式扫描 {prefetched.Count} 个页面/脚本，提取接口 {expanded.Count} 条，推断 BaseURL {baseUrls.Count} 个",
        };
        result.Records.AddRange(expanded.Select(api => new NativeScanRecord
        {
            Title = "接口", Value = api, Status = "info",
            Detail = parameterHint.Length > 0 ? parameterHint : "来自打包代码",
        }));
        result.Records.AddRange(baseUrls.Order().Select(baseUrl => new NativeScanRecord
        {
            Title = "BaseURL", Value = baseUrl, Status = "success", Detail = "接口根地址",
        }));

        if (!string.IsNullOrWhiteSpace(request.Output))
        {
            var file = await NativeOutput.WriteCsvAsync(request, context, "webscan-packer",
                ["类型", "值", "说明"],
                result.Records.Select(record => (IEnumerable<object?>)[record.Title, record.Value, record.Detail]),
                cancellationToken).ConfigureAwait(false);
            result.Files.Add(file);
        }
        context.Progress(100, "Packer 提取完成");
        return result;
    }

    private static void ExtractPackerApis(string content, HashSet<string> apis, HashSet<string> parameters)
    {
        foreach (var regex in PackerApiRegexes)
        {
            try
            {
                foreach (Match match in regex.Matches(content))
                {
                    var candidate = match.Groups[1].Value.Trim();
                    if (IsPackerCandidate(candidate)) apis.Add(candidate);
                }
            }
            catch (RegexMatchTimeoutException) { }
        }

        try
        {
            foreach (Match block in PackerParamObjectPattern.Matches(content))
            foreach (Match key in PackerParamKeyPattern.Matches(block.Groups[1].Value))
            {
                var name = key.Groups[1].Value;
                if (name is "function" or "return" or "if" or "else" or "true" or "false" or "null" or "this") continue;
                parameters.Add(name);
            }
        }
        catch (RegexMatchTimeoutException) { }
    }

    /// <summary>精准命中不足时回退到暴力字符串扫描。</summary>
    private static void BrutePackerStrings(HashSet<string> apis, List<(string Url, string Content)> prefetched)
    {
        foreach (var (_, content) in prefetched)
        {
            try
            {
                foreach (Match match in PackerQuotePattern.Matches(content))
                {
                    var text = match.Groups[1].Success ? match.Groups[1].Value
                        : match.Groups[2].Success ? match.Groups[2].Value
                        : match.Groups[3].Value;
                    if (IsPackerCandidate(text)) apis.Add(text.Trim());
                }
            }
            catch (RegexMatchTimeoutException) { }
        }
    }

    private static bool IsPackerCandidate(string candidate)
    {
        if (candidate.Length is < 3 or > 300 || !candidate.Contains('/')) return false;
        var lower = candidate.ToLowerInvariant();
        if (lower.StartsWith("javascript:", StringComparison.Ordinal)
            || lower.StartsWith("data:", StringComparison.Ordinal)
            || lower.StartsWith("mailto:", StringComparison.Ordinal)) return false;
        if (lower.Contains("{{", StringComparison.Ordinal) || lower.Contains("}}", StringComparison.Ordinal)) return false;
        if (StaticExtensions.Any(lower.EndsWith)) return false;
        if (ExcludedPaths.Any(lower.Contains)) return false;
        return !lower.Contains("node_modules", StringComparison.Ordinal);
    }

    private static List<string> ExpandWithBaseUrls(HashSet<string> apis, HashSet<string> baseUrls, Uri start)
    {
        var expanded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var api in apis)
        {
            if (api.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || api.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                expanded.Add(api);
                continue;
            }
            var path = api.Replace("${", "").Replace("}", "");
            if (!path.StartsWith('/')) path = "/" + path;
            foreach (var baseUrl in baseUrls.Where(url => url.StartsWith("http", StringComparison.OrdinalIgnoreCase)))
                expanded.Add(baseUrl.TrimEnd('/') + path);
            expanded.Add(start.GetLeftPart(UriPartial.Authority) + path);
        }
        return expanded.Order().ToList();
    }

    /// <summary>从 JS 文本中的引号字符串里提取可解析的 URL，用于 APIFinder 兼容非 webpack 打包产物。</summary>
    private static void ExtractApiStrings(string baseUrl, string content, HashSet<string> found)
    {
        if (content.Length > 4 * 1024 * 1024) return;
        try
        {
            foreach (Match text in StringPattern.Matches(content))
            {
                if (text.Length <= 7) continue;
                foreach (var raw in ExtractUrls(text.Value[1..^1]))
                {
                    var normalized = Normalize(baseUrl, raw);
                    if (normalized is not null) found.Add(normalized);
                }
            }
        }
        catch (RegexMatchTimeoutException) { }
    }

    private static string? Normalize(string baseUrl, string value)
    {
        value = value.Trim();
        if (value.Length == 0 || value.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) || value.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) || value.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) || value.StartsWith("data:", StringComparison.OrdinalIgnoreCase)) return null;
        if (value.StartsWith("//", StringComparison.Ordinal) && Uri.TryCreate(baseUrl, UriKind.Absolute, out var scheme)) value = scheme.Scheme + ":" + value;
        return Uri.TryCreate(new Uri(baseUrl), value, out var uri) && uri.Scheme is "http" or "https" ? uri.ToString() : null;
    }

    private static bool SameHost(Uri start, string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Host.Equals(start.Host, StringComparison.OrdinalIgnoreCase);
    private static string MainDomain(string host) { var parts = host.Split('.'); return parts.Length >= 2 ? string.Join('.', parts[^2..]) : host; }

    private static IReadOnlyList<string> GenerateBrutePaths(IEnumerable<string> urls)
    {
        string[] patterns = ["/{base}/v1/{ep}", "/api/{base}/{ep}", "/{base}/api/{ep}", "/{base}/v1/api/{ep}", "/gateway/{base}/{ep}", "/{base}-api/{ep}", "/{base}/service/{ep}"];
        string[] endpoints = ["user", "login", "auth", "token", "config", "setting", "info", "data", "list", "detail", "create", "update", "delete", "export", "import", "search", "query", "mobile", "phone", "verify"];
        var segments = urls.Select(x => Uri.TryCreate(x, UriKind.Absolute, out var uri) ? uri.AbsolutePath : "")
            .SelectMany(path => path.Split('/')).Where(segment => segment.Length > 2).Distinct(StringComparer.OrdinalIgnoreCase);
        return segments.SelectMany(segment => patterns.SelectMany(pattern => endpoints.Select(endpoint => pattern.Replace("{base}", segment).Replace("{ep}", endpoint))))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
}

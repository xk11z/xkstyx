using System.Net.Http;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>水洞扩展探测：目录列表、接口文档、Actuator、默认页、robots、CORS、主机头与页面敏感信息。</summary>
internal static partial class WaterProbes
{
    internal sealed record Finding(string Category, string Item, string Evidence, string Suggestion, string Status = "warn");

    private static readonly string[] ListingPaths =
        ["/uploads/", "/upload/", "/files/", "/backup/", "/data/", "/static/", "/images/", "/tmp/"];

    private static readonly (string Path, string Marker)[] DocPaths =
    [
        ("/swagger-ui.html", "swagger"),
        ("/swagger-ui/index.html", "swagger"),
        ("/doc.html", "knife4j"),
        ("/v2/api-docs", "\"swagger\""),
        ("/v3/api-docs", "\"openapi\""),
        ("/openapi.json", "\"openapi\""),
        ("/api/v2/api-docs", "\"openapi\""),
        ("/api/v2/api-docs", "\"swagger\""),
        ("/api/v3/api-docs", "\"openapi\""),
    ];

    private static readonly (string Path, string Marker, string Name)[] DefaultPages =
    [
        ("/phpinfo.php", "PHP Version", "phpinfo 页面"),
        ("/test.php", "PHP Version", "测试页 phpinfo"),
        ("/h2-console", "H2 Console", "H2 控制台"),
        ("/console", "H2 Console", "H2 控制台"),
        ("/druid/index.html", "Druid Stat", "Druid 监控页"),
    ];

    private static readonly string[] RobotsKeywords =
        ["admin", "backup", "test", "dev", "api", "config", "upload", "sql", "log", "private", "internal", "manage", "git", "svn"];

    private static readonly Regex IdCardPattern = new(
        @"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])",
        RegexOptions.Compiled);

    private static readonly Regex MobilePattern = new(@"(?<!\d)1[3-9]\d{9}(?!\d)", RegexOptions.Compiled);
    private static readonly Regex EmailPattern = new(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RegexOptions.Compiled);
    private static readonly Regex PrivateIpPattern = new(
        @"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        RegexOptions.Compiled);

    internal static async Task<IReadOnlyList<Finding>> RunAsync(Uri uri, string html, int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        var root = uri.GetLeftPart(UriPartial.Authority);
        var tasks = new List<Task<Finding?>>();

        foreach (var path in ListingPaths)
            tasks.Add(Guard(() => ListingAsync(root, path, timeoutSeconds, cancellationToken), cancellationToken));
        foreach (var (path, marker) in DocPaths)
            tasks.Add(Guard(() => DocAsync(root, path, marker, timeoutSeconds, cancellationToken), cancellationToken));
        foreach (var (path, marker, name) in DefaultPages)
            tasks.Add(Guard(() => DefaultPageAsync(root, path, marker, name, timeoutSeconds, cancellationToken), cancellationToken));

        tasks.Add(Guard(() => ActuatorRootAsync(root, timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => ActuatorEnvAsync(root, "/actuator/env", timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => ActuatorEnvAsync(root, "/env", timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => HeapDumpAsync(root, timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => InstallAsync(root, timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => RobotsAsync(root, timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => CorsAsync(uri.ToString(), timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => HostHeaderAsync(uri.ToString(), timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => SourceMapAsync(uri, html, timeoutSeconds, cancellationToken), cancellationToken));
        tasks.Add(Guard(() => CertificateAsync(uri, timeoutSeconds, cancellationToken), cancellationToken));

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.Where(finding => finding is not null).Select(finding => finding!)
            .Concat(Sensitive(html))
            .Concat(Frontend(html))
            .Concat(SensitiveGet(html, uri))
            .Concat(Jwt(html))
            .ToArray();
    }

    private static async Task<Finding?> Guard(Func<Task<Finding?>> probe, CancellationToken cancellationToken)
    {
        try
        {
            return await probe().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<Finding?> ListingAsync(string root, string path, int timeout, CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, path), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200) return null;
        var text = response.Text;
        if (!text.Contains("<title>Index of /", StringComparison.OrdinalIgnoreCase) &&
            !text.Contains("Directory listing for", StringComparison.OrdinalIgnoreCase) &&
            !text.Contains("[To Parent Directory]", StringComparison.OrdinalIgnoreCase)) return null;
        return new Finding("目录列表", path, $"HTTP 200 · {response.Length} 字节",
            "关闭目录浏览（Apache Options -Indexes、Nginx autoindex off），或为目录增加鉴权。");
    }

    private static async Task<Finding?> DocAsync(string root, string path, string marker, int timeout,
        CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, path), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200 || response.Length > 5_000_000) return null;
        if (!response.Text.Contains(marker, StringComparison.OrdinalIgnoreCase)) return null;
        return new Finding("接口文档暴露", path, $"HTTP 200 · {response.Length} 字节",
            "生产环境关闭 Swagger / OpenAPI 文档，或为文档路径增加鉴权。");
    }

    private static async Task<Finding?> DefaultPageAsync(string root, string path, string marker, string name, int timeout,
        CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, path), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200 || response.Length > 2_000_000) return null;
        if (!response.Text.Contains(marker, StringComparison.OrdinalIgnoreCase)) return null;
        return new Finding("默认页/测试页", name, path, "移除生产环境中的安装、调试与监控页面，或限制来源 IP。");
    }

    private static async Task<Finding?> InstallAsync(string root, int timeout, CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, "/install"), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200 || response.Length > 300_000) return null;
        var text = response.Text.ToLowerInvariant();
        if (!text.Contains("install") || (!text.Contains("database") && !text.Contains("数据库"))) return null;
        return new Finding("默认页/测试页", "安装向导", "/install", "删除或锁定安装向导，避免被重新初始化或获取数据库配置。");
    }

    private static async Task<Finding?> ActuatorRootAsync(string root, int timeout, CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, "/actuator"), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200 || response.Length > 1_000_000) return null;
        var text = response.Text;
        if (!text.Contains("\"_links\"", StringComparison.OrdinalIgnoreCase) ||
            !text.Contains("\"self\"", StringComparison.OrdinalIgnoreCase)) return null;
        return new Finding("Spring Actuator", "/actuator", $"HTTP 200 · {response.Length} 字节",
            "生产环境限制 Actuator 端点访问，仅保留 health/info 并增加鉴权。");
    }

    private static async Task<Finding?> ActuatorEnvAsync(string root, string path, int timeout,
        CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync(NativeHttp.Combine(root, path), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode != 200 || response.Length > 2_000_000) return null;
        if (!response.Text.Contains("propertySources", StringComparison.OrdinalIgnoreCase)) return null;
        return new Finding("Spring Actuator", path, $"HTTP 200 · {response.Length} 字节",
            "关闭 env 端点或增加鉴权，避免配置与密钥泄露。");
    }

    private static async Task<Finding?> HeapDumpAsync(string root, int timeout, CancellationToken cancellationToken)
    {
        var path = "/actuator/heapdump";
        var response = await NativeHttp.SendAsync(NativeHttp.Combine(root, path), HttpMethod.Head, null, null, true,
            timeout, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != 200) return null;
        if (!long.TryParse(response.Header("Content-Length"), out var size) || size < 1_000_000) return null;
        return new Finding("Spring Actuator", path, $"HTTP 200 · {size:N0} 字节可下载",
            "立即关闭 heapdump 端点，堆转储可能包含内存中的凭据与业务数据。");
    }

    private static async Task<Finding?> RobotsAsync(string root, int timeout, CancellationToken cancellationToken)
    {
        var robots = await NativeHttp.GetAsync(NativeHttp.Combine(root, "/robots.txt"), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (robots.StatusCode == 200)
        {
            var lines = robots.Text.Split('\n')
                .Select(line => line.Trim())
                .Where(line => line.StartsWith("Disallow:", StringComparison.OrdinalIgnoreCase))
                .Select(line => line[9..].Trim())
                .Where(line => line.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var sensitive = lines
                .Where(line => RobotsKeywords.Any(keyword => line.Contains(keyword, StringComparison.OrdinalIgnoreCase)))
                .Take(5)
                .ToArray();
            if (sensitive.Length > 0)
                return new Finding("robots 泄露", "敏感路径", string.Join("、", sensitive),
                    "不要在 robots.txt 中暴露后台、备份或测试路径；这些路径已被直接点名。");
            if (lines.Length > 0)
                return new Finding("robots 泄露", "/robots.txt", $"{lines.Length} 条 Disallow 规则",
                    "robots.txt 可能暴露内网路径，确认其中不含敏感目录。", "info");
        }

        var sitemap = await NativeHttp.GetAsync(NativeHttp.Combine(root, "/sitemap.xml"), null, true, timeout, cancellationToken)
            .ConfigureAwait(false);
        if (sitemap.StatusCode != 200) return null;
        var count = Regex.Matches(sitemap.Text, "<loc>", RegexOptions.IgnoreCase).Count;
        return count == 0
            ? null
            : new Finding("robots 泄露", "/sitemap.xml", $"{count} 个 URL",
                "确认 sitemap 未包含后台、测试或内部接口地址。", "info");
    }

    private static async Task<Finding?> CorsAsync(string url, int timeout, CancellationToken cancellationToken)
    {
        var origin = "https://evil.example";
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Origin"] = origin };
        var response = await NativeHttp.GetAsync(url, headers, true, timeout, cancellationToken).ConfigureAwait(false);
        var allowOrigin = response.Header("Access-Control-Allow-Origin");
        if (allowOrigin.Length == 0) return null;
        var credentials = response.Header("Access-Control-Allow-Credentials");
        if (allowOrigin.Equals(origin, StringComparison.OrdinalIgnoreCase))
            return new Finding("CORS 配置", "任意源反射",
                $"{allowOrigin} · Credentials: {(credentials.Length == 0 ? "未设置" : credentials)}",
                "按白名单校验 Origin，不要将任意来源原样回显。");
        if (allowOrigin == "*" && credentials.Equals("true", StringComparison.OrdinalIgnoreCase))
            return new Finding("CORS 配置", "通配来源 + 凭据", "Access-Control-Allow-Origin: * · Credentials: true",
                "该组合属于错误配置，改为固定来源白名单。");
        if (allowOrigin == "*")
            return new Finding("CORS 配置", "通配来源", "Access-Control-Allow-Origin: *",
                "若接口涉及登录态数据，改为固定来源白名单。", "info");
        return null;
    }

    private static async Task<Finding?> HostHeaderAsync(string url, int timeout, CancellationToken cancellationToken)
    {
        var evil = "evil." + Guid.NewGuid().ToString("N")[..8] + ".example";
        foreach (var header in new[] { "Host", "X-Forwarded-Host" })
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [header] = evil };
            var response = await NativeHttp.GetAsync(url, headers, true, timeout, cancellationToken).ConfigureAwait(false);
            if (!response.Text.Contains(evil, StringComparison.OrdinalIgnoreCase)) continue;
            return new Finding("主机头注入", header + " 回显", $"发送 {header}: {evil} 后出现在响应中",
                "校验 Host / X-Forwarded-Host 白名单，避免链接、跳转与密码重置地址被污染。");
        }
        return null;
    }

    private static IReadOnlyList<Finding> Sensitive(string html)
    {
        var findings = new List<Finding>();
        if (string.IsNullOrWhiteSpace(html)) return findings;
        var text = html.Length > 200_000 ? html[..200_000] : html;

        var ids = IdCardPattern.Matches(text).Select(match => match.Value).Distinct().Take(3).ToArray();
        if (ids.Length > 0)
            findings.Add(new Finding("敏感信息", "身份证号", string.Join("、", ids.Select(Mask)),
                "页面回显个人身份证号，确认是否为测试数据；生产环境不应输出公民身份信息。"));

        var mobiles = MobilePattern.Matches(text).Select(match => match.Value).Distinct().Take(3).ToArray();
        if (mobiles.Length > 0)
            findings.Add(new Finding("敏感信息", "手机号", string.Join("、", mobiles.Select(Mask)),
                "页面回显手机号，确认是否为测试数据，避免泄露个人联系方式。"));

        var emails = EmailPattern.Matches(text).Select(match => match.Value).Distinct().Take(3).ToArray();
        if (emails.Length > 0)
            findings.Add(new Finding("敏感信息", "邮箱地址", string.Join("、", emails),
                "确认页面邮箱是否为可公开信息，避免被批量收集。", "info"));

        var ips = PrivateIpPattern.Matches(text).Select(match => match.Value).Distinct().Take(3).ToArray();
        if (ips.Length > 0)
            findings.Add(new Finding("敏感信息", "内网地址", string.Join("、", ips),
                "页面泄露内网地址，可能暴露内网拓扑，建议移除或替换为占位符。"));

        return findings;
    }

    private static string Mask(string value) =>
        value.Length <= 7 ? value : value[..3] + "****" + value[^4..];
}

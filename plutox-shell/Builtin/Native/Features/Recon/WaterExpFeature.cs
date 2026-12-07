using System.Net.Http;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>水洞：低成本问题快速体检，覆盖响应头缺失、版本与报错页泄露、不安全 HTTP 方法。</summary>
public sealed class WaterExpFeature : INativeFeature
{
    private static readonly (string Name, string Suggestion)[] SecurityHeaders =
    [
        ("X-Frame-Options", "设置 X-Frame-Options: DENY 或 SAMEORIGIN，防止页面被 iframe 嵌套。"),
        ("Content-Security-Policy", "配置内容安全策略，限制脚本与资源加载来源。"),
        ("X-Content-Type-Options", "设置 X-Content-Type-Options: nosniff，避免浏览器 MIME 嗅探。"),
    ];

    private static readonly Regex VersionPattern = new(
        @"(?i)(microsoft-iis|nginx|apache|tomcat|servlet|jsp)[/\s]*[\d.]+", RegexOptions.Compiled);

    private static readonly Regex PoweredPattern = new(
        @"(?i)(asp\.net|php/?\s*[\d.]+)", RegexOptions.Compiled);

    private static readonly Regex PathPattern = new(
        @"[A-Za-z]:\\[^\s<>""']{2,200}", RegexOptions.Compiled);

    public string Id => "water";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var target = request.Target.Trim();
        if (string.IsNullOrWhiteSpace(target)) throw new InvalidOperationException("请填写目标地址");
        var uri = NativeHttp.Url(target);
        var timeout = request.OptionInt("timeout", 8, 1, 30);
        var path = request.Option("path", "/");
        var url = string.IsNullOrWhiteSpace(path) || path == "/"
            ? uri.ToString()
            : NativeHttp.Combine(uri.ToString(), path);

        var result = new NativeScanResult();
        var issues = 0;

        void Add(string category, string item, string evidence, string suggestion, string status = "warn")
        {
            issues++;
            result.Records.Add(new NativeScanRecord
            {
                Title = item,
                Value = evidence,
                Status = status,
                Detail = suggestion,
                Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["category"] = category,
                    ["suggestion"] = suggestion,
                },
            });
        }

        context.Progress(10, "获取响应头");
        var response = await NativeHttp.GetAsync(url, null, true, timeout, cancellationToken).ConfigureAwait(false);
        context.Log($"HTTP {response.StatusCode} · {response.Body.Length} 字节", response.IsSuccess ? "success" : "warn");

        if (response.StatusCode < 400)
        {
            foreach (var (name, suggestion) in SecurityHeaders)
            {
                if (string.IsNullOrWhiteSpace(response.Header(name)))
                    Add("响应头缺失类", name, "缺失", suggestion);
            }
            if (uri.Scheme == "https" && string.IsNullOrWhiteSpace(response.Header("Strict-Transport-Security")))
                Add("响应头缺失类", "Strict-Transport-Security", "缺失", "为 HTTPS 站点设置 HSTS，强制浏览器使用加密连接。");
        }
        else
        {
            context.Log("目标返回异常状态码，跳过响应头缺失判定", "warn");
        }

        var server = response.Header("Server");
        if (server.Length > 0 && VersionPattern.IsMatch(server))
            Add("信息泄露类", "Server", server, "移除或模糊化 Server 头中的产品与版本信息。");

        var powered = response.Header("X-Powered-By");
        if (powered.Length > 0 && PoweredPattern.IsMatch(powered))
            Add("信息泄露类", "X-Powered-By", powered, "移除 X-Powered-By，避免暴露后端技术栈与版本。");

        var cookie = response.Header("Set-Cookie");
        if (cookie.Length > 0)
        {
            if (!cookie.Contains("httponly", StringComparison.OrdinalIgnoreCase))
                Add("响应头缺失类", "Cookie HttpOnly", cookie, "为会话 Cookie 添加 HttpOnly，降低 XSS 窃取风险。");
            if (uri.Scheme == "https" && !cookie.Contains("secure", StringComparison.OrdinalIgnoreCase))
                Add("响应头缺失类", "Cookie Secure", cookie, "为会话 Cookie 添加 Secure，禁止通过明文连接传输。");
            if (!cookie.Contains("samesite", StringComparison.OrdinalIgnoreCase))
                Add("响应头缺失类", "Cookie SameSite", cookie, "为会话 Cookie 设置 SameSite=Lax 或 Strict，降低 CSRF 风险。");
        }

        if (uri.Scheme == "http")
        {
            context.Progress(40, "检测 HTTPS 支持");
            var httpsAvailable = false;
            try
            {
                var httpsUri = new UriBuilder(uri) { Scheme = "https", Port = uri.IsDefaultPort ? 443 : uri.Port }.Uri;
                var httpsResponse = await NativeHttp.GetAsync(httpsUri.ToString(), null, true, timeout, cancellationToken)
                    .ConfigureAwait(false);
                httpsAvailable = httpsResponse.IsSuccess;
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                context.Log($"HTTPS 探测失败：{error.Message}", "info");
            }

            Add("传输安全类", "未使用 HTTPS",
                httpsAvailable ? "HTTP 可访问，HTTPS 同样可用但未强制跳转" : "目标仅通过 HTTP 提供服务，HTTPS 不可用",
                "为站点启用 HTTPS，并将 HTTP 请求 301 跳转到 HTTPS，避免凭据与 Cookie 明文传输。");
        }

        context.Progress(50, "扩展探测：目录列表、接口文档、Actuator、默认页、robots、CORS、主机头");
        var extended = await WaterProbes.RunAsync(uri, response.Text, timeout, cancellationToken).ConfigureAwait(false);
        foreach (var finding in extended)
            Add(finding.Category, finding.Item, finding.Evidence, finding.Suggestion, finding.Status);
        if (extended.Count > 0) context.Log($"扩展探测命中 {extended.Count} 项", "info");

        context.Progress(65, "检测 HTTP 方法");
        try
        {
            var options = await NativeHttp.SendAsync(url, HttpMethod.Options, null, null, true, timeout, cancellationToken)
                .ConfigureAwait(false);
            var allow = options.Header("Allow");
            if (allow.Length > 0)
            {
                result.Records.Add(new NativeScanRecord
                {
                    Title = "Allow 方法",
                    Value = allow,
                    Status = "info",
                    Detail = "服务器 OPTIONS 响应声明的可用方法",
                    Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["category"] = "不安全 HTTP 方法" },
                });
                var risky = new[] { "PUT", "DELETE", "TRACE", "PATCH" }
                    .Where(method => allow.Split(',').Any(value => value.Trim().Equals(method, StringComparison.OrdinalIgnoreCase)))
                    .ToArray();
                if (risky.Length > 0)
                    Add("不安全 HTTP 方法", "Allow 包含危险方法", string.Join(", ", risky),
                        "仅保留业务需要的 HTTP 方法，禁用 PUT/DELETE/TRACE/PATCH。");
            }

            var trace = await NativeHttp.SendAsync(url, HttpMethod.Trace, null, null, true, timeout, cancellationToken)
                .ConfigureAwait(false);
            if (trace.StatusCode == 200)
                Add("不安全 HTTP 方法", "TRACE 已启用", "HTTP 200", "在 Web 服务器配置中禁用 TRACE，避免跨站追踪攻击。");
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            context.Log($"HTTP 方法检测失败：{error.Message}", "warn");
        }

        context.Progress(80, "探测报错页泄露");
        try
        {
            var probe = NativeHttp.Combine(uri.ToString(), "/" + Guid.NewGuid().ToString("N")[..8]);
            var page = await NativeHttp.GetAsync(probe, null, true, timeout, cancellationToken).ConfigureAwait(false);
            if (page.StatusCode is 403 or 404 or 500)
            {
                foreach (var value in PathPattern.Matches(page.Text).Select(match => match.Value).Distinct().Take(5))
                    Add("报错信息泄露", "绝对路径", value, "关闭详细错误页面，统一返回自定义错误页。");

                var tomcat = Regex.Match(page.Text, @"Apache Tomcat/[\d.]+", RegexOptions.IgnoreCase);
                if (tomcat.Success)
                    Add("报错信息泄露", "Tomcat 版本", tomcat.Value, "自定义错误页，避免回显中间件版本。");

                if (page.Text.Contains("The server understood the", StringComparison.OrdinalIgnoreCase))
                    Add("报错信息泄露", "WebLogic 默认错误页", probe, "替换 WebLogic 默认错误页，避免泄露中间件信息。");
            }
            else
            {
                context.Log($"随机路径返回 HTTP {page.StatusCode}，跳过错信息页分析", "info");
            }
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            context.Log($"报错页探测失败：{error.Message}", "warn");
        }

        context.Progress(92, "导出结果");
        var csv = await NativeOutput.WriteCsvAsync(request, context, "water-audit",
            ["category", "item", "evidence", "suggestion"],
            result.Records.Select(record => new object?[]
            {
                record.Data.GetValueOrDefault("category", ""), record.Title, record.Value, record.Detail,
            }),
            cancellationToken).ConfigureAwait(false);
        if (csv.Length > 0) result.Files.Add(csv);

        result.Summary = issues == 0
            ? "未发现可快速报告的低成本问题"
            : $"发现 {issues} 项可报告问题，已按响应头、信息泄露、HTTP 方法与报错页分类";
        context.Progress(100, "完成");
        return result;
    }
}

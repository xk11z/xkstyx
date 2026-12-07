using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>水洞前端分析：组件版本、GET 传敏感数据、JWT 弱算法、Source Map 与 SSL 证书。</summary>
internal static partial class WaterProbes
{
    private static readonly Regex JQueryUrlPattern = new(
        @"(?i)jquery[^\s""'<>]*?[?&]v=(\d+\.\d+\.\d+)", RegexOptions.Compiled);

    private static readonly Regex JQueryBannerPattern = new(
        @"(?i)jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+\.\d+)", RegexOptions.Compiled);

    private static readonly Regex JQueryFilePattern = new(
        @"(?i)jquery[-.](\d+\.\d+\.\d+)", RegexOptions.Compiled);

    private static readonly (string Name, Regex Pattern)[] Components =
    [
        ("Vue", new Regex(@"(?i)\bvue(?:@|/|\.min\.js\?v=)(\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("React", new Regex(@"(?i)\breact(?:@|/)(\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("Bootstrap", new Regex(@"(?i)bootstrap(?:@|\.min\.(?:css|js)\?v=)(\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("ElementUI", new Regex(@"(?i)element-ui(?:@|/)(\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("AngularJS", new Regex(@"(?i)angular(?:@|/|\.min\.js\?v=)(\d+\.\d+\.\d+)", RegexOptions.Compiled)),
    ];

    private static readonly Regex FormPattern = new(
        @"<form\b[^>]*>[\s\S]*?</form>", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex JwtPattern = new(
        @"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", RegexOptions.Compiled);

    private static readonly string[] SensitiveParameters =
        ["password", "passwd", "pwd", "token", "access_token", "idcard", "id_card", "phone", "mobile", "secret", "apikey", "api_key"];

    private static IReadOnlyList<Finding> Frontend(string html)
    {
        var findings = new List<Finding>();
        if (string.IsNullOrWhiteSpace(html)) return findings;

        var version = FirstMatch(html, JQueryUrlPattern) ?? FirstMatch(html, JQueryBannerPattern)
            ?? FirstMatch(html, JQueryFilePattern);
        if (version is not null && Version.TryParse(version, out var parsed))
        {
            if (parsed < new Version(3, 5, 0))
                findings.Add(new Finding("前端组件版本", "jQuery " + version,
                    $"版本 {version}，受 CVE-2020-11022 / CVE-2020-11023 影响（< 3.5.0）",
                    "升级到 jQuery 3.5.0 以上版本。"));
            else
                findings.Add(new Finding("前端组件版本", "jQuery " + version, $"版本 {version}",
                    "从页面移除版本标识，避免资产测绘直接匹配。", "info"));
        }

        foreach (var (name, pattern) in Components)
        {
            var match = pattern.Match(html);
            if (!match.Success) continue;
            findings.Add(new Finding("前端组件版本", name + " " + match.Groups[1].Value,
                $"版本 {match.Groups[1].Value}", "记录版本信息，如涉及已知漏洞请人工确认后升级。", "info"));
        }

        return findings;
    }

    private static string? FirstMatch(string html, Regex pattern)
    {
        var match = pattern.Match(html);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static IReadOnlyList<Finding> SensitiveGet(string html, Uri uri)
    {
        var findings = new List<Finding>();
        foreach (Match form in FormPattern.Matches(html))
        {
            var open = form.Value[..(form.Value.IndexOf('>') + 1)];
            if (!Regex.IsMatch(open, @"method\s*=\s*[""']?get", RegexOptions.IgnoreCase)) continue;
            if (!Regex.IsMatch(form.Value, @"type\s*=\s*[""']?password", RegexOptions.IgnoreCase)) continue;
            findings.Add(new Finding("敏感数据 GET 传输", "密码表单使用 GET",
                "表单 method=get 且包含 password 输入框",
                "登录与敏感信息提交改用 POST，并强制 HTTPS。"));
            break;
        }

        var query = uri.Query;
        if (query.Length > 2)
        {
            var names = SensitiveParameters
                .Where(name => Regex.IsMatch(query, $@"[?&]{Regex.Escape(name)}=", RegexOptions.IgnoreCase))
                .ToArray();
            if (names.Length > 0)
                findings.Add(new Finding("敏感数据 GET 传输", "URL 携带敏感参数",
                    "参数：" + string.Join("、", names),
                    "避免在 URL 中传递敏感信息，改用请求体，防止日志与 Referer 泄露。"));
        }

        return findings;
    }

    private static IReadOnlyList<Finding> Jwt(string html)
    {
        var findings = new List<Finding>();
        if (string.IsNullOrWhiteSpace(html)) return findings;
        foreach (var token in JwtPattern.Matches(html).Select(match => match.Value).Distinct().Take(5))
        {
            var header = DecodeBase64Url(token.Split('.')[0]);
            var algorithm = Regex.Match(header, @"""alg""\s*:\s*""([^""]+)""", RegexOptions.IgnoreCase).Groups[1].Value;
            if (algorithm.Length == 0) continue;
            if (algorithm.Equals("none", StringComparison.OrdinalIgnoreCase))
                findings.Add(new Finding("Token 弱算法", "JWT alg=none",
                    "令牌声明 alg=none，服务端若接受即可伪造任意身份",
                    "强制校验签名算法白名单，拒绝 none 与空签名。"));
            else if (algorithm.StartsWith("HS", StringComparison.OrdinalIgnoreCase))
                findings.Add(new Finding("Token 弱算法", "JWT " + algorithm,
                    "使用对称签名算法，令牌可被离线暴力破解",
                    "确认密钥长度足够（≥32 字节），或改用 RS256/ES256。", "info"));
            if (findings.Count >= 3) break;
        }
        return findings;
    }

    private static string DecodeBase64Url(string value)
    {
        try
        {
            var text = value.Replace('-', '+').Replace('_', '/');
            text = text.PadRight(text.Length + (4 - text.Length % 4) % 4, '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(text));
        }
        catch
        {
            return "";
        }
    }

    private static async Task<Finding?> SourceMapAsync(Uri uri, string html, int timeout, CancellationToken cancellationToken)
    {
        var scripts = Regex.Matches(html, @"<script\b[^>]*src\s*=\s*[""']([^""']+\.js[^""']*)[""']", RegexOptions.IgnoreCase)
            .Select(match => match.Groups[1].Value)
            .Distinct()
            .Take(3);
        foreach (var src in scripts)
        {
            if (!Uri.TryCreate(uri, src, out var scriptUri)) continue;
            if (!scriptUri.Host.Equals(uri.Host, StringComparison.OrdinalIgnoreCase)) continue;
            var mapUrl = scriptUri.GetLeftPart(UriPartial.Path) + ".map";
            var response = await NativeHttp.GetAsync(mapUrl, null, true, timeout, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != 200 || response.Length > 20_000_000) continue;
            if (!response.Text.Contains("sourcesContent", StringComparison.Ordinal) &&
                !response.Text.Contains("\"mappings\"", StringComparison.Ordinal)) continue;
            return new Finding("源码泄露", "Source Map 可访问", mapUrl,
                "生产环境删除 .map 文件或禁止访问，避免前端源码泄露。");
        }
        return null;
    }

    private static async Task<Finding?> CertificateAsync(Uri uri, int timeout, CancellationToken cancellationToken)
    {
        if (uri.Scheme != "https") return null;
        using var client = new TcpClient();
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeout, 1, 30)));
        await client.ConnectAsync(uri.Host, uri.Port, timeoutSource.Token).ConfigureAwait(false);

        X509Certificate2? certificate = null;
        var errors = SslPolicyErrors.None;
        using var ssl = new SslStream(client.GetStream(), false, (_, remote, _, policy) =>
        {
            errors = policy;
            if (remote is not null) certificate = new X509Certificate2(remote);
            return true;
        });
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = uri.Host },
            timeoutSource.Token).ConfigureAwait(false);
        if (certificate is null) return null;

        try
        {
            var now = DateTime.UtcNow;
            if (certificate.NotAfter.ToUniversalTime() < now)
                return new Finding("SSL 证书", "证书已过期", $"到期时间 {certificate.NotAfter:yyyy-MM-dd}",
                    "更新 SSL 证书。");
            if (certificate.NotBefore.ToUniversalTime() > now)
                return new Finding("SSL 证书", "证书尚未生效", $"生效时间 {certificate.NotBefore:yyyy-MM-dd}",
                    "检查服务器时间与证书配置。");
            if (certificate.Subject == certificate.Issuer)
                return new Finding("SSL 证书", "自签名证书", certificate.Subject,
                    "使用受信任 CA 签发的证书，避免浏览器告警与中间人风险。");
            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                return new Finding("SSL 证书", "证书与域名不匹配", $"{certificate.Subject} · 访问 {uri.Host}",
                    "申请包含当前域名的证书，避免传输被劫持。");
            var days = (certificate.NotAfter - now).Days;
            if (days <= 30)
                return new Finding("SSL 证书", "证书即将过期", $"剩余 {days} 天 · {certificate.NotAfter:yyyy-MM-dd}",
                    "及时续签证书。", "info");
            return null;
        }
        finally
        {
            certificate.Dispose();
        }
    }
}

using System.Net.Sockets;
using System.Text;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Poc;

public static class PortsCatalog
{
    public static readonly IReadOnlyList<PocRule> Rules =
    [
        new PocRule
        {
            Source = "ports/memcache_unauth_11211.py", Mode = "port", Title = "Memcahe 未授权访问",
            About = "https://blog.csdn.net/chest_/article/details/105808673, https://blog.csdn.net/qq_23936389/article/details/81256118",
            VerifyAsync = async execution =>
            {
                var port = execution.Port(11211);
                var body = await PocProtocols.ExchangeAsync(execution, execution.Host, port, "stats\r\n"u8.ToArray()).ConfigureAwait(false);
                var text = Encoding.UTF8.GetString(body);
                var outcome = PocOutcome.From(text.Contains("STAT version", StringComparison.Ordinal),
                    text.Contains("STAT version", StringComparison.Ordinal) ? "stats 无需认证并返回 STAT version" : "未获得 Memcache 统计信息");
                outcome.Url = $"{execution.Host}:{port}";
                outcome.Data["port"] = port.ToString();
                outcome.Data["response"] = PocText.Excerpt(text);
                return outcome;
            },
        }.Document("verify", "TCP", "11211: stats\\r\\n", "响应包含 STAT version", body: "stats\\r\\n"),
        new PocRule
        {
            Source = "ports/redis_6379.py", Mode = "port", Title = "Redis 4.x/5.x 未授权访问漏洞",
            About = "https://github.com/vulhub/redis-rogue-getshell",
            VerifyAsync = async execution =>
            {
                var port = execution.Port(6379);
                var body = await PocProtocols.ExchangeAsync(execution, execution.Host, port, "*1\r\n$4\r\ninfo\r\n"u8.ToArray()).ConfigureAwait(false);
                var text = Encoding.UTF8.GetString(body);
                var matched = text.Contains("redis_version", StringComparison.Ordinal);
                var outcome = PocOutcome.From(matched, matched ? "INFO 无需认证并泄露 redis_version" : "未获得 Redis INFO");
                outcome.Url = $"{execution.Host}:{port}";
                outcome.Data["port"] = port.ToString();
                outcome.Data["response"] = PocText.Excerpt(text);
                return outcome;
            },
        }.Document("verify", "TCP", "6379: RESP INFO", "响应包含 redis_version", body: "*1\\r\\n$4\\r\\ninfo\\r\\n"),
        new PocRule
        {
            Source = "ports/rsync_unauth_873.py", Mode = "port", Title = "Rsync 未授权访问",
            About = "https://www.freebuf.com/articles/web/317695.html",
            VerifyAsync = RsyncVerifyAsync,
        }.Document("verify", "TCP", "873: @RSYNCD 握手 + #list", "模块列表可匿名读取且未要求认证", body: "@RSYNCD: 31.0\\n#list\\n"),
        new PocRule
        {
            Source = "ports/sunlogin_rce.py", Mode = "port", Title = "向日葵 11.0.0.33162 远程命令执行(CNVD-2022-10270)",
            About = "https://github.com/Mr-xn/sunlogin_rce",
            VerifyAsync = async execution =>
            {
                var first = await execution.GetAsync().ConfigureAwait(false);
                if (!first.Text.Contains("Verification failure", StringComparison.Ordinal))
                    return PocOutcome.No("首页不含 Verification failure", first);
                var url = execution.Url("/cgi-bin/rpc?action=verify-haras");
                var second = await execution.GetAsync(url).ConfigureAwait(false);
                var cid = execution.Capture("\"verify_string\"\\s*:\\s*\"([^\"]+)\"", second.Text);
                var outcome = PocOutcome.From(cid.Length > 0, cid.Length > 0 ? "获取到 verify_string" : "未获取到 verify_string", second);
                outcome.Data["cid"] = cid;
                outcome.Data["payload"] = url;
                return outcome;
            },
        }.Document("verify", "GET", "/cgi-bin/rpc?action=verify-haras", "首页含 Verification failure 且 JSON 含 verify_string"),
        new PocRule
        {
            Source = "ports/zookeeper_unauthorized.py", Mode = "port", Title = "Zookeeper未授权访问",
            About = "https://www.cnblogs.com/stuka/p/14716926.html",
            VerifyAsync = async execution =>
            {
                var ports = execution.Request.Options.ContainsKey("port")
                    ? new[] { execution.Port(2181) }
                    : new[] { 2181, 2182 };
                var exposed = new List<int>();
                var evidence = new StringBuilder();
                foreach (var port in ports)
                {
                    try
                    {
                        var body = await PocProtocols.ExchangeAsync(execution, execution.Host, port, "envi"u8.ToArray()).ConfigureAwait(false);
                        var text = Encoding.UTF8.GetString(body);
                        evidence.AppendLine($"{port}: {PocText.Excerpt(text, 2000)}");
                        if (text.Contains("Environment", StringComparison.Ordinal)) exposed.Add(port);
                    }
                    catch (Exception error) when (error is SocketException or IOException or TimeoutException or OperationCanceledException
                        && !execution.CancellationToken.IsCancellationRequested)
                    {
                        evidence.AppendLine($"{port}: {error.Message}");
                    }
                }
                var outcome = PocOutcome.From(exposed.Count > 0, exposed.Count > 0
                    ? "envi 无需认证并返回 Environment：" + string.Join(",", exposed) : "两个默认端口均未泄露 Environment");
                outcome.Url = execution.Host;
                outcome.Data["ports"] = string.Join(",", exposed);
                outcome.Data["response"] = PocText.Excerpt(evidence.ToString());
                return outcome;
            },
        }.Document("verify", "TCP", "2181/2182: envi", "响应包含 Environment", body: "envi"),
    ];

    private static async Task<PocOutcome> RsyncVerifyAsync(PocExecution execution)
    {
        var port = execution.Port(873);
        using var client = await PocProtocols.ConnectAsync(execution, execution.Host, port).ConfigureAwait(false);
        await using var stream = client.GetStream();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(execution.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(execution.Timeout));
        var banner = Encoding.ASCII.GetString(await PocProtocols.ReadOnceAsync(stream, 8192, timeout.Token).ConfigureAwait(false));
        var responseText = banner;
        var matched = false;
        if (banner.Contains("@RSYNCD:", StringComparison.Ordinal))
        {
            await PocProtocols.WriteAsciiAsync(stream, "@RSYNCD: 31.0\n#list\n", timeout.Token).ConfigureAwait(false);
            using var response = new MemoryStream();
            var buffer = new byte[8192];
            for (var round = 0; round < 4 && response.Length < 65536; round++)
            {
                int read;
                try { read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!execution.CancellationToken.IsCancellationRequested) { break; }
                if (read == 0) break;
                response.Write(buffer, 0, read);
                var current = Encoding.ASCII.GetString(response.ToArray());
                if (current.Contains("@RSYNCD: EXIT", StringComparison.Ordinal)) break;
            }
            responseText += Encoding.ASCII.GetString(response.ToArray());
            matched = response.Length > 0
                && !responseText.Contains("AUTHREQD", StringComparison.OrdinalIgnoreCase)
                && !responseText.Contains("access denied", StringComparison.OrdinalIgnoreCase)
                && (responseText.Contains("@RSYNCD: OK", StringComparison.Ordinal)
                    || responseText.Contains("@RSYNCD: EXIT", StringComparison.Ordinal)
                    || responseText.Split('\n').Any(line => line.Contains("  ") && !line.StartsWith("@", StringComparison.Ordinal)));
        }
        var outcome = PocOutcome.From(matched, matched ? "Rsync 模块列表可匿名读取" : "Rsync 需要认证或未返回模块列表");
        outcome.Url = $"{execution.Host}:{port}";
        outcome.Data["port"] = port.ToString();
        outcome.Data["response"] = PocText.Excerpt(responseText);
        return outcome;
    }
}

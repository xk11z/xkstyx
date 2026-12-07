using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>CDN 综合识别和原 cdnscan.py 的六类源站候选查询。</summary>
internal static class DomainCdn
{
    private static readonly string[] DnsServers = ["114.114.114.114", "8.8.8.8", "223.6.6.6", "1.2.4.8", "208.67.222.222"];

    private static readonly Dictionary<string, string> DohProviders = new()
    {
        ["Google(US)"] = "https://dns.google/resolve",
        ["Cloudflare(全球)"] = "https://cloudflare-dns.com/dns-query",
        ["Quad9(CH)"] = "https://dns.quad9.net:5053/dns-query",
        ["AdGuard(CY)"] = "https://dns.adguard-dns.com/resolve",
        ["OpenDNS(US)"] = "https://doh.opendns.com/dns-query",
        ["DNSPod(CN)"] = "https://doh.pub/dns-query",
    };

    private static readonly string[] PhpInfoPaths = ["phpinfo.php", "pi.php", "php.php", "i.php", "test.php", "info.php"];

    private sealed class MultiResolution
    {
        public ConcurrentDictionary<string, byte> Ips { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<(string Server, NativeDnsResult? Result, string Error)> Outcomes { get; } = [];
    }

    private sealed class Candidates
    {
        private readonly ConcurrentDictionary<string, ConcurrentBag<string>> _sources = new(StringComparer.OrdinalIgnoreCase);
        public int Count => _sources.Count;

        public void Add(string value, string source, bool excludeCdn = true)
        {
            if (!IPAddress.TryParse(value, out var address) || !IntelligenceShared.IsPublic(address)) return;
            if (excludeCdn && IntelligenceShared.MatchCdnNetwork(address).IsCdn) return;
            _sources.GetOrAdd(address.ToString(), _ => []).Add(source);
        }

        public IEnumerable<(string Ip, string Sources)> All() => _sources
            .OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
            .Select(pair => (pair.Key, string.Join(',', pair.Value.Distinct().OrderBy(value => value))));
    }

    public static async Task RunAsync(List<NativeScanRecord> records, string domain, int threads, int timeout,
        bool bypass, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var aTask = SafeQuery(domain, DnsRecordType.A, null, Math.Min(timeout, 8), cancellationToken);
        var aaaaTask = SafeQuery(domain, DnsRecordType.AAAA, null, Math.Min(timeout, 8), cancellationToken);
        var cnameTask = SafeQuery(domain, DnsRecordType.CNAME, null, Math.Min(timeout, 8), cancellationToken);
        await Task.WhenAll(aTask, aaaaTask, cnameTask).ConfigureAwait(false);
        var a = aTask.Result;
        var aaaa = aaaaTask.Result;
        var cname = cnameTask.Result;
        if (a.Result is null && aaaa.Result is null)
            throw new InvalidOperationException($"域名无法解析：A={a.Error}；AAAA={aaaa.Error}");

        var allIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var outcome in new[] { a, aaaa })
        {
            if (outcome.Result is null)
            {
                records.Add(Make("ip", domain, "DNS 解析受限", outcome.Error, "restricted"));
                continue;
            }
            foreach (var item in outcome.Result.Records.Where(item => item.Type is DnsRecordType.A or DnsRecordType.AAAA))
            {
                if (!IPAddress.TryParse(item.Value, out _)) continue;
                allIps.Add(item.Value);
                var record = Make("ip", domain, "解析 IP", item.Value, "success", $"类型 {item.Type}，TTL {item.Ttl}");
                record.Data["ip"] = item.Value;
                records.Add(record);
            }
        }

        var cnames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (cname.Result is not null)
        {
            foreach (var item in cname.Result.Records.Where(item => item.Type == DnsRecordType.CNAME)) cnames.Add(item.Value.TrimEnd('.'));
        }
        foreach (var item in (a.Result?.Records ?? []).Concat(aaaa.Result?.Records ?? []).Where(item => item.Type == DnsRecordType.CNAME))
            cnames.Add(item.Value.TrimEnd('.'));
        await ExpandCnameChain(domain, cnames, timeout, cancellationToken).ConfigureAwait(false);
        foreach (var value in cnames) records.Add(Make("ip", domain, "CNAME", value));

        var rules = IntelligenceShared.LoadCnameRules();
        if (!string.IsNullOrWhiteSpace(rules.Warning)) records.Add(Make("ip", domain, "CNAME 规则库提示", rules.Warning, "warning"));
        var isCdn = false;
        var cdnName = "未知";
        var reason = "";
        foreach (var value in cnames)
        {
            var matched = rules.Match(value);
            if (matched is null) continue;
            isCdn = true;
            cdnName = matched;
            reason = $"CNAME 指向 {value}（{matched}）";
            break;
        }

        context.Progress(15, "正在通过五个递归 DNS 服务器分析 CDN 特征");
        var multi = await ResolveMulti(domain, timeout, cancellationToken).ConfigureAwait(false);
        foreach (var outcome in multi.Outcomes)
        {
            if (outcome.Result is null)
                records.Add(Make("ip", domain, "多 DNS 解析受限", outcome.Server + "：" + outcome.Error, "restricted"));
            else
            {
                var values = outcome.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value).ToArray();
                records.Add(Make("ip", domain, "多 DNS 节点", outcome.Server,
                    values.Length == 0 ? "empty" : "info", values.Length == 0 ? "无 A 记录" : string.Join(',', values)));
            }
        }
        foreach (var ip in multi.Ips.Keys) allIps.Add(ip);
        if (multi.Ips.Count > 1 && !isCdn)
        {
            isCdn = true;
            cdnName = "CDN 加速（多节点）";
            reason = $"多 DNS 解析返回 {multi.Ips.Count} 个不同 IP（CDN 特征）";
        }

        if (!isCdn)
        {
            foreach (var text in multi.Ips.Keys)
            {
                if (!IPAddress.TryParse(text, out var address)) continue;
                var local = IntelligenceShared.MatchCdnNetwork(address);
                if (local.IsCdn)
                {
                    isCdn = true;
                    cdnName = "已知 CDN 网段";
                    reason = local.Reason;
                    break;
                }
                try
                {
                    var network = await IntelligenceShared.QueryIpWhoAsync(address, Math.Min(timeout, 6), cancellationToken).ConfigureAwait(false);
                    var match = IntelligenceShared.MatchCdn(address, network);
                    if (!match.IsCdn) continue;
                    isCdn = true;
                    cdnName = $"ASN {match.Asn}（{IntelligenceShared.Unknown(match.Organization)}）";
                    reason = match.Reason;
                    break;
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception error)
                {
                    records.Add(Make("ip", domain, "ASN/CDN 查询受限", text + "：" + error.Message, "restricted"));
                }
            }
        }

        if (!isCdn)
        {
            context.Progress(25, "快速 CDN 检测未命中，正在执行六节点 DoH 确认");
            var doh = await ResolveDoh(domain, timeout, cancellationToken).ConfigureAwait(false);
            foreach (var outcome in doh.Outcomes)
            {
                if (outcome.Result is null)
                {
                    records.Add(Make("ip", domain, "DoH 节点受限", outcome.Server + "：" + outcome.Error, "restricted"));
                    continue;
                }
                var values = outcome.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value).ToArray();
                records.Add(Make("ip", domain, "DoH 节点", outcome.Server,
                    values.Length == 0 ? "empty" : "info", values.Length == 0 ? "无 A 记录" : string.Join(',', values)));
            }
            foreach (var ip in doh.Ips.Keys) allIps.Add(ip);
            if (doh.Ips.Count > 1)
            {
                isCdn = true;
                cdnName = "CDN 加速（多节点多 IP）";
                reason = $"全球 DoH 多解析器返回 {doh.Ips.Count} 个不同 IP（CDN 特征）";
            }
        }

        if (string.IsNullOrWhiteSpace(reason)) reason = isCdn ? "检测到 CDN 特征" : "未检测到 CDN 特征（单一 IP 解析、无 CNAME 命中）";
        records.Add(Make("ip", domain, "CDN 检测", isCdn ? $"检测到 CDN：{cdnName}" : "未检测到 CDN",
            isCdn ? "warning" : "success", reason));
        if (!isCdn)
        {
            foreach (var ip in allIps.OrderBy(value => value, StringComparer.OrdinalIgnoreCase))
            {
                if (IPAddress.TryParse(ip, out var address) && IntelligenceShared.IsPublic(address))
                    records.Add(Make("ip", domain, "可能的真实 IP", ip, "success", "未检测到 CDN 特征"));
            }
            return;
        }
        if (!bypass)
        {
            records.Add(Make("ip", domain, "CDN 源站候选查询", "已按 bypass=false 跳过", "info"));
            return;
        }

        context.Progress(32, "检测到 CDN，开始六类源站候选查询");
        var targetUrl = await FindTargetUrl(domain, timeout, cancellationToken).ConfigureAwait(false);
        if (targetUrl is null)
            records.Add(Make("ip", domain, "目标 Web 基准", "HTTP/HTTPS 均不可达，phpinfo 与 C 段比对将跳过", "restricted"));
        var candidates = new Candidates();
        var subdomainIps = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

        var before = candidates.Count;
        await BypassSubdomains(domain, threads, candidates, subdomainIps, cancellationToken).ConfigureAwait(false);
        records.Add(Make("ip", domain, "绕过 1：常见子域名", $"新增 {candidates.Count - before} 个候选；共解析 {subdomainIps.Count} 个 IP"));
        before = candidates.Count;
        await BypassHistoricalDns(domain, timeout, candidates, cancellationToken).ConfigureAwait(false);
        records.Add(Make("ip", domain, "绕过 2：历史 DNS", $"新增 {candidates.Count - before} 个候选"));
        if (targetUrl is not null)
        {
            before = candidates.Count;
            await BypassPhpInfo(targetUrl, timeout, candidates, cancellationToken).ConfigureAwait(false);
            records.Add(Make("ip", domain, "绕过 3：phpinfo 泄露", $"新增 {candidates.Count - before} 个候选"));
        }
        before = candidates.Count;
        await BypassMxTxt(domain, candidates, cancellationToken).ConfigureAwait(false);
        records.Add(Make("ip", domain, "绕过 4：MX/TXT/SPF", $"新增 {candidates.Count - before} 个候选"));
        before = candidates.Count;
        await BypassApex(domain, timeout, candidates, cancellationToken).ConfigureAwait(false);
        records.Add(Make("ip", domain, "绕过 5：www→apex", domain.StartsWith("www.", StringComparison.OrdinalIgnoreCase)
            ? $"新增 {candidates.Count - before} 个候选" : "域名不以 www. 开头，未执行"));
        if (targetUrl is not null && !subdomainIps.IsEmpty)
        {
            before = candidates.Count;
            await BypassCScan(subdomainIps.Keys, domain, targetUrl, threads, context, candidates, cancellationToken).ConfigureAwait(false);
            records.Add(Make("ip", domain, "绕过 6：Host 头 C 段比对", $"新增 {candidates.Count - before} 个候选"));
        }

        if (candidates.Count == 0)
        {
            records.Add(Make("ip", domain, "CDN 源站候选", "未找到候选真实 IP", "empty",
                "可进一步通过被动 DNS、FOFA/Shodan 或 SSL 证书反查进行人工验证"));
            return;
        }
        foreach (var item in candidates.All())
        {
            var record = Make("ip", domain, "候选真实 IP", item.Ip, "success", "需使用 IP+Host 头进一步人工验证");
            record.Data["ip"] = item.Ip;
            record.Data["source"] = item.Sources;
            records.Add(record);
        }
    }

    private static async Task ExpandCnameChain(string domain, HashSet<string> cnames, int timeout,
        CancellationToken cancellationToken)
    {
        var current = domain;
        for (var depth = 0; depth < 8; depth++)
        {
            var target = cnames.LastOrDefault();
            if (target is null || target.Equals(current, StringComparison.OrdinalIgnoreCase)) break;
            current = target;
            var outcome = await SafeQuery(current, DnsRecordType.CNAME, null, Math.Min(timeout, 5), cancellationToken).ConfigureAwait(false);
            var next = outcome.Result?.Records.FirstOrDefault(item => item.Type == DnsRecordType.CNAME)?.Value.TrimEnd('.');
            if (string.IsNullOrWhiteSpace(next) || !cnames.Add(next)) break;
        }
    }

    private static async Task<MultiResolution> ResolveMulti(string domain, int timeout, CancellationToken cancellationToken)
    {
        var result = new MultiResolution();
        var outcomes = await Task.WhenAll(DnsServers.Select(async server =>
        {
            var outcome = await SafeQuery(domain, DnsRecordType.A, server, Math.Min(timeout, 4), cancellationToken).ConfigureAwait(false);
            return (Server: server, outcome.Result, outcome.Error);
        })).ConfigureAwait(false);
        result.Outcomes.AddRange(outcomes);
        foreach (var outcome in outcomes)
        {
            if (outcome.Result is null) continue;
            foreach (var ip in outcome.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value))
                if (IPAddress.TryParse(ip, out var address) && IntelligenceShared.IsPublic(address)) result.Ips.TryAdd(ip, 0);
        }
        return result;
    }

    private static async Task<MultiResolution> ResolveDoh(string domain, int timeout, CancellationToken cancellationToken)
    {
        var result = new MultiResolution();
        var outcomes = await Task.WhenAll(DohProviders.Select(async pair =>
        {
            try
            {
                var response = await NativeDns.QueryDohAsync(domain, DnsRecordType.A, pair.Value,
                    Math.Clamp(timeout, 2, 8), cancellationToken).ConfigureAwait(false);
                return (Server: pair.Key, Result: response, Error: response.ResponseCode == 0 ? "" : $"DNS 状态 {response.ResponseCode}");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) { return (Server: pair.Key, Result: (NativeDnsResult?)null, Error: error.Message); }
        })).ConfigureAwait(false);
        foreach (var outcome in outcomes)
        {
            var effective = !string.IsNullOrWhiteSpace(outcome.Error) && outcome.Result is not null
                ? (outcome.Server, Result: null, outcome.Error)
                : outcome;
            result.Outcomes.Add(effective);
            if (effective.Result is null) continue;
            foreach (var ip in effective.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value))
                if (IPAddress.TryParse(ip, out var address) && IntelligenceShared.IsPublic(address)) result.Ips.TryAdd(ip, 0);
        }
        return result;
    }

    private static async Task BypassSubdomains(string domain, int threads, Candidates candidates,
        ConcurrentDictionary<string, byte> allIps, CancellationToken cancellationToken)
    {
        await Parallel.ForEachAsync(IntelligenceShared.CommonSubdomains, new ParallelOptions
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = cancellationToken,
        }, async (prefix, token) =>
        {
            var host = prefix + "." + domain;
            var outcome = await SafeQuery(host, DnsRecordType.A, null, 2, token).ConfigureAwait(false);
            if (outcome.Result is null) return;
            foreach (var value in outcome.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value))
            {
                if (!IPAddress.TryParse(value, out var address) || !IntelligenceShared.IsPublic(address)) continue;
                allIps.TryAdd(value, 0);
                candidates.Add(value, "子域名 " + host);
            }
        }).ConfigureAwait(false);
    }

    private static async Task BypassHistoricalDns(string domain, int timeout, Candidates candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            var response = await NativeHttp.GetAsync($"https://site.ip138.com/{domain}/",
                new Dictionary<string, string> { ["Referer"] = "http://www.baidu.com/" },
                false, timeout, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != 200) return;
            foreach (Match match in Regex.Matches(response.Text,
                         "(?is)<a\\s+href=[\"'].*?[\"']\\s+target=[\"']_blank[\"']>(\\d{1,3}(?:\\.\\d{1,3}){3})</a>"))
                candidates.Add(match.Groups[1].Value, "ip138 历史 DNS");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException)
        {
            // 该来源失败不影响其他独立绕过来源，最终汇总会保留已发现候选。
        }
    }

    private static async Task BypassPhpInfo(string targetUrl, int timeout, Candidates candidates,
        CancellationToken cancellationToken)
    {
        foreach (var path in PhpInfoPaths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var url = targetUrl.TrimEnd('/') + "/" + path;
                var response = await NativeHttp.GetAsync(url, null, false, Math.Min(timeout, 5), cancellationToken).ConfigureAwait(false);
                if (!Regex.IsMatch(response.Text, "<title>phpinfo\\(\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) continue;
                foreach (var line in response.Text.Split('\n'))
                {
                    if (!line.Contains("SERVER_ADDR", StringComparison.OrdinalIgnoreCase)) continue;
                    var match = Regex.Match(IntelligenceShared.PlainText(line), "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
                    if (match.Success) candidates.Add(match.Value, "phpinfo " + path, false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException)
            {
                // 单一路径不存在或超时后继续检测其他常见泄露路径。
            }
        }
    }

    private static async Task BypassMxTxt(string domain, Candidates candidates, CancellationToken cancellationToken)
    {
        var mx = await SafeQuery(domain, DnsRecordType.MX, null, 3, cancellationToken).ConfigureAwait(false);
        if (mx.Result is not null)
        {
            foreach (var record in mx.Result.Records.Where(item => item.Type == DnsRecordType.MX))
            {
                var host = record.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.TrimEnd('.');
                if (string.IsNullOrWhiteSpace(host)) continue;
                var resolved = await SafeQuery(host, DnsRecordType.A, null, 3, cancellationToken).ConfigureAwait(false);
                if (resolved.Result is null) continue;
                foreach (var ip in resolved.Result.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value))
                    candidates.Add(ip, "MX " + host);
            }
        }
        var txt = await SafeQuery(domain, DnsRecordType.TXT, null, 3, cancellationToken).ConfigureAwait(false);
        if (txt.Result is null) return;
        foreach (var record in txt.Result.Records.Where(item => item.Type == DnsRecordType.TXT))
        {
            foreach (Match match in Regex.Matches(record.Value, "ip4:((?:\\d{1,3}\\.){3}\\d{1,3}(?:/\\d{1,2})?)", RegexOptions.IgnoreCase))
                candidates.Add(match.Groups[1].Value.Split('/')[0], "TXT/SPF");
        }
    }

    private static async Task BypassApex(string domain, int timeout, Candidates candidates, CancellationToken cancellationToken)
    {
        if (!domain.StartsWith("www.", StringComparison.OrdinalIgnoreCase)) return;
        var apex = domain[4..];
        var resolved = await ResolveMulti(apex, timeout, cancellationToken).ConfigureAwait(false);
        var cname = await SafeQuery(apex, DnsRecordType.CNAME, null, Math.Min(timeout, 4), cancellationToken).ConfigureAwait(false);
        var hasCname = cname.Result?.Records.Any(item => item.Type == DnsRecordType.CNAME) == true;
        if (!hasCname && resolved.Ips.Count == 1) candidates.Add(resolved.Ips.Keys.First(), "www→apex 主域");
    }

    private static async Task BypassCScan(IEnumerable<string> sourceIps, string domain, string targetUrl, int threads,
        NativeExecutionContext context, Candidates candidates, CancellationToken cancellationToken)
    {
        var originLength = await OriginLength(targetUrl, cancellationToken).ConfigureAwait(false);
        if (originLength <= 0) return;
        var uri = new Uri(targetUrl);
        var port = uri.IsDefaultPort ? uri.Scheme == "https" ? 443 : 80 : uri.Port;
        var networks = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        foreach (var text in sourceIps)
        {
            if (!IPAddress.TryParse(text, out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                !IntelligenceShared.IsPublic(address)) continue;
            var bytes = address.GetAddressBytes();
            networks.TryAdd($"{bytes[0]}.{bytes[1]}.{bytes[2]}", 0);
        }
        var count = networks.Count * 256;
        context.Log($"C 段候选验证：{networks.Count} 个网段，{count} 个地址，基准响应长度 {originLength}");
        await Parallel.ForEachAsync(EnumerateCNetworks(networks.Keys, cancellationToken), new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Math.Max(threads, 30), 1, 50),
            CancellationToken = cancellationToken,
        }, async (address, token) =>
        {
            var url = $"{uri.Scheme}://{address}:{port}/";
            var withoutHost = await ResponseLength(url, null, token).ConfigureAwait(false);
            var withHost = await ResponseLength(url, domain, token).ConfigureAwait(false);
            if (withHost == originLength || withoutHost == originLength)
                candidates.Add(address.ToString(), "C 段 Host 头长度比对", false);
        }).ConfigureAwait(false);
    }

    private static IEnumerable<IPAddress> EnumerateCNetworks(IEnumerable<string> networks, CancellationToken cancellationToken)
    {
        foreach (var network in networks)
        for (var last = 0; last <= 255; last++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return IPAddress.Parse(network + "." + last.ToString(CultureInfo.InvariantCulture));
        }
    }

    private static async Task<long> OriginLength(string targetUrl, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var length = await ResponseLength(targetUrl, null, cancellationToken, false, 8).ConfigureAwait(false);
            if (length > 0) return length;
        }
        return 0;
    }

    private static async Task<long> ResponseLength(string url, string? host, CancellationToken cancellationToken,
        bool requireOk = true, int timeout = 3)
    {
        try
        {
            var headers = host is null ? null : new Dictionary<string, string> { ["Host"] = host };
            var response = await NativeHttp.GetAsync(url, headers, false, timeout, cancellationToken).ConfigureAwait(false);
            return !requireOk || response.StatusCode == 200 ? response.Length : 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException or OperationCanceledException)
        {
            return 0;
        }
    }

    private static async Task<string?> FindTargetUrl(string domain, int timeout, CancellationToken cancellationToken)
    {
        foreach (var scheme in new[] { "https", "http" })
        {
            try
            {
                var url = scheme + "://" + domain;
                var response = await NativeHttp.GetAsync(url, null, false, Math.Min(timeout, 5), cancellationToken).ConfigureAwait(false);
                if (response.StatusCode < 500) return url;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException)
            {
                // HTTPS 不可用时按原逻辑回退 HTTP。
            }
        }
        return null;
    }

    private static async Task<(NativeDnsResult? Result, string Error)> SafeQuery(string name, DnsRecordType type,
        string? server, int timeout, CancellationToken cancellationToken)
    {
        try
        {
            var result = await NativeDns.QueryAsync(name, type, server, timeout, cancellationToken).ConfigureAwait(false);
            return (result, result.ResponseCode == 0 ? "" : $"DNS 状态 {result.ResponseCode}");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) { return (null, error.Message); }
    }

    private static NativeScanRecord Make(string module, string target, string title, string value,
        string status = "info", string detail = "") => IntelligenceShared.Record(title, value, status, detail, module, target);
}

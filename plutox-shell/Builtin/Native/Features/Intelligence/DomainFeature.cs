using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>
/// 域名 WHOIS/RDAP、DNS（含 SPF/DMARC）、子域名（含泛解析抑制与 CNAME 接管检测）、
/// TLS 证书详情、常见端口扫描、ICP 备案以及 CDN 检测与源站候选查询。
/// 模式：whois、ip、dns、subdomain、cert、port、icp、all。
/// </summary>
public sealed class DomainFeature : INativeFeature
{
    private static readonly DnsRecordType[] RecordTypes =
    [
        DnsRecordType.A, DnsRecordType.MX, DnsRecordType.NS, DnsRecordType.CNAME, DnsRecordType.TXT,
        DnsRecordType.SOA, DnsRecordType.PTR, DnsRecordType.SRV, DnsRecordType.AAAA,
    ];

    /// <summary>常见可接管服务的 CNAME 后缀指纹。</summary>
    private static readonly (string Suffix, string Service)[] TakeoverFingerprints =
    [
        ("github.io", "GitHub Pages"),
        ("s3.amazonaws.com", "AWS S3"),
        ("herokuapp.com", "Heroku"),
        ("azurewebsites.net", "Azure App Service"),
        ("cloudfront.net", "AWS CloudFront"),
        ("trafficmanager.net", "Azure Traffic Manager"),
        ("blob.core.windows.net", "Azure Blob Storage"),
        ("netlify.app", "Netlify"),
        ("vercel.app", "Vercel"),
        ("bitbucket.io", "Bitbucket Pages"),
        ("ghost.io", "Ghost"),
        ("surge.sh", "Surge"),
        ("pantheon.io", "Pantheon"),
        ("readme.io", "ReadMe"),
        ("zendesk.com", "Zendesk"),
        ("statuspage.io", "Statuspage"),
        ("tumblr.com", "Tumblr"),
        ("myshopify.com", "Shopify"),
        ("wordpress.com", "WordPress"),
    ];

    /// <summary>无权访问占位页面时返回的典型正文特征。</summary>
    private static readonly string[] TakeoverResponseMarkers =
    [
        "NoSuchBucket", "NoSuchKey", "There isn't a GitHub Pages site here", "No such app",
        "The specified bucket does not exist", "Project not found",
    ];

    /// <summary>常见端口，用于 SRC 场景的快速 TCP 探测。</summary>
    private static readonly int[] CommonPorts =
    [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 873, 993, 995, 1433, 1521, 2049,
        2375, 3306, 3389, 5432, 5900, 6379, 7001, 8080, 8081, 8443, 9000, 9090, 9200, 11211, 27017,
    ];

    /// <summary>需要主动发送 HEAD 请求以获取 banner 的 HTTP 类端口。</summary>
    private static readonly int[] HttpProbePorts = [80, 8080, 8081, 9000, 9090, 9200];

    /// <summary>ICP 备案接口字段名可能变化，按别名做宽松映射。</summary>
    private static readonly Dictionary<string, string[]> IcpFieldAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["主办单位"] = ["name", "unit", "unitName", "company", "organizer", "owner", "主办单位", "单位名称"],
        ["备案号"] = ["icp", "icpCode", "icpNumber", "icpNo", "beian", "license", "备案号", "备案许可证号"],
        ["单位性质"] = ["nature", "unitNature", "type", "category", "单位性质"],
    };

    public string Id => "domain";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var domain = IntelligenceShared.NormalizeDomain(request.Target);
        var mode = IntelligenceShared.Option(request, "mode", "domain-mode", "all").Trim().ToLowerInvariant();
        if (mode is not ("whois" or "ip" or "dns" or "subdomain" or "cert" or "port" or "icp" or "all"))
            throw new InvalidOperationException("域名查询模块应为 whois、ip、dns、subdomain、cert、port、icp 或 all");
        var threads = request.OptionInt("threads", request.OptionInt("t", mode == "port" ? 20 : 10, 1, 100), 1, 100);
        var timeout = request.OptionInt("timeout", 8, 1, 60);
        var bypass = request.OptionBool("bypass", request.OptionBool("cdn_bypass", true));
        var whoisServer = request.Option("whois_server").Trim();
        var whoisPort = request.OptionInt("whois_port", 43, 1, 65535);
        var includeRdap = request.OptionBool("rdap", true);
        var dnsServer = request.Option("dns_server").Trim();
        var result = new NativeScanResult();
        string[] modules = mode == "all" ? ["whois", "ip", "dns", "subdomain"] : [mode];
        var completed = 0;
        var wildcardSuppressed = false;
        context.Progress(2, $"开始查询 {domain}，共 {modules.Length} 个模块");
        foreach (var module in modules)
        {
            cancellationToken.ThrowIfCancellationRequested();
            context.Progress(2 + completed * 92 / modules.Length, $"正在执行 {module} 模块");
            try
            {
                switch (module)
                {
                    case "whois":
                        await QueryWhois(result.Records, domain, timeout, whoisServer, whoisPort, includeRdap, cancellationToken).ConfigureAwait(false);
                        break;
                    case "ip":
                        await DomainCdn.RunAsync(result.Records, domain, threads, timeout, bypass, context, cancellationToken).ConfigureAwait(false);
                        break;
                    case "dns":
                        await QueryDns(result.Records, domain, timeout, dnsServer, cancellationToken).ConfigureAwait(false);
                        break;
                    case "subdomain":
                        wildcardSuppressed = await QuerySubdomains(result.Records, domain, threads, timeout, cancellationToken).ConfigureAwait(false);
                        await QueryCertificateTransparency(result.Records, domain, timeout, context, cancellationToken).ConfigureAwait(false);
                        break;
                    case "cert":
                        await QueryCertificate(result.Records, domain, TargetPort(request.Target, 443), timeout, cancellationToken).ConfigureAwait(false);
                        break;
                    case "port":
                        await QueryPorts(result.Records, domain, threads, timeout, cancellationToken).ConfigureAwait(false);
                        break;
                    case "icp":
                        await QueryIcp(result.Records, domain, timeout, cancellationToken).ConfigureAwait(false);
                        break;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error)
            {
                result.Records.Add(Make(module, domain, "模块查询失败", error.Message, "error", request.Debug ? error.ToString() : ""));
                context.Log($"{module} 模块失败：{error.Message}", "error");
            }
            completed++;
        }
        var path = await IntelligenceShared.WriteCsvAsync(request, context, $"domain_{mode}", result.Records, cancellationToken).ConfigureAwait(false);
        result.Files.Add(path);
        var errors = result.Records.Count(record => record.Status == "error");
        var found = result.Records.Count(record => record.Status == "success");
        result.Summary = $"域名 {domain} 查询完成：{modules.Length} 个模块，{found} 条成功记录，{errors} 条错误记录"
            + (wildcardSuppressed ? "；子域名枚举已做泛解析抑制" : "");
        context.Progress(100, result.Summary);
        context.Log($"结构化结果和 CSV 已生成：{path}", errors == 0 ? "success" : "warning");
        return result;
    }

    private static async Task QueryWhois(List<NativeScanRecord> records, string domain, int timeout,
        string whoisServer, int whoisPort, bool includeRdap, CancellationToken cancellationToken)
    {
        var iana = await WhoisTcpAsync(string.IsNullOrWhiteSpace(whoisServer) ? "whois.iana.org" : whoisServer,
            domain, timeout, whoisPort, cancellationToken).ConfigureAwait(false);
        var refer = Regex.Match(iana, @"(?im)^\s*refer\s*:\s*(\S+)\s*$").Groups[1].Value.Trim();
        if (string.IsNullOrWhiteSpace(refer))
            refer = string.IsNullOrWhiteSpace(whoisServer) ? FallbackWhoisServer(domain) : whoisServer;
        var raw = await WhoisTcpAsync(refer, domain, timeout, whoisPort, cancellationToken).ConfigureAwait(false);
        var fields = ParseWhois(raw);
        if (fields.Count == 0 && raw.Contains("No match", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("域名可能不存在或无公开注册信息");
        records.Add(Make("whois", domain, "WHOIS 查询完成", $"TCP 43 服务：{refer}；{fields.Count} 个非空字段",
            fields.Count > 0 ? "success" : "empty"));
        foreach (var pair in fields)
        {
            var record = Make("whois", domain, pair.Key, pair.Value, "success");
            record.Data["server"] = refer;
            records.Add(record);
        }
        if (!string.IsNullOrWhiteSpace(raw) && fields.Count == 0)
            records.Add(Make("whois", domain, "WHOIS 原始响应", raw.Trim(), "text"));

        if (includeRdap)
        {
            try
            {
                var rdap = await IntelligenceShared.QueryRdapAsync("domain", domain, Math.Max(timeout, 10), cancellationToken).ConfigureAwait(false);
                AddDomainRdap(records, domain, rdap);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error)
            {
                records.Add(Make("whois", domain, "RDAP 查询受限", error.Message, "restricted",
                    "WHOIS TCP 43 结果不受此错误影响"));
            }
        }
    }

    private static void AddDomainRdap(List<NativeScanRecord> records, string domain, JsonObject rdap)
    {
        records.Add(Make("whois", domain, "RDAP 注册对象",
            IntelligenceShared.Unknown(IntelligenceShared.Text(rdap["ldhName"]), IntelligenceShared.Text(rdap["handle"])), "success"));
        foreach (var key in new[] { "handle", "ldhName", "unicodeName", "port43" })
        {
            var value = IntelligenceShared.Text(rdap[key]);
            if (!string.IsNullOrWhiteSpace(value)) records.Add(Make("whois", domain, "RDAP " + key, value));
        }
        if (rdap["status"] is JsonArray statuses)
        {
            foreach (var status in statuses.Select(IntelligenceShared.Text).Where(value => !string.IsNullOrWhiteSpace(value)))
                records.Add(Make("whois", domain, "RDAP 状态", status));
        }
        if (rdap["events"] is JsonArray events)
        {
            foreach (var item in events.OfType<JsonObject>())
                records.Add(Make("whois", domain, "RDAP " + IntelligenceShared.Unknown(IntelligenceShared.Text(item["eventAction"]), "事件"),
                    IntelligenceShared.Text(item["eventDate"])));
        }
        if (rdap["nameservers"] is JsonArray nameservers)
        {
            foreach (var item in nameservers.OfType<JsonObject>())
            {
                var host = IntelligenceShared.Unknown(IntelligenceShared.Text(item["ldhName"]), IntelligenceShared.Text(item["unicodeName"]));
                if (!string.IsNullOrWhiteSpace(host)) records.Add(Make("whois", domain, "RDAP 名称服务器", host));
            }
        }
        if (rdap["entities"] is JsonArray entities) AddRdapEntities(records, domain, entities, "注册实体");
        if (rdap["secureDNS"] is JsonObject secure)
        {
            foreach (var pair in secure)
            {
                var value = IntelligenceShared.Text(pair.Value);
                if (!string.IsNullOrWhiteSpace(value)) records.Add(Make("whois", domain, "DNSSEC " + pair.Key, value));
            }
        }
    }

    private static void AddRdapEntities(List<NativeScanRecord> records, string domain, JsonArray entities, string prefix)
    {
        foreach (var entity in entities.OfType<JsonObject>())
        {
            var handle = IntelligenceShared.Unknown(IntelligenceShared.Text(entity["handle"]), "未命名实体");
            var roles = entity["roles"] is JsonArray roleArray ? string.Join(',', roleArray.Select(IntelligenceShared.Text)) : "";
            var name = ExtractVcardName(entity["vcardArray"]);
            var record = Make("whois", domain, prefix, string.IsNullOrWhiteSpace(name) ? handle : name, "info", roles);
            record.Data["handle"] = handle;
            records.Add(record);
            if (entity["entities"] is JsonArray children) AddRdapEntities(records, domain, children, prefix + "（下级）");
        }
    }

    private static string ExtractVcardName(JsonNode? node)
    {
        if (node is not JsonArray root || root.Count < 2 || root[1] is not JsonArray properties) return "";
        foreach (var property in properties.OfType<JsonArray>())
        {
            if (property.Count < 4 || !string.Equals(IntelligenceShared.Text(property[0]), "fn", StringComparison.OrdinalIgnoreCase)) continue;
            return IntelligenceShared.Text(property[3]);
        }
        return "";
    }

    private static async Task QueryDns(List<NativeScanRecord> records, string domain, int timeout,
        string dnsServer, CancellationToken cancellationToken)
    {
        var outcomes = new ConcurrentBag<(DnsRecordType Type, NativeDnsResult? Result, string Error)>();
        await Parallel.ForEachAsync(RecordTypes, new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Min(RecordTypes.Length, 6),
            CancellationToken = cancellationToken,
        }, async (type, token) =>
        {
            try
            {
                var response = await NativeDns.QueryAsync(domain, type,
                    string.IsNullOrWhiteSpace(dnsServer) ? null : dnsServer, Math.Min(timeout, 8), token).ConfigureAwait(false);
                outcomes.Add((type, response, ""));
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception error) { outcomes.Add((type, null, error.Message)); }
        }).ConfigureAwait(false);

        foreach (var type in RecordTypes)
        {
            var outcome = outcomes.First(item => item.Type == type);
            if (outcome.Result is null)
            {
                records.Add(Make("dns", domain, type + " 记录", outcome.Error, "error", type.ToString()));
                continue;
            }
            var matching = outcome.Result.Records.Where(record => record.Type == type).ToArray();
            if (matching.Length == 0)
            {
                records.Add(Make("dns", domain, type + " 记录", "无此类型记录", "empty",
                    $"DNS 状态 {outcome.Result.ResponseCode}；服务器 {outcome.Result.Server}", type.ToString()));
                continue;
            }
            foreach (var item in matching)
            {
                var record = Make("dns", domain, type + " 记录", item.Value, "success", $"TTL {item.Ttl}", type.ToString());
                record.Data["name"] = item.Name;
                record.Data["ttl"] = item.Ttl.ToString(CultureInfo.InvariantCulture);
                record.Data["server"] = outcome.Result.Server;
                records.Add(record);
            }
        }

        var txtOutcome = outcomes.First(item => item.Type == DnsRecordType.TXT);
        await AnalyzeMailPolicy(records, domain, timeout, dnsServer, txtOutcome.Result, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>从 TXT 记录提取 SPF，并单独查询 _dmarc 记录；任一步失败只记录 warning。</summary>
    private static async Task AnalyzeMailPolicy(List<NativeScanRecord> records, string domain, int timeout,
        string dnsServer, NativeDnsResult? txtResult, CancellationToken cancellationToken)
    {
        if (txtResult is null)
        {
            records.Add(Make("dns", domain, "SPF 记录", "TXT 查询失败，无法分析 SPF", "warning"));
        }
        else
        {
            var txts = txtResult.Records.Where(item => item.Type == DnsRecordType.TXT).Select(item => item.Value).ToArray();
            var spf = txts.FirstOrDefault(value => value.TrimStart().StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase));
            if (string.IsNullOrWhiteSpace(spf))
            {
                records.Add(Make("dns", domain, "SPF 记录", "未发现 SPF（v=spf1）记录", "warning",
                    "缺少 SPF 可能导致发件域名被冒用"));
            }
            else
            {
                var all = Regex.Match(spf, @"(?i)(?:^|\s)([-~+?])all(?:\s|$)");
                var mechanism = all.Success
                    ? (all.Groups[1].Value switch
                    {
                        "-" => "-all（严格拒绝）",
                        "~" => "~all（软失败）",
                        "?" => "?all（中性）",
                        "+" => "+all（全部放行，风险高）",
                        _ => all.Value.Trim(),
                    })
                    : "无 all 机制";
                var record = Make("dns", domain, "SPF 记录", spf, "success", "all 机制：" + mechanism);
                record.Data["spf"] = spf;
                record.Data["spf_all"] = mechanism;
                records.Add(record);
            }
        }

        var dmarcName = "_dmarc." + domain;
        try
        {
            var response = await NativeDns.QueryAsync(dmarcName, DnsRecordType.TXT,
                string.IsNullOrWhiteSpace(dnsServer) ? null : dnsServer, Math.Min(timeout, 8), cancellationToken).ConfigureAwait(false);
            var policyText = response.Records.Where(item => item.Type == DnsRecordType.TXT)
                .Select(item => item.Value)
                .FirstOrDefault(value => value.Contains("v=DMARC1", StringComparison.OrdinalIgnoreCase));
            if (string.IsNullOrWhiteSpace(policyText))
            {
                records.Add(Make("dns", domain, "DMARC 记录", "未发现 _dmarc TXT 记录", "warning",
                    "建议发布 p=none/quarantine/reject 策略"));
                return;
            }
            var policy = Regex.Match(policyText, @"(?i)(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b");
            var value = policy.Success ? policy.Groups[1].Value.ToLowerInvariant() : "未声明";
            var record = Make("dns", domain, "DMARC 记录", policyText, "success", "p=" + value);
            record.Data["dmarc"] = policyText;
            record.Data["dmarc_policy"] = value;
            records.Add(record);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            records.Add(Make("dns", domain, "DMARC 记录", "DMARC 查询失败，未查询到策略", "warning", error.Message));
        }
    }

    private static async Task<bool> QuerySubdomains(List<NativeScanRecord> records, string domain, int threads, int timeout,
        CancellationToken cancellationToken)
    {
        var sources = new ConcurrentDictionary<string, ConcurrentBag<string>>(StringComparer.OrdinalIgnoreCase);
        void Add(string host, string source)
        {
            host = host.Trim().TrimEnd('.').TrimStart('*', '.').ToLowerInvariant();
            if (host.Equals(domain, StringComparison.OrdinalIgnoreCase) || !host.EndsWith('.' + domain, StringComparison.OrdinalIgnoreCase)) return;
            try { host = IntelligenceShared.NormalizeDomain(host); }
            catch (InvalidOperationException) { return; }
            sources.GetOrAdd(host, _ => []).Add(source);
        }

        // 泛解析检测：枚举前用 3 个随机子域做 A 记录探测，可解析即说明存在通配解析。
        var wildcardIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var probes = Enumerable.Range(0, 3)
            .Select(_ => "t" + Random.Shared.Next(100000, 999999).ToString(CultureInfo.InvariantCulture) + "." + domain)
            .ToArray();
        var probeResults = await Task.WhenAll(probes.Select(async host =>
        {
            try
            {
                var response = await NativeDns.QueryAsync(host, DnsRecordType.A, null, 2, cancellationToken).ConfigureAwait(false);
                return response.Records.Where(item => item.Type == DnsRecordType.A).Select(item => item.Value).ToArray();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception) { return Array.Empty<string>(); }
        })).ConfigureAwait(false);
        foreach (var ips in probeResults)
            foreach (var ip in ips) wildcardIps.Add(ip);
        if (wildcardIps.Count > 0)
        {
            var wildcard = Make("subdomain", domain, "泛解析检测", "疑似存在泛解析（随机子域可解析）", "warning",
                "通配 IP：" + string.Join(',', wildcardIps.OrderBy(ip => ip, StringComparer.OrdinalIgnoreCase)));
            wildcard.Data["wildcard_ips"] = string.Join(',', wildcardIps.OrderBy(ip => ip, StringComparer.OrdinalIgnoreCase));
            records.Add(wildcard);
        }

        var passiveTasks = new[]
        {
            QueryCrtSh(domain, timeout, cancellationToken),
            QueryIp138(domain, timeout, cancellationToken),
        };
        var passive = await Task.WhenAll(passiveTasks).ConfigureAwait(false);
        foreach (var outcome in passive)
        {
            if (!string.IsNullOrWhiteSpace(outcome.Error))
                records.Add(Make("subdomain", domain, outcome.Source + " 查询受限", outcome.Error, "restricted"));
            foreach (var host in outcome.Hosts) Add(host, outcome.Source);
        }

        var dictionaryHosts = new ConcurrentBag<string>();
        await Parallel.ForEachAsync(IntelligenceShared.CommonSubdomains, new ParallelOptions
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = cancellationToken,
        }, async (prefix, token) =>
        {
            var host = prefix + "." + domain;
            try
            {
                var response = await NativeDns.QueryAsync(host, DnsRecordType.A, null, 2, token).ConfigureAwait(false);
                if (response.Records.Any(record => record.Type == DnsRecordType.A)) dictionaryHosts.Add(host);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (InvalidOperationException)
            {
                // 字典前缀不存在或当前递归服务器失败时不产生误报。
            }
        }).ConfigureAwait(false);
        foreach (var host in dictionaryHosts) Add(host, "内置字典");

        var resolved = new ConcurrentBag<(string Host, string Ips, string[] Cnames, string Error)>();
        await Parallel.ForEachAsync(sources.Keys.OrderBy(host => host, StringComparer.OrdinalIgnoreCase), new ParallelOptions
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = cancellationToken,
        }, async (host, token) =>
        {
            try
            {
                var aTask = NativeDns.QueryAsync(host, DnsRecordType.A, null, Math.Min(timeout, 5), token);
                var aaaaTask = NativeDns.QueryAsync(host, DnsRecordType.AAAA, null, Math.Min(timeout, 5), token);
                var cnameTask = SafeCnameAsync(host, Math.Min(timeout, 5), token);
                await Task.WhenAll(aTask, aaaaTask, cnameTask).ConfigureAwait(false);
                var ips = aTask.Result.Records.Concat(aaaaTask.Result.Records)
                    .Where(item => item.Type is DnsRecordType.A or DnsRecordType.AAAA)
                    .Select(item => item.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                resolved.Add((host, string.Join(',', ips), cnameTask.Result, ips.Length == 0 ? "无 A/AAAA 记录" : ""));
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception error) { resolved.Add((host, "", [], error.Message)); }
        }).ConfigureAwait(false);

        foreach (var item in resolved.OrderBy(item => item.Host, StringComparer.OrdinalIgnoreCase))
        {
            var values = item.Ips.Split(',', StringSplitOptions.RemoveEmptyEntries);
            var isWildcard = wildcardIps.Count > 0 && values.Length > 0 &&
                             new HashSet<string>(values, StringComparer.OrdinalIgnoreCase).SetEquals(wildcardIps);
            var record = Make("subdomain", domain, item.Host, string.IsNullOrWhiteSpace(item.Ips) ? "解析失败" : item.Ips,
                string.IsNullOrWhiteSpace(item.Ips) ? "empty" : isWildcard ? "info" : "success",
                isWildcard ? "泛解析产物（与通配 IP 集合完全相同），不作为有效资产" : item.Error);
            record.Data["subdomain"] = item.Host;
            record.Data["source"] = string.Join(',', sources[item.Host].Distinct());
            if (isWildcard) record.Data["wildcard"] = "true";
            if (item.Cnames.Length > 0) record.Data["cname"] = string.Join(',', item.Cnames);
            records.Add(record);

            // 命中可接管 CNAME 指纹时先告警，再请求目标做二次确认。
            foreach (var cname in item.Cnames)
                await CheckTakeoverAsync(records, domain, item.Host, cname, timeout, cancellationToken).ConfigureAwait(false);
        }
        var wildcardNote = wildcardIps.Count > 0
            ? $"；已做泛解析抑制，通配 IP：{string.Join(',', wildcardIps.OrderBy(ip => ip, StringComparer.OrdinalIgnoreCase))}"
            : "";
        records.Add(Make("subdomain", domain, "子域名汇总", $"共发现 {sources.Count} 个子域名",
            sources.Count > 0 ? "success" : "empty", "来源：crt.sh、ip138、内置字典" + wildcardNote));
        return wildcardIps.Count > 0;
    }

    /// <summary>单独查询 CNAME，失败时返回空数组，不影响 A/AAAA 解析结果。</summary>
    private static async Task<string[]> SafeCnameAsync(string host, int timeout, CancellationToken cancellationToken)
    {
        try
        {
            var response = await NativeDns.QueryAsync(host, DnsRecordType.CNAME, null, timeout, cancellationToken).ConfigureAwait(false);
            return response.Records.Where(item => item.Type == DnsRecordType.CNAME)
                .Select(item => item.Value.TrimEnd('.')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return []; }
    }

    /// <summary>比对可接管服务指纹，命中后请求 CNAME 目标确认是否仍为无主状态。</summary>
    private static async Task CheckTakeoverAsync(List<NativeScanRecord> records, string domain, string host,
        string cname, int timeout, CancellationToken cancellationToken)
    {
        var service = TakeoverFingerprints
            .FirstOrDefault(fingerprint => cname.Equals(fingerprint.Suffix, StringComparison.OrdinalIgnoreCase) ||
                                           cname.EndsWith("." + fingerprint.Suffix, StringComparison.OrdinalIgnoreCase)).Service;
        if (string.IsNullOrWhiteSpace(service)) return;

        var warning = Make("subdomain", domain, "疑似子域接管（需确认）", $"{host} → {cname}", "warning",
            $"CNAME 命中可接管服务指纹：{service}");
        warning.Data["subdomain"] = host;
        warning.Data["cname"] = cname;
        warning.Data["service"] = service;
        records.Add(warning);

        // 请求 CNAME 目标本身，404/410 或无主占位正文作为可接管证据。
        var evidence = "";
        foreach (var scheme in new[] { "https", "http" })
        {
            try
            {
                var response = await NativeHttp.GetAsync($"{scheme}://{cname}", null, true, Math.Min(timeout, 8), cancellationToken).ConfigureAwait(false);
                if (response.StatusCode is 404 or 410)
                {
                    evidence = $"HTTP {response.StatusCode}";
                }
                else
                {
                    var text = response.Text;
                    evidence = TakeoverResponseMarkers.FirstOrDefault(marker => text.Contains(marker, StringComparison.OrdinalIgnoreCase)) ?? "";
                }
                if (!string.IsNullOrWhiteSpace(evidence)) break;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception)
            {
                // HTTPS 失败时回退 HTTP；两者都失败则表示无法确认。
            }
        }
        if (string.IsNullOrWhiteSpace(evidence)) return;

        var record = Make("subdomain", domain, "确认可接管", $"{host} → {cname}", "success", $"证据：{evidence}");
        record.Data["subdomain"] = host;
        record.Data["cname"] = cname;
        record.Data["service"] = service;
        record.Data["evidence"] = evidence;
        records.Add(record);
    }

    private static async Task<(string Source, List<string> Hosts, string Error)> QueryCrtSh(string domain, int timeout,
        CancellationToken cancellationToken)
    {
        var hosts = new List<string>();
        try
        {
            var response = await NativeHttp.GetAsync("https://crt.sh/?q=" + Uri.EscapeDataString("*." + domain),
                null, true, Math.Max(timeout, 15), cancellationToken).ConfigureAwait(false);
            if (response.StatusCode is < 200 or >= 300) return ("crt.sh", hosts, $"HTTP {response.StatusCode}");
            foreach (Match match in Regex.Matches(response.Text, "(?is)<td[^>]*>(.*?)</td>"))
            {
                var text = IntelligenceShared.PlainText(match.Groups[1].Value);
                foreach (var host in Regex.Split(text, @"\s+"))
                    if (host.Contains('.', StringComparison.Ordinal)) hosts.Add(host);
            }
            return ("crt.sh", hosts, "");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) { return ("crt.sh", hosts, error.Message); }
    }

    private static async Task<(string Source, List<string> Hosts, string Error)> QueryIp138(string domain, int timeout,
        CancellationToken cancellationToken)
    {
        var hosts = new List<string>();
        try
        {
            var response = await NativeHttp.GetAsync($"http://site.ip138.com/{domain}/domain.htm",
                null, true, timeout, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode is < 200 or >= 300) return ("ip138", hosts, $"HTTP {response.StatusCode}");
            foreach (Match match in Regex.Matches(response.Text, "(?is)target=[\"']_blank[\"']>(.*?)</a></p>"))
                hosts.Add(IntelligenceShared.PlainText(match.Groups[1].Value).Trim());
            return ("ip138", hosts, "");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) { return ("ip138", hosts, error.Message); }
    }

    private static async Task<string> WhoisTcpAsync(string server, string domain, int timeout, int port,
        CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeout, 1, 60)));
        using var client = new TcpClient();
        await client.ConnectAsync(server, port, timeoutSource.Token).ConfigureAwait(false);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(domain + "\r\n"), timeoutSource.Token).ConfigureAwait(false);
        using var content = new MemoryStream();
        var buffer = new byte[8192];
        while (content.Length <= 2 * 1024 * 1024)
        {
            var read = await stream.ReadAsync(buffer, timeoutSource.Token).ConfigureAwait(false);
            if (read == 0) break;
            content.Write(buffer, 0, read);
        }
        if (content.Length > 2 * 1024 * 1024) throw new InvalidDataException("WHOIS 响应超过 2 MiB 安全限制");
        return Encoding.UTF8.GetString(content.ToArray());
    }

    private static Dictionary<string, string> ParseWhois(string raw)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in raw.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
        {
            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('%') || line.TrimStart().StartsWith('#')) continue;
            var match = Regex.Match(line, @"^\s*([^:]{1,80}):\s*(.*?)\s*$");
            if (!match.Success) continue;
            var key = match.Groups[1].Value.Trim();
            var value = match.Groups[2].Value.Trim();
            if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(value)) continue;
            fields[key] = fields.TryGetValue(key, out var previous)
                ? previous.Split(" | ", StringSplitOptions.None).Contains(value, StringComparer.OrdinalIgnoreCase) ? previous : previous + " | " + value
                : value;
        }
        return fields;
    }

    private static string FallbackWhoisServer(string domain)
    {
        var tld = domain.Split('.').Last();
        return tld switch
        {
            "com" or "net" => "whois.verisign-grs.com",
            "org" => "whois.publicinterestregistry.org",
            "cn" => "whois.cnnic.cn",
            "io" => "whois.nic.io",
            "dev" or "app" => "whois.nic.google",
            "info" => "whois.afilias.net",
            _ => "whois.iana.org",
        };
    }

    /// <summary>证书透明日志被动收集子域，外部查询失败时不影响其他模块。</summary>
    private static async Task QueryCertificateTransparency(List<NativeScanRecord> records, string domain,
        int timeout, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var url = $"https://crt.sh/?q=%25.{Uri.EscapeDataString(domain)}&output=json";
        try
        {
            var response = await NativeHttp.GetAsync(url, followRedirects: true,
                timeoutSeconds: Math.Clamp(timeout, 5, 15), cancellationToken: cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != 200) throw new IOException($"crt.sh HTTP {response.StatusCode}");
            if (JsonNode.Parse(response.Text) is not JsonArray array) throw new InvalidDataException("crt.sh 返回格式异常");
            var names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in array)
            {
                var value = item?["name_value"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(value)) continue;
                foreach (var raw in value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var name = raw.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                    if (name.Length is 0 or > 253) continue;
                    if (!name.Equals(domain, StringComparison.OrdinalIgnoreCase) &&
                        !name.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase)) continue;
                    names.Add(name);
                    if (names.Count >= 500) break;
                }
                if (names.Count >= 500) break;
            }
            var added = 0;
            foreach (var name in names)
            {
                if (name.Equals(domain, StringComparison.OrdinalIgnoreCase)) continue;
                records.Add(Make("subdomain", domain, "证书透明", name, "info", "crt.sh 被动收集"));
                added++;
            }
            context.Log($"证书透明收集 {added} 个名称", added > 0 ? "success" : "info");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            context.Log($"证书透明查询跳过：{error.Message}", "warning");
        }
    }

    /// <summary>从原始目标解析端口；未显式提供时使用默认端口（证书默认 443）。</summary>
    private static int TargetPort(string target, int fallback)
    {
        target = target.Trim();
        var candidate = target.Contains("://", StringComparison.Ordinal) ? target : "https://" + target;
        return Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !uri.IsDefaultPort ? uri.Port : fallback;
    }

    /// <summary>读取目标 TLS 证书详情；自签名或过期证书也尽量解析，最长 8 秒。</summary>
    private static async Task QueryCertificate(List<NativeScanRecord> records, string domain, int port, int timeout,
        CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(TimeSpan.FromSeconds(Math.Min(Math.Max(timeout, 1), 8)));
        using var client = new TcpClient();
        await client.ConnectAsync(domain, port, timeoutSource.Token).ConfigureAwait(false);
        await using var ssl = new SslStream(client.GetStream(), false, static (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = domain,
            EnabledSslProtocols = SslProtocols.None,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        }, timeoutSource.Token).ConfigureAwait(false);

        var remote = ssl.RemoteCertificate ?? throw new InvalidOperationException("服务器未提供证书");
        var certificate = remote as X509Certificate2 ?? new X509Certificate2(remote);
        records.Add(Make("cert", domain, "证书 Subject", certificate.Subject, "success", $"端口 {port}"));
        records.Add(Make("cert", domain, "证书 Issuer", certificate.Issuer, "success"));

        var remaining = (int)(certificate.NotAfter - DateTime.Now).TotalDays;
        var validity = Make("cert", domain, "证书有效期",
            $"{certificate.NotBefore:yyyy-MM-dd HH:mm:ss} ~ {certificate.NotAfter:yyyy-MM-dd HH:mm:ss}",
            remaining < 0 ? "error" : remaining <= 14 ? "warning" : "success",
            $"剩余 {remaining.ToString(CultureInfo.InvariantCulture)} 天；端口 {port}");
        validity.Data["not_before"] = certificate.NotBefore.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        validity.Data["not_after"] = certificate.NotAfter.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        validity.Data["remaining_days"] = remaining.ToString(CultureInfo.InvariantCulture);
        records.Add(validity);

        var san = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        var names = new List<string>();
        if (san is not null)
        {
            names.AddRange(san.EnumerateDnsNames());
            names.AddRange(san.EnumerateIPAddresses().Select(address => address.ToString()));
        }
        if (names.Count == 0)
        {
            records.Add(Make("cert", domain, "证书 SAN", "无 SAN 扩展", "empty"));
        }
        else
        {
            foreach (var name in names.Distinct(StringComparer.OrdinalIgnoreCase))
                records.Add(Make("cert", domain, "证书 SAN", name, "info"));
        }
    }

    /// <summary>对域名解析出的 IPv4 做常见端口 TCP 探测，原始直连不经过 HTTP 代理。</summary>
    private static async Task QueryPorts(List<NativeScanRecord> records, string domain, int threads, int timeout,
        CancellationToken cancellationToken)
    {
        NativeDnsResult response;
        try
        {
            response = await NativeDns.QueryAsync(domain, DnsRecordType.A, null, Math.Min(timeout, 8), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            records.Add(Make("port", domain, "端口扫描", "DNS 解析失败，无法获取 IPv4 地址", "warning", error.Message));
            return;
        }
        var addresses = response.Records.Where(item => item.Type == DnsRecordType.A)
            .Select(item => item.Value)
            .Where(value => IPAddress.TryParse(value, out var address) && address.AddressFamily == AddressFamily.InterNetwork)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (addresses.Length == 0)
        {
            records.Add(Make("port", domain, "端口扫描", "未解析到 IPv4 地址", "warning"));
            return;
        }

        var open = new ConcurrentBag<(string Ip, int Port, string Banner)>();
        var probes = addresses.SelectMany(ip => CommonPorts.Select(port => (Ip: ip, Port: port))).ToArray();
        await Parallel.ForEachAsync(probes, new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(threads, 1, 100),
            CancellationToken = cancellationToken,
        }, async (probe, token) =>
        {
            var (isOpen, banner) = await ProbeTcpAsync(probe.Ip, probe.Port, domain, token).ConfigureAwait(false);
            if (isOpen) open.Add((probe.Ip, probe.Port, banner));
        }).ConfigureAwait(false);

        foreach (var item in open.OrderBy(value => value.Ip, StringComparer.OrdinalIgnoreCase).ThenBy(value => value.Port))
        {
            var service = IdentifyService(item.Port, item.Banner);
            var record = Make("port", domain, "开放端口", $"{item.Ip}:{item.Port}（{service}）", "success",
                item.Banner.Length == 0 ? "端口开放，未读取到 banner" : "Banner：" + Truncate(item.Banner, 200));
            record.Data["ip"] = item.Ip;
            record.Data["port"] = item.Port.ToString(CultureInfo.InvariantCulture);
            record.Data["service"] = service;
            record.Data["banner"] = Truncate(item.Banner, 512);
            records.Add(record);
        }
        records.Add(Make("port", domain, "端口扫描汇总",
            $"扫描 {addresses.Length} 个 IPv4、{CommonPorts.Length} 个端口，发现 {open.Count} 个开放端口",
            open.Count > 0 ? "success" : "empty", "原始 TCP 直连，不经过 HTTP 代理"));
    }

    /// <summary>单端口 TCP 探测，连接超时 2 秒；开放后尽力读取 banner。</summary>
    private static async Task<(bool Open, string Banner)> ProbeTcpAsync(string ip, int port, string domain,
        CancellationToken cancellationToken)
    {
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectTimeout.CancelAfter(TimeSpan.FromSeconds(2));
        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(ip, port, connectTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return (false, ""); }

        var banner = "";
        try
        {
            using var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            readTimeout.CancelAfter(TimeSpan.FromSeconds(1));
            var stream = client.GetStream();
            if (HttpProbePorts.Contains(port))
            {
                var request = $"HEAD / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: {NativeHttp.DefaultUserAgent}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(request), readTimeout.Token).ConfigureAwait(false);
            }
            var buffer = new byte[1024];
            using var content = new MemoryStream();
            while (content.Length < 2048)
            {
                var read = await stream.ReadAsync(buffer, readTimeout.Token).ConfigureAwait(false);
                if (read == 0) break;
                content.Write(buffer, 0, read);
                if (!HttpProbePorts.Contains(port)) break; // 非 HTTP 服务的首包通常足以识别
            }
            banner = Encoding.UTF8.GetString(content.ToArray()).Replace('\0', ' ').Trim();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { }
        return (true, banner);
    }

    private static string IdentifyService(int port, string banner)
    {
        var text = banner.ToLowerInvariant();
        if (text.Contains("ssh-", StringComparison.Ordinal)) return "SSH";
        if (text.Contains("mysql", StringComparison.Ordinal) || text.Contains("mariadb", StringComparison.Ordinal)) return "MySQL/MariaDB";
        if (text.Contains("redis", StringComparison.Ordinal)) return "Redis";
        if (text.Contains("memcached", StringComparison.Ordinal)) return "Memcached";
        if (text.Contains("mongodb", StringComparison.Ordinal) || text.Contains("mongod", StringComparison.Ordinal)) return "MongoDB";
        if (text.Contains("elasticsearch", StringComparison.Ordinal)) return "Elasticsearch";
        if (text.Contains("imap", StringComparison.Ordinal)) return "IMAP";
        if (text.Contains("pop3", StringComparison.Ordinal) || text.StartsWith("+ok", StringComparison.Ordinal)) return "POP3";
        if (text.Contains("smtp", StringComparison.Ordinal) || text.Contains("esmtp", StringComparison.Ordinal)) return "SMTP";
        if (text.Contains("ftp", StringComparison.Ordinal) || text.Contains("vsftpd", StringComparison.Ordinal)) return "FTP";
        if (text.Contains("telnet", StringComparison.Ordinal)) return "Telnet";
        if (text.Contains("rdp", StringComparison.Ordinal)) return "RDP";
        if (text.Contains("http/", StringComparison.Ordinal) || text.Contains("server:", StringComparison.Ordinal)) return "HTTP";
        return PortServiceName(port);
    }

    private static string PortServiceName(int port) => port switch
    {
        21 => "FTP", 22 => "SSH", 23 => "Telnet", 25 => "SMTP", 53 => "DNS", 80 => "HTTP",
        110 => "POP3", 135 => "MS RPC", 139 => "NetBIOS", 143 => "IMAP", 443 => "HTTPS",
        445 => "SMB", 873 => "Rsync", 993 => "IMAPS", 995 => "POP3S", 1433 => "MSSQL",
        1521 => "Oracle", 2049 => "NFS", 2375 => "Docker API", 3306 => "MySQL", 3389 => "RDP",
        5432 => "PostgreSQL", 5900 => "VNC", 6379 => "Redis", 7001 => "WebLogic", 8080 => "HTTP-Alt",
        8081 => "HTTP-Alt", 8443 => "HTTPS-Alt", 9000 => "应用服务", 9090 => "HTTP-Alt",
        9200 => "Elasticsearch", 11211 => "Memcached", 27017 => "MongoDB", _ => "未知服务",
    };

    private static string Truncate(string value, int maximum) =>
        value.Length <= maximum ? value : value[..maximum];

    /// <summary>调用公开 ICP 备案接口，宽松解析字段；任何失败只记录 warning。</summary>
    private static async Task QueryIcp(List<NativeScanRecord> records, string domain, int timeout,
        CancellationToken cancellationToken)
    {
        try
        {
            var response = await NativeHttp.GetAsync("https://api.vvhan.com/api/icp?url=" + Uri.EscapeDataString(domain),
                null, true, Math.Clamp(timeout, 3, 15), cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != 200)
            {
                records.Add(Make("icp", domain, "ICP 备案", $"备案接口不可用或未查询到（HTTP {response.StatusCode}）", "warning"));
                return;
            }
            if (JsonNode.Parse(response.Text) is not JsonObject json)
            {
                records.Add(Make("icp", domain, "ICP 备案", "备案接口不可用或未查询到（响应格式异常）", "warning"));
                return;
            }
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            CollectIcpFields(json, fields);
            if (fields.Count == 0 && json["success"] is JsonValue success &&
                success.TryGetValue<bool>(out var ok) && !ok)
            {
                records.Add(Make("icp", domain, "ICP 备案", "备案接口不可用或未查询到", "warning",
                    IntelligenceShared.Unknown(IntelligenceShared.Text(json["message"]), "接口返回失败状态")));
                return;
            }
            if (fields.Count == 0) CollectScalars(json, fields);
            if (fields.Count == 0)
            {
                records.Add(Make("icp", domain, "ICP 备案", "备案接口不可用或未查询到", "warning",
                    "接口未返回可识别的备案字段"));
                return;
            }
            foreach (var pair in fields)
            {
                var record = Make("icp", domain, pair.Key, pair.Value, "success");
                record.Data["field"] = pair.Key;
                records.Add(record);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            records.Add(Make("icp", domain, "ICP 备案", "备案接口不可用或未查询到", "warning", error.Message));
        }
    }

    /// <summary>按别名表递归查找备案字段，兼容不同接口的字段命名。</summary>
    private static void CollectIcpFields(JsonNode? node, Dictionary<string, string> fields, int depth = 0)
    {
        if (node is null || depth > 4) return;
        if (node is JsonObject item)
        {
            foreach (var pair in item)
            {
                if (pair.Value is JsonObject or JsonArray)
                {
                    CollectIcpFields(pair.Value, fields, depth + 1);
                    continue;
                }
                var text = IntelligenceShared.Text(pair.Value).Trim();
                if (string.IsNullOrWhiteSpace(text) || text is "true" or "false") continue;
                foreach (var alias in IcpFieldAliases)
                {
                    if (!fields.ContainsKey(alias.Key) && alias.Value.Contains(pair.Key, StringComparer.OrdinalIgnoreCase))
                        fields[alias.Key] = text;
                }
            }
        }
        else if (node is JsonArray array)
        {
            foreach (var child in array) CollectIcpFields(child, fields, depth + 1);
        }
    }

    /// <summary>别名未命中时，退化为收集前几个标量字段。</summary>
    private static void CollectScalars(JsonNode? node, Dictionary<string, string> fields, int depth = 0)
    {
        if (node is null || depth > 3) return;
        if (node is JsonObject item)
        {
            foreach (var pair in item)
            {
                if (pair.Value is JsonObject or JsonArray)
                {
                    CollectScalars(pair.Value, fields, depth + 1);
                    continue;
                }
                var text = IntelligenceShared.Text(pair.Value).Trim();
                if (!string.IsNullOrWhiteSpace(text) && text is not ("true" or "false") && fields.Count < 8)
                    fields[pair.Key] = text;
            }
        }
        else if (node is JsonArray array)
        {
            foreach (var child in array) CollectScalars(child, fields, depth + 1);
        }
    }

    private static NativeScanRecord Make(string module, string target, string title, string value,
        string status = "info", string detail = "", string recordType = "")
    {
        var record = IntelligenceShared.Record(title, value, status, detail, module, target);
        if (!string.IsNullOrEmpty(recordType)) record.Data["type"] = recordType;
        return record;
    }
}

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

internal sealed record CdnIpMatch(bool IsCdn, string Reason, string Network = "", string Asn = "", string Organization = "");

internal sealed class CnameRules
{
    public Dictionary<string, string> Names { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string Warning { get; init; } = "";

    public string? Match(string cname)
    {
        var host = cname.Trim().TrimEnd('.').ToLowerInvariant();
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        for (var count = Math.Min(4, labels.Length); count >= 2; count--)
        {
            var suffix = string.Join('.', labels[^count..]);
            if (Names.TryGetValue(suffix, out var name)) return name;
        }
        foreach (var pair in Names)
        {
            if (!pair.Key.Contains("(.*)", StringComparison.Ordinal)) continue;
            var pattern = "^" + Regex.Escape(pair.Key).Replace("\\(\\.\\*\\)", ".*") + "$";
            if (Regex.IsMatch(host, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) return pair.Value;
        }
        return null;
    }
}

/// <summary>信息收集模块共用的地址、HTTP、RDAP 与 CSV 辅助逻辑。</summary>
internal static class IntelligenceShared
{
    public static readonly string[] CommonSubdomains =
    [
        "www", "mail", "ftp", "smtp", "imap", "pop3", "ns1", "ns2", "dns", "mx",
        "admin", "blog", "dev", "test", "staging", "stage", "qa", "uat", "beta",
        "api", "app", "portal", "sso", "login", "auth", "vpn", "remote", "cloud",
        "webmail", "autodiscover", "m", "mobile", "shop", "store", "cdn", "static",
        "img", "images", "media", "video", "download", "upload", "files", "proxy",
        "gateway", "git", "jenkins", "jira", "wiki", "docs", "oa", "crm", "erp",
        "hr", "finance", "internal", "intranet", "office", "backup", "bak",
        "old", "new", "demo", "prod", "www2", "www3", "en", "cn", "jp", "us",
    ];

    private static readonly HashSet<string> CdnAsns = new(StringComparer.OrdinalIgnoreCase)
    {
        "55770", "49846", "49249", "48163", "45700", "43639", "39836",
        "393560", "393234", "36183", "35994", "35993", "35204", "34850",
        "34164", "33905", "32787", "31377", "31110", "31109", "31108",
        "31107", "30675", "24319", "23903", "23455", "23454", "22207",
        "21399", "21357", "21342", "20940", "20189", "18717", "18680",
        "17334", "16702", "16625", "12222", "61107", "60922", "60626",
        "49689", "209101", "201585", "136764", "135429", "135295", "133496",
        "395747", "394536", "209242", "203898", "202623", "14789", "133877",
        "13335", "132892",
    };

    // 与原 ipinfo.py 一致的公开 CDN 网段规则，用于不依赖第三方库的本地判断。
    private static readonly string[] CdnNetworks =
    [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/12", "172.64.0.0/13", "131.0.72.0/22", "13.124.199.0/24",
        "144.220.0.0/16", "34.226.14.0/24", "52.124.128.0/17", "54.230.0.0/16", "54.239.128.0/18",
        "52.82.128.0/19", "99.84.0.0/16", "52.15.127.128/26", "35.158.136.0/24", "52.57.254.0/24",
        "18.216.170.128/25", "13.54.63.128/26", "13.59.250.0/26", "13.210.67.128/26", "35.167.191.128/26",
        "52.47.139.0/24", "52.199.127.192/26", "52.212.248.0/26", "205.251.192.0/19", "52.66.194.128/26",
        "54.239.192.0/19", "70.132.0.0/18", "13.32.0.0/15", "13.224.0.0/14", "13.113.203.0/24",
        "34.195.252.0/24", "35.162.63.192/26", "34.223.12.224/27", "13.35.0.0/16", "204.246.172.0/23",
        "204.246.164.0/22", "52.56.127.0/25", "204.246.168.0/22", "13.228.69.0/24", "34.216.51.0/25",
        "71.152.0.0/17", "216.137.32.0/19", "205.251.249.0/24", "99.86.0.0/16", "52.46.0.0/18",
        "52.84.0.0/15", "54.233.255.128/26", "130.176.0.0/16", "64.252.64.0/18", "52.52.191.128/26",
        "204.246.174.0/23", "64.252.128.0/18", "205.251.254.0/24", "143.204.0.0/16", "205.251.252.0/23",
        "52.78.247.128/26", "204.246.176.0/20", "52.220.191.0/26", "13.249.0.0/16", "54.240.128.0/18",
        "205.251.250.0/23", "52.222.128.0/17", "54.182.0.0/16", "54.192.0.0/16", "34.232.163.208/29",
        "58.250.143.0/24", "58.251.121.0/24", "59.36.120.0/24", "61.151.163.0/24", "101.227.163.0/24",
        "111.161.109.0/24", "116.128.128.0/24", "123.151.76.0/24", "125.39.46.0/24", "140.207.120.0/24",
        "180.163.22.0/24", "183.3.254.0/24", "223.166.151.0/24", "113.107.238.0/24", "106.42.25.0/24",
        "183.222.96.0/24", "117.21.219.0/24", "116.55.250.0/24", "111.202.98.0/24", "111.13.147.0/24",
        "122.228.238.0/24", "58.58.81.0/24", "1.31.128.0/24", "123.155.158.0/24", "106.119.182.0/24",
        "180.97.158.0/24", "113.207.76.0/24", "117.23.61.0/24", "118.212.233.0/24", "111.47.226.0/24",
        "219.153.73.0/24", "113.200.91.0/24", "1.32.240.0/24", "203.90.247.0/24", "183.110.242.0/24",
        "202.162.109.0/24", "182.23.211.0/24", "1.32.242.0/24", "1.32.241.0/24", "202.162.108.0/24",
        "185.254.242.0/24", "109.94.168.0/24", "109.94.169.0/24", "1.32.243.0/24", "61.120.154.0/24",
        "1.255.41.0/24", "112.90.216.0/24", "61.213.176.0/24", "1.32.238.0/24", "1.32.239.0/24",
        "1.32.244.0/24", "111.32.135.0/24", "111.32.136.0/24", "125.39.174.0/24", "125.39.239.0/24",
        "112.65.73.0/24", "112.65.74.0/24", "112.65.75.0/24", "119.84.92.0/24", "113.207.100.0/24",
        "113.207.101.0/24", "113.207.102.0/24", "180.163.188.0/24", "180.163.189.0/24", "163.53.89.0/24",
        "101.227.206.0/24", "101.227.207.0/24", "119.188.97.0/24", "119.188.9.0/24", "61.155.149.0/24",
        "61.156.149.0/24", "61.155.165.0/24", "61.182.137.0/24", "61.182.136.0/24", "120.52.29.0/24",
        "120.52.113.0/24", "222.216.190.0/24", "219.159.84.0/24", "183.60.235.0/24", "116.31.126.0/24",
        "116.31.127.0/24", "117.34.13.0/24", "117.34.14.0/24", "42.236.93.0/24", "42.236.94.0/24",
        "119.167.246.0/24", "150.138.149.0/24", "150.138.150.0/24", "150.138.151.0/24", "117.27.149.0/24",
        "59.51.81.0/24", "220.170.185.0/24", "220.170.186.0/24", "183.61.236.0/24", "14.17.71.0/24",
        "119.147.134.0/24", "124.95.168.0/24", "124.95.188.0/24", "61.54.46.0/24", "61.54.47.0/24",
        "101.71.55.0/24", "101.71.56.0/24", "183.232.51.0/24", "183.232.53.0/24", "157.255.25.0/24",
        "157.255.26.0/24", "112.25.90.0/24", "112.25.91.0/24", "58.211.2.0/24", "58.211.137.0/24",
        "122.190.2.0/24", "122.190.3.0/24", "183.61.177.0/24", "183.61.190.0/24", "117.148.160.0/24",
        "117.148.161.0/24", "115.231.186.0/24", "115.231.187.0/24", "113.31.27.0/24", "222.186.19.0/24",
        "122.226.182.0/24", "36.99.18.0/24", "123.133.84.0/24", "221.204.202.0/24", "42.236.6.0/24",
        "61.130.28.0/24", "61.174.9.0/24", "223.94.66.0/24", "222.88.94.0/24", "61.163.30.0/24",
        "223.94.95.0/24", "223.112.227.0/24", "183.250.179.0/24", "120.241.102.0/24", "125.39.5.0/24",
        "124.193.166.0/24", "122.70.134.0/24", "111.6.191.0/24", "122.228.198.0/24", "121.12.98.0/24",
        "60.12.166.0/24", "118.180.50.0/24", "183.203.7.0/24", "61.133.127.0/24", "113.7.183.0/24",
        "210.22.63.0/24", "60.221.236.0/24", "122.227.237.0/24", "123.6.13.0/24", "202.102.85.0/24",
        "61.160.224.0/24", "182.140.227.0/24", "221.204.14.0/24", "222.73.144.0/24", "61.240.144.0/24",
        "36.27.212.0/24", "125.88.189.0/24", "120.52.18.0/24", "119.84.15.0/24", "180.163.224.0/24",
        "46.51.216.0/21", "119.84.129.0/24", "221.236.11.0/24", "118.123.241.0/24", "122.225.34.0/24",
    ];

    public static string Option(NativeScanRequest request, string name, string alias, string fallback = "")
    {
        var direct = request.Option(name);
        return string.IsNullOrWhiteSpace(direct) ? request.Option(alias, fallback) : direct;
    }

    public static string NormalizeDomain(string target)
    {
        target = target.Trim();
        if (string.IsNullOrWhiteSpace(target)) throw new InvalidOperationException("目标域名不能为空");
        string host;
        if (target.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
                throw new InvalidOperationException("目标地址无效");
            host = uri.IdnHost;
        }
        else
        {
            host = target.Split('/')[0];
            if (host.Count(character => character == ':') == 1)
            {
                var separator = host.LastIndexOf(':');
                if (int.TryParse(host[(separator + 1)..], out _)) host = host[..separator];
            }
        }
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length is 0 or > 253 || IPAddress.TryParse(host, out _)) throw new InvalidOperationException("请输入有效域名，例如 example.com");
        string ascii;
        try { ascii = new IdnMapping().GetAscii(host); }
        catch (ArgumentException error) { throw new InvalidOperationException("域名包含无效字符", error); }
        var labels = ascii.Split('.');
        if (labels.Length < 2 || labels.Any(label => label.Length is 0 or > 63 || label.StartsWith('-') || label.EndsWith('-') ||
            label.Any(character => !char.IsAsciiLetterOrDigit(character) && character != '-')))
            throw new InvalidOperationException("请输入有效域名，例如 example.com");
        return ascii;
    }

    public static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6UniqueLocal || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal;
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168);
    }

    public static bool IsPublic(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) || address.IsIPv6Multicast || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal)
            return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return !address.IsIPv6UniqueLocal && !address.IsIPv6Teredo && !address.IsIPv4MappedToIPv6;
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        if (IsPrivate(address) || b[0] is 0 or 10 or 127 or >= 224) return false;
        if (b[0] == 100 && b[1] is >= 64 and <= 127) return false;
        if (b[0] == 169 && b[1] == 254) return false;
        if (b[0] == 192 && b[1] == 0 && b[2] == 0) return false;
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) return false;
        if (b[0] == 198 && (b[1] == 18 || b[1] == 19 || b[1] == 51)) return false;
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
        return true;
    }

    public static CdnIpMatch MatchCdnNetwork(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return new CdnIpMatch(false, "IPv6 未命中内置 IPv4 CDN 网段");
        foreach (var network in CdnNetworks)
        {
            if (IsInNetwork(address, network)) return new CdnIpMatch(true, $"IP 在已知 CDN 网段 {network} 中", network);
        }
        return new CdnIpMatch(false, "未命中已知 CDN IP 网段");
    }

    public static CdnIpMatch MatchCdn(IPAddress address, JsonObject? ipWho)
    {
        var local = MatchCdnNetwork(address);
        var connection = ipWho?["connection"] as JsonObject;
        var asn = Text(connection?["asn"]).TrimStart("AS".ToCharArray());
        var organization = Text(connection?["org"]);
        if (string.IsNullOrWhiteSpace(organization)) organization = Text(connection?["isp"]);
        if (local.IsCdn) return local with { Asn = asn, Organization = organization };
        if (!string.IsNullOrWhiteSpace(asn) && CdnAsns.Contains(asn))
            return new CdnIpMatch(true, $"ASN {asn}（{Unknown(organization)}）属于已知 CDN 运营商", "", asn, organization);
        return new CdnIpMatch(false, "未检测到 CDN IP 网段或 ASN 特征", "", asn, organization);
    }

    public static async Task<JsonObject> QueryRdapAsync(string kind, string value, int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        var url = $"https://rdap.org/{kind}/{Uri.EscapeDataString(value)}";
        var response = await NativeHttp.GetAsync(url,
            new Dictionary<string, string> { ["Accept"] = "application/rdap+json, application/json" },
            true, timeoutSeconds, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == 404) throw new InvalidOperationException("RDAP 中未找到该对象的注册信息");
        if (response.StatusCode is < 200 or >= 300) throw new InvalidOperationException($"RDAP 返回 HTTP {response.StatusCode}");
        return JsonNode.Parse(response.Body) as JsonObject ?? throw new InvalidOperationException("RDAP 响应不是 JSON 对象");
    }

    public static async Task<JsonObject> QueryIpWhoAsync(IPAddress address, int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        var response = await NativeHttp.GetAsync("http://ipwho.is/" + Uri.EscapeDataString(address.ToString()),
            null, false, timeoutSeconds, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is < 200 or >= 300) throw new InvalidOperationException($"ipwho.is 返回 HTTP {response.StatusCode}");
        var json = JsonNode.Parse(response.Body) as JsonObject ?? throw new InvalidOperationException("IP 地理服务响应格式无效");
        if (json["success"] is JsonValue success && success.TryGetValue<bool>(out var flag) && !flag)
            throw new InvalidOperationException("IP 地理服务未返回数据：" + Unknown(Text(json["message"]), "保留地址或查询受限"));
        return json;
    }

    public static CnameRules LoadCnameRules()
    {
        try
        {
            var json = JsonNode.Parse(NativeResources.ReadText("cname.json")) as JsonObject
                ?? throw new InvalidOperationException("CNAME 规则不是 JSON 对象");
            var rules = new CnameRules();
            foreach (var pair in json)
            {
                var name = (pair.Value as JsonObject)?["name"];
                var text = Text(name);
                if (!string.IsNullOrWhiteSpace(text)) rules.Names[pair.Key.Trim().TrimEnd('.')] = text;
            }
            return rules;
        }
        catch (Exception error) when (error is InvalidOperationException or JsonException or IOException)
        {
            var fallback = new CnameRules { Warning = "cname.json 尚未注册或无法读取，本次使用内置常用 CNAME 规则：" + error.Message };
            foreach (var pair in new Dictionary<string, string>
            {
                ["cloudflare.net"] = "Cloudflare", ["cloudfront.net"] = "AWS CloudFront",
                ["akamai.net"] = "Akamai CDN", ["akamaiedge.net"] = "Akamai CDN", ["edgesuite.net"] = "Akamai CDN",
                ["edgekey.net"] = "Akamai CDN", ["fastly.net"] = "Fastly", ["fastlylb.net"] = "Fastly",
                ["alicdn.com"] = "阿里云 CDN", ["alikunlun.com"] = "阿里云 CDN", ["alikunlun.net"] = "阿里云 CDN",
                ["cdnhwc1.com"] = "华为云 CDN", ["cdnhwc2.com"] = "华为云 CDN", ["tencdns.net"] = "腾讯云 CDN",
                ["dnsv1.com"] = "腾讯云 CDN", ["qiniudns.com"] = "七牛云 CDN", ["b-cdn.net"] = "Bunny CDN",
                ["azureedge.net"] = "Microsoft Azure CDN", ["edgecastcdn.net"] = "Verizon CDN",
            }) fallback.Names[pair.Key] = pair.Value;
            return fallback;
        }
    }

    public static string Text(JsonNode? node)
    {
        if (node is null) return "";
        if (node is JsonValue value)
        {
            if (value.TryGetValue<string>(out var text)) return text;
            if (value.TryGetValue<bool>(out var flag)) return flag ? "true" : "false";
            if (value.TryGetValue<long>(out var integer)) return integer.ToString(CultureInfo.InvariantCulture);
            if (value.TryGetValue<double>(out var number)) return number.ToString("R", CultureInfo.InvariantCulture);
        }
        return node.ToJsonString();
    }

    public static string Unknown(string? value, string fallback = "未知") => string.IsNullOrWhiteSpace(value) ? fallback : value;

    public static string HtmlTitle(string html)
    {
        var match = Regex.Match(html, "<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant);
        if (!match.Success) return "无标题";
        var title = WebUtility.HtmlDecode(Regex.Replace(match.Groups[1].Value, "<[^>]+>", " ")).Trim();
        return title.Length > 100 ? title[..100] : string.IsNullOrWhiteSpace(title) ? "无标题" : title;
    }

    public static string PlainText(string html) => WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " "));

    public static NativeScanRecord Record(string title, string value, string status = "info", string detail = "",
        string module = "", string target = "", string type = "")
    {
        var record = new NativeScanRecord { Title = title, Value = value, Status = status, Detail = detail };
        if (!string.IsNullOrWhiteSpace(module)) record.Data["module"] = module;
        if (!string.IsNullOrWhiteSpace(target)) record.Data["target"] = target;
        if (!string.IsNullOrWhiteSpace(type)) record.Data["type"] = type;
        return record;
    }

    public static Task<string> WriteCsvAsync(NativeScanRequest request, NativeExecutionContext context, string defaultName,
        IEnumerable<NativeScanRecord> records, CancellationToken cancellationToken) =>
        NativeOutput.WriteCsvAsync(request, context, defaultName,
            ["模块", "目标", "标题", "值", "状态", "详情", "结构化数据"],
            records.Select(record => (IEnumerable<object?>)
            [
                record.Data.GetValueOrDefault("module", ""), record.Data.GetValueOrDefault("target", ""),
                record.Title, record.Value, record.Status, record.Detail,
                JsonSerializer.Serialize(record.Data),
            ]), cancellationToken);

    public static uint ToUInt32(IPAddress address)
    {
        var b = address.GetAddressBytes();
        if (b.Length != 4) throw new InvalidOperationException("该范围操作仅支持 IPv4");
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static IPAddress FromUInt32(uint value) => new([
        (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value,
    ]);

    private static bool IsInNetwork(IPAddress address, string cidr)
    {
        var parts = cidr.Split('/');
        var network = ToUInt32(IPAddress.Parse(parts[0]));
        var bits = int.Parse(parts[1], CultureInfo.InvariantCulture);
        var mask = bits == 0 ? 0U : uint.MaxValue << (32 - bits);
        return (ToUInt32(address) & mask) == (network & mask);
    }
}

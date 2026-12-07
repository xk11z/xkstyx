using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Waf;

/// <summary>一次正常请求和一次集中攻击请求的响应快照。</summary>
public sealed class WafInspection
{
    public required WafHttpResponse Normal { get; init; }
    public required WafHttpResponse Attack { get; init; }
    public WafHttpResponse Response(bool attack) => attack ? Attack : Normal;
}

/// <summary>一条保留源插件名称及完整检测条件的签名。</summary>
public sealed record WafSignature(string Id, string Product, Func<WafInspection, bool> Detector)
{
    public bool Matches(WafInspection inspection) => Detector(inspection);
}

/// <summary>全部 216 条进程内 WAF 签名。</summary>
public static partial class WafSignatures
{
    private static readonly ConcurrentDictionary<string, Regex> RegexCache = new(StringComparer.Ordinal);
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private static readonly IReadOnlyList<WafSignature> Rules = Build();

    public static IReadOnlyList<WafSignature> All => Rules;
    public static int SignatureCount => Rules.Count;

    private static IReadOnlyList<WafSignature> Build()
    {
        var rules = new List<WafSignature>(216);
        AddWafw00f(rules);
        AddDetect(rules);
        if (rules.Count != 216 || rules.Select(rule => rule.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != 216)
            throw new InvalidOperationException("WAF 签名数量或源插件名称不完整");
        return rules.AsReadOnly();
    }

    private static bool R(string? input, string pattern)
    {
        try
        {
            var regex = RegexCache.GetOrAdd(pattern, static value =>
                new Regex(value, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout));
            return regex.IsMatch(input ?? "");
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static Func<WafInspection, bool> H(string header, string pattern, bool attack) => inspection =>
    {
        var value = inspection.Response(attack).Header(header);
        if (string.IsNullOrEmpty(value)) return false;
        if (!header.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)) return R(value, pattern);
        return value.Split(", ", StringSplitOptions.None).Any(item => R(item, pattern));
    };

    private static Func<WafInspection, bool> K(string pattern, bool attack) => H("Set-Cookie", pattern, attack);
    private static Func<WafInspection, bool> C(string pattern, bool attack) => inspection => R(inspection.Response(attack).Text, pattern);
    private static Func<WafInspection, bool> S(int status, bool attack) => inspection => inspection.Response(attack).StatusCode == status;
    private static Func<WafInspection, bool> Reason(string reason, bool attack) => inspection => inspection.Response(attack).ReasonPhrase == reason;
    private static Func<WafInspection, bool> Not(Func<WafInspection, bool> condition) => inspection => !condition(inspection);
    private static Func<WafInspection, bool> And(params Func<WafInspection, bool>[] conditions) => inspection => conditions.All(condition => condition(inspection));
    private static Func<WafInspection, bool> Or(params Func<WafInspection, bool>[] conditions) => inspection => conditions.Any(condition => condition(inspection));
    private static Func<WafInspection, bool> Iff(Func<WafInspection, bool> condition, bool whenTrue, Func<WafInspection, bool> whenFalse) =>
        inspection => condition(inspection) ? whenTrue : whenFalse(inspection);
    private static Func<WafInspection, bool> Iff(Func<WafInspection, bool> condition, bool whenTrue, bool whenFalse) =>
        inspection => condition(inspection) ? whenTrue : whenFalse;
    private static Func<WafInspection, bool> D(Func<WafHttpResponse, bool> detector) => inspection => detector(inspection.Attack);

    private static bool AnyHeader(WafHttpResponse response, IEnumerable<string> patterns) => response.Headers.Any(pair =>
        patterns.Any(pattern => R(pair.Key, pattern) || R(pair.Value, pattern)));

    private static bool AnyText(IEnumerable<string> patterns, params string?[] values) =>
        patterns.Any(pattern => values.Any(value => R(value, pattern)));

    private static void AddDetect(List<WafSignature> rules)
    {
        rules.Add(new("360", "360 Web Application Firewall (360)", D(response =>
        {
            string[] patterns = [".wzws.waf.cgi.", @"wangzhan\.360\.cn", "qianxin.waf", "360wzws", "transfer.is.blocked"];
            foreach (var pattern in patterns)
            {
                if (response.StatusCode == 493 && R(response.Text, pattern)) return true;
                if (R(response.Text, pattern) || R(response.Header("X-Powered-By-360wzb"), pattern) || R(response.Header("Server"), pattern)) return true;
            }
            return false;
        })));
        rules.Add(new("akamai", "AkamaiGHost Website Protection (Akamai Global Host)", D(response =>
        {
            string[] patterns = ["you.don.t.have.permission.to.access", "<.+>access.denied<.+.>", "akamaighost", "ak.bmsc."];
            return AnyText(patterns, response.Header("Server"), response.Header("Set-Cookie"), response.Text) || R(response.Header("Server"), "akamaighost");
        })));
        rules.Add(new("apachegeneric", "Apache Generic", D(response =>
        {
            if (response.StatusCode != 403) return false;
            string[] patterns = ["apache", "you.don.t.have.permission.to.access.", "was.not.found.on.this.server", @"<address>apache/([\d+{1,2}](.[\d+]{1,2}(.[\d+]{1,3})?)?)?"];
            return R(response.Header("Server"), patterns[0]) || AnyText(patterns, response.Text);
        })));
        rules.Add(new("asm", "Application Security Manager (F5 Networks)", D(response =>
            R(response.Text, "the.requested.url.was.rejected..please.consult.with.your.administrator."))));
        rules.Add(new("aspgeneric", "ASP.NET Generic Website Protection (MS)", D(response =>
        {
            string[] patterns = ["this.generic.403.error.means.that.the.authenticated", "request.could.not.be.understood", "potentially.dangerous.request", "runtime.error", "asp.net(.+)?", "a.potentially.dangerous.request.path.value.was.detected.from.the.client", "asp.net.sessionid", "errordocument.to.handle.the.request", "an.application.error.occurred.on.the.server", "error.log.record.number", "error.page.might.contain.sensitive.information"];
            var detected = patterns.Sum(pattern => (R(response.Text, pattern) ? 1 : 0) + (R(response.Header("Set-Cookie"), pattern) ? 1 : 0));
            if (response.Header("X-ASPNET-Version") != "") detected++;
            if (R(response.Header("X-Powered-By"), patterns[4])) detected++;
            if (response.Header("asp-id") != "") detected++;
            return detected >= 2;
        })));
        rules.Add(new("ats", "Apache Traffic Server (ATS web proxy)", D(response =>
            AnyText([@"(\()?apachetrafficserver((\/)?\d+(.\d+(.\d+)?)?)", @"ats((\/)?(\d+(.\d+(.\d+)?)?))?", "ats"], response.Header("Via"), response.Header("Server")))));
        rules.Add(new("aws", "Amazon Web Services Web Application Firewall (Amazon)", D(response =>
            AnyText([@"<RequestId>[0-9a-zA-Z]{16,25}<.RequestId>", "<Error><Code>AccessDenied<.Code>", @"\baws(alb)?.", @"x.amz.id.\d+", "x.amz.request.id", @"amazon.\d+"], response.Text, response.Header("Server"), response.Header("X-Powered-By"), response.Header("Set-Cookie")))));
        rules.Add(new("awsv2", "AWS WAF v2 (Amazon Web Services)", D(response =>
        {
            string[] patterns = ["awselb/.+", "x-amzn-requestid", @"x-amz-id-\d+", "x-amz-request-id", "request has been blocked", "aws.waf"];
            if (response.Header("X-Amzn-RequestId") != "")
            {
                if (AnyText(patterns, response.Text, response.Header("Server"))) return true;
                var headers = string.Join(";", response.Headers.Select(pair => pair.Key + ":" + pair.Value));
                if (response.Text.Contains("403 forbidden", StringComparison.OrdinalIgnoreCase) && headers.Contains("x-amzn-requestid", StringComparison.OrdinalIgnoreCase)) return true;
                if (response.Text.Contains("error from gateway", StringComparison.OrdinalIgnoreCase) || response.Text.Contains("generated by aws", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return response.Header("Via").Contains("awselb", StringComparison.OrdinalIgnoreCase) && response.Text.Contains("error", StringComparison.OrdinalIgnoreCase) && response.StatusCode.ToString().Contains("403", StringComparison.Ordinal);
        })));
        rules.Add(new("azurewaf", "Azure Application Gateway WAF (Microsoft)", D(response =>
        {
            string[] patterns = ["request has been blocked by the application gateway", "microsoft-azure-application-gateway", "x-ms-request-id", "azure web application firewall", "x-azure-ref"];
            if (response.Header("X-Ms-Request-Id") != "")
            {
                if (AnyText(patterns, response.Text, response.Header("Server"))) return true;
                if (response.StatusCode == 403 && response.Headers.Any(pair => (pair.Key + pair.Value).Contains("microsoft", StringComparison.OrdinalIgnoreCase))) return true;
            }
            if (response.Header("X-Powered-By").Contains("azure", StringComparison.OrdinalIgnoreCase) && response.StatusCode is 403 or 502) return true;
            if (response.Header("Server").Contains("azure", StringComparison.OrdinalIgnoreCase) && response.Text.Contains("blocked", StringComparison.OrdinalIgnoreCase)) return true;
            return response.Header("Server").Contains("ARR/3.0", StringComparison.Ordinal) && response.StatusCode == 403;
        })));
        rules.Add(new("bigip", "BIG-IP (F5 Networks)", D(response =>
            AnyText([@"\ATS\w{4,}=", "bigipserver(.i)?|bigipserverinternal", @"\AF5\Z", "^TS[a-zA-Z0-9]{3,8}=", "BigIP|BIG-IP|BIGIP", "bigipserver"], response.Header("Server"), response.Header("Set-Cookie"), response.Header("Cookie")))));
        rules.Add(new("checkpoint", "Check Point WAF (Check Point Software)", D(response =>
        {
            string[] patterns = ["check.point", "checkpoint", "cp_waf"];
            if (AnyHeader(response, patterns) || response.Header("Server").Contains("checkpoint", StringComparison.OrdinalIgnoreCase) || response.Header("Server").Contains("check point", StringComparison.OrdinalIgnoreCase)) return true;
            return response.StatusCode == 403 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("codeigniter", "XSS/CSRF Filtering Protection (CodeIgniter)", D(response =>
            response.StatusCode == 400 && R(response.Text, "the.uri.you.submitted.has.disallowed.characters"))));
        rules.Add(new("configserver", "CSF (ConfigServer Security & Firewall)", D(response =>
            R(response.Text, ".>the.firewall.on.this.server.is.blocking.your.connection.<+"))));
        rules.Add(new("datapower", "IBM Websphere DataPower Firewall (IBM)", D(response => R(response.Header("X-Backside-Trans"), @"\A(ok|fail)"))));
        rules.Add(new("dbsapp", "DBAPP Security WAF (安恒信息)", D(response =>
        {
            string[] patterns = ["dbappsecurity", "dbapp", "安恒", "明御", "mingyu"];
            if (AnyHeader(response, patterns) || response.Header("Server").Contains("dbapp", StringComparison.OrdinalIgnoreCase) || response.Header("Server").Contains("mingyu", StringComparison.OrdinalIgnoreCase)) return true;
            return response.StatusCode is 403 or 405 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("didiyun", "DiDiYun WAF (DiDi)", D(response =>
            AnyText([@"(http(s)?://)(sec-waf.|www.)?didi(static|yun)?.com(/static/cloudwafstatic)?", "didiyun"], response.Text) || response.Header("Server") == "DiDi-SLB")));
        rules.Add(new("dodenterpriseprotection", "DoD Enterprise-Level Protection System (Department of Defense)", D(response => R(response.Text, "dod.enterprise.level.protection.system"))));
        rules.Add(new("dw", "DynamicWeb Injection Check (DynamicWeb)", D(response => response.StatusCode == 403 && R(response.Header("X-403-status-by"), "dw.inj.check"))));
        rules.Add(new("fastlywaf", "Fastly WAF (Fastly)", D(response =>
        {
            string[] patterns = ["fastly", "x-served-by", "x-cache-hits", "x-timer"];
            if (response.StatusCode is 403 or 406 && AnyText(patterns, response.Text)) return true;
            if ((response.Header("Server").Contains("fastly", StringComparison.OrdinalIgnoreCase) || response.Header("Via").Contains("fastly", StringComparison.OrdinalIgnoreCase)) && response.StatusCode == 403) return true;
            return response.Header("X-Served-By") != "" && response.Header("X-Cache") != "" && response.StatusCode == 403 &&
                (response.Text.Contains("blocked", StringComparison.OrdinalIgnoreCase) || response.Text.Contains("forbidden", StringComparison.OrdinalIgnoreCase));
        })));
        rules.Add(new("gcpcloudarmor", "GCP Cloud Armor (Google Cloud Platform)", D(response =>
        {
            string[] patterns = ["x-cloud-trace-context", "cloud armor", "google frontend"];
            var server = response.Header("Server");
            if ((server.Contains("google", StringComparison.OrdinalIgnoreCase) || server.Contains("gfe", StringComparison.OrdinalIgnoreCase) || server.Contains("gws", StringComparison.OrdinalIgnoreCase)) && response.StatusCode is 403 or 429 or 502 &&
                (response.Text.Contains("blocked", StringComparison.OrdinalIgnoreCase) || response.Text.Contains("forbidden", StringComparison.OrdinalIgnoreCase))) return true;
            if (response.Header("Via").Contains("google frontend", StringComparison.OrdinalIgnoreCase) && response.StatusCode == 403) return true;
            var headers = string.Join(";", response.Headers.Select(pair => pair.Key + ":" + pair.Value)).ToLowerInvariant();
            if (patterns.Any(pattern => response.StatusCode is 403 or 429 && R(response.Text, pattern) || R(headers, pattern))) return true;
            return response.StatusCode == 403 && response.Headers.Keys.Any(key => key.Contains("x-goog-", StringComparison.OrdinalIgnoreCase) || key.Contains("x-gfe", StringComparison.OrdinalIgnoreCase));
        })));
        rules.Add(new("gladius", "Gladius network WAF (Gladius)", D(response => response.Header("gladius_blockchain_driven_cyber_protection_network_session") != "")));
        rules.Add(new("googlewebservices", "Google Web Services", D(response => response.StatusCode is 400 or 429 && AnyText(["your.client.has.issued.a.malformed.or.illegal.request", "our.systems.have.detected.unusual.traffic"], response.Text))));
        rules.Add(new("hillstone", "Hillstone WAF (Hillstone Networks/山石网科)", D(response =>
        {
            string[] patterns = ["hillstone", "stonewaf", "山石"];
            if (response.Header("Server").Contains("hillstone", StringComparison.OrdinalIgnoreCase) || AnyHeader(response, patterns)) return true;
            return response.StatusCode == 403 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("huaweiwaf", "Huawei Cloud WAF (Huawei)", D(response =>
        {
            string[] patterns = ["huawei", "hwwaf", "huaweicloud waf"];
            if (AnyHeader(response, patterns)) return true;
            if (response.StatusCode is 403 or 418 && AnyText(patterns, response.Text)) return true;
            return response.StatusCode == 403 && response.Header("Server").Contains("huawei", StringComparison.OrdinalIgnoreCase);
        })));
        rules.Add(new("infosafe", "INFOSAFE by http://7i24.com", D(response =>
            AnyText(["infosafe", "by.(http(s)?(.//)?)?7i24.(com|net)", @"infosafe.\d.\d", "var.infosafekey="], response.Text, response.Header("Server")))));
        rules.Add(new("instart", "Instart Logic (Palo Alto)", D(response => response.Header("X-Instart-Request-ID") != "" || response.Header("X-Instart-CacheKeyMod") != "" || R(response.Text, "instartrequestid"))));
        rules.Add(new("modsecurityowasp", "Mod Security (OWASP CSR)", D(response => response.StatusCode == 406 && AnyText(["not.acceptable", @"additionally\S.a.406.not.acceptable"], response.Text))));
        rules.Add(new("nginxgeneric", "Nginx Generic Protection", D(response => AnyText(["nginx", "you.do(not|n.t)?.have.permission.to.access.this.document"], response.Text))));
        rules.Add(new("perimx", "Anti Bot Protection (PerimeterX)", D(response => AnyText(["access.to.this.page.has.been.denied.because.we.believe.you.are.using.automation.tool", @"http(s)?://(www.)?perimeterx.\w+.whywasiblocked", "perimeterx", @"(..)?client.perimeterx.*/[a-zA-Z]{8,15}/*.*.js"], response.Text))));
        rules.Add(new("pk", "pkSecurityModule (IDS)", D(response => AnyText([@"<.+>pkSecurityModule\W..\WSecurity.Alert<.+.>", @"<.+http(s)?.//([w]{3})?.kitnetwork.\w+.+>", "<.+>A.safety.critical.request.was.discovered.and.blocked.<.+.>"], response.Text))));
        rules.Add(new("powerful", "Powerful Firewall (MyBB plugin)", D(response => response.StatusCode == 403 && AnyText(["Powerful Firewall", "http(s)?...tiny.cc.powerful.firewall"], response.Text))));
        rules.Add(new("qianxin", "Qianxin WAF (QiAnXin/奇安信)", D(response =>
        {
            string[] patterns = ["qianxin", "qax", "qianxin-waf", "奇安信", "天守"];
            return AnyHeader(response, patterns) || response.StatusCode is 403 or 405 or 501 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("sangfor", "Sangfor Web Application Firewall (Sangfor Technologies)", D(response =>
        {
            string[] patterns = ["sangfor", "x-sangfor"];
            return AnyHeader(response, patterns) || response.StatusCode is 403 or 405 && AnyText(patterns, response.Text) || response.Header("Server").Contains("sangfor", StringComparison.OrdinalIgnoreCase);
        })));
        rules.Add(new("signalsciences", "Signal Sciences WAF (Fastly/Signal Sciences)", D(response =>
        {
            string[] patterns = ["sigsci", "signal sciences", "x-sigsci-"];
            return AnyHeader(response, patterns) || response.StatusCode is 403 or 406 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("squid", "Squid Proxy (IDS)", D(response =>
        {
            string[] patterns = ["squid", "Access control configuration prevents", "X.Squid.Error"];
            var headers = string.Join(";", response.Headers.Select(pair => pair.Key + ":" + pair.Value));
            return AnyText(patterns, response.Text, response.Header("Server"), headers) || response.Headers.ContainsKey("eventsquid-id");
        })));
        rules.Add(new("stingray", "Stingray Application Firewall (Riverbed/Brocade)", D(response => response.StatusCode is 403 or 500 && R(response.Header("Set-Cookie"), @"\AX-Mapping-"))));
        rules.Add(new("stricthttp", "StrictHttpFirewall (WAF)", D(response => response.StatusCode == 500 && R(response.Text, "the.request.was.rejected.because.the.url.contained.a.potentially.malicious.string"))));
        rules.Add(new("symantecwaf", "Symantec WAF (Symantec/Blue Coat)", D(response =>
        {
            string[] patterns = ["symantec", "blue.coat", "bluecoat", "x-bluecoat"];
            return AnyHeader(response, patterns) || response.Header("Server").Contains("bluecoat", StringComparison.OrdinalIgnoreCase) || response.Header("Server").Contains("symantec", StringComparison.OrdinalIgnoreCase) || response.StatusCode == 403 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("tencentwaf", "Tencent Cloud WAF (Tencent)", D(response =>
        {
            string[] patterns = ["tencent", "qcloud", @"waf\.tencent", @"cloud\.tencent\.com"];
            return AnyHeader(response, patterns) || response.StatusCode == 403 && AnyText(patterns, response.Text) || response.Header("Server").Contains("tencent", StringComparison.OrdinalIgnoreCase);
        })));
        rules.Add(new("tops", "TopSec WAF (TopSec/天融信)", D(response =>
        {
            string[] patterns = ["topsec", "tops", "天融信"];
            return AnyHeader(response, patterns) || response.Header("Server").Contains("topsec", StringComparison.OrdinalIgnoreCase) || response.Header("Server").Contains("tops", StringComparison.OrdinalIgnoreCase) || response.StatusCode is 403 or 405 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("unknown", "Unknown Firewall", D(response =>
        {
            if (response.StatusCode == 200 || response.Text.Contains("not found", StringComparison.OrdinalIgnoreCase)) return false;
            var discovered = response.StatusCode == 404 ? -1 : 0;
            string[] patterns = ["blocked", "illegal", "reported", "ip.logged", "ip.address.logged", "not.acceptable", "unauthorized", "permission", "waf", "ids", "ips", "automated", "suspicious", "denied", "attack(ed)?", "rejected", "security", "detected", @"protected(.\w+)?"];
            foreach (var pattern in patterns)
            {
                if (R(response.Text, pattern)) discovered++;
                foreach (var pair in response.Headers)
                {
                    if (R(pair.Value, pattern)) discovered++;
                    if (R(pair.Key, pattern) && !pair.Key.Equals("Content-Security-Policy", StringComparison.Ordinal) && !pair.Key.Equals("Strict-Transport-Security", StringComparison.Ordinal)) discovered++;
                }
                if (R(response.Text, @"(\b)?<.+>*(" + pattern + @")(\S+|\d+|\w+)?(<.+.>)?")) discovered++;
            }
            return discovered > 1;
        })));
        rules.Add(new("venustech", "Venustech WAF (Venustech/启明星辰)", D(response =>
        {
            string[] patterns = ["venustech", "venus", "启明星辰", "天清", "tianqing"];
            return AnyHeader(response, patterns) || response.Header("Server").Contains("venustech", StringComparison.OrdinalIgnoreCase) || response.StatusCode == 403 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("volcengine", "Volcengine WAF (ByteDance/火山引擎)", D(response =>
        {
            string[] patterns = ["volcengine", "bytedance", "火山引擎", "vewaf"];
            return AnyHeader(response, patterns) || response.Header("Server").Contains("volc", StringComparison.OrdinalIgnoreCase) && response.StatusCode is 403 or 405 || response.StatusCode == 403 && AnyText(patterns, response.Text);
        })));
        rules.Add(new("west263", "West236 Firewall", D(response => R(response.Header("X-Cache"), @"(.)?wt(\d+)?cdn(.)?"))));
    }
}

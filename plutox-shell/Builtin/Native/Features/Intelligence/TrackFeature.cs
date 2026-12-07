using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>GhostTracker 的 IP、手机号与用户名查询。</summary>
public sealed class TrackFeature : INativeFeature
{
    private sealed record SocialPlatform(string Name, string Template);

    // 与原 GhostTracker 相同的完整清单；保留重复项以兼容原结果条目顺序。
    private static readonly SocialPlatform[] SocialPlatforms =
    [
        new("Facebook", "https://www.facebook.com/{0}"),
        new("Twitter", "https://www.twitter.com/{0}"),
        new("Instagram", "https://www.instagram.com/{0}"),
        new("LinkedIn", "https://www.linkedin.com/in/{0}"),
        new("GitHub", "https://www.github.com/{0}"),
        new("Pinterest", "https://www.pinterest.com/{0}"),
        new("Tumblr", "https://www.tumblr.com/{0}"),
        new("Youtube", "https://www.youtube.com/{0}"),
        new("SoundCloud", "https://soundcloud.com/{0}"),
        new("Snapchat", "https://www.snapchat.com/add/{0}"),
        new("TikTok", "https://www.tiktok.com/@{0}"),
        new("Behance", "https://www.behance.net/{0}"),
        new("Medium", "https://www.medium.com/@{0}"),
        new("Quora", "https://www.quora.com/profile/{0}"),
        new("Flickr", "https://www.flickr.com/people/{0}"),
        new("Periscope", "https://www.periscope.tv/{0}"),
        new("Twitch", "https://www.twitch.tv/{0}"),
        new("Dribbble", "https://www.dribbble.com/{0}"),
        new("StumbleUpon", "https://www.stumbleupon.com/stumbler/{0}"),
        new("Ello", "https://www.ello.co/{0}"),
        new("Product Hunt", "https://www.producthunt.com/@{0}"),
        new("Snapchat", "https://www.snapchat.com/add/{0}"),
        new("Telegram", "https://www.telegram.me/{0}"),
        new("We Heart It", "https://www.weheartit.com/{0}"),
    ];

    public string Id => "track";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var type = IntelligenceShared.Option(request, "type", "track_type").Trim().ToLowerInvariant();
        if (type is not ("ip" or "phone" or "username"))
            throw new InvalidOperationException("追踪类型 type 应为 ip、phone 或 username");
        var query = request.Option("query", request.Target).Trim();
        if (string.IsNullOrWhiteSpace(query)) throw new InvalidOperationException("查询字段 query 不能为空");
        var timeout = request.OptionInt("timeout", type == "username" ? 5 : 10, 1, 30);
        var result = new NativeScanResult();
        context.Progress(5, $"开始 {type} 信息追踪");
        try
        {
            switch (type)
            {
                case "ip":
                    if (!IPAddress.TryParse(query, out var address)) throw new InvalidOperationException("query 不是有效 IP 地址");
                    await TrackIp(result.Records, address, "ip", timeout, cancellationToken).ConfigureAwait(false);
                    break;
                case "phone":
                    TrackPhone(result.Records, query);
                    break;
                case "username":
                    await TrackUsername(result.Records, query, request, context, timeout, cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception error)
        {
            result.Records.Add(Make(type, query, "追踪失败", error.Message, "error", request.Debug ? error.ToString() : ""));
            context.Log(error.Message, "error");
        }

        var path = await IntelligenceShared.WriteCsvAsync(request, context, $"track_{type}", result.Records, cancellationToken).ConfigureAwait(false);
        result.Files.Add(path);
        result.Summary = type switch
        {
            "username" => $"用户名检测完成：{result.Records.Count(record => record.Data.GetValueOrDefault("detection") == "存在")} 个 HTTP 指示存在，" +
                          $"{result.Records.Count(record => record.Status == "restricted")} 个平台受限，{result.Records.Count(record => record.Status == "error")} 个平台无法访问",
            "phone" => "电话号码离线解析完成",
            _ => $"IP {query} 信息查询完成",
        };
        context.Progress(100, result.Summary);
        context.Log($"追踪结果已保存：{path}", "success");
        return result;
    }

    private static async Task TrackIp(List<NativeScanRecord> records, IPAddress address, string module, int timeout,
        CancellationToken cancellationToken)
    {
        var target = address.ToString();
        var data = await IntelligenceShared.QueryIpWhoAsync(address, timeout, cancellationToken).ConfigureAwait(false);
        records.Add(Make(module, target, "IP 追踪", target, "success", "来源 ipwho.is"));
        AddField(records, module, target, "IP 类型", data["type"]);
        AddField(records, module, target, "国家", data["country"]);
        AddField(records, module, target, "国家代码", data["country_code"]);
        AddField(records, module, target, "城市", data["city"]);
        AddField(records, module, target, "大洲", data["continent"]);
        AddField(records, module, target, "大洲代码", data["continent_code"]);
        AddField(records, module, target, "地区", data["region"]);
        AddField(records, module, target, "地区代码", data["region_code"]);
        var latitude = IntelligenceShared.Text(data["latitude"]);
        var longitude = IntelligenceShared.Text(data["longitude"]);
        AddField(records, module, target, "纬度", data["latitude"]);
        AddField(records, module, target, "经度", data["longitude"]);
        if (!string.IsNullOrWhiteSpace(latitude) && !string.IsNullOrWhiteSpace(longitude))
            records.Add(Make(module, target, "地图链接", $"https://www.google.com/maps/@{latitude},{longitude},8z"));
        else records.Add(Make(module, target, "地图链接", "无法生成", "empty"));
        AddField(records, module, target, "是否欧盟", data["is_eu"]);
        AddField(records, module, target, "邮编", data["postal"]);
        AddField(records, module, target, "国家区号", data["calling_code"]);
        AddField(records, module, target, "首都", data["capital"]);
        AddField(records, module, target, "邻国", data["borders"]);
        AddField(records, module, target, "国家旗帜", (data["flag"] as JsonObject)?["emoji"]);

        var connection = data["connection"] as JsonObject;
        AddField(records, module, target, "ASN", connection?["asn"]);
        AddField(records, module, target, "组织", connection?["org"]);
        AddField(records, module, target, "ISP", connection?["isp"]);
        AddField(records, module, target, "域名", connection?["domain"]);
        var timezone = data["timezone"] as JsonObject;
        AddField(records, module, target, "时区 ID", timezone?["id"]);
        AddField(records, module, target, "时区缩写", timezone?["abbr"]);
        AddField(records, module, target, "是否夏令时", timezone?["is_dst"]);
        AddField(records, module, target, "时区偏移", timezone?["offset"]);
        AddField(records, module, target, "UTC 时间", timezone?["utc"]);
        AddField(records, module, target, "当前时间", timezone?["current_time"]);
    }

    private static void TrackPhone(List<NativeScanRecord> records, string query)
    {
        var phone = PhoneNumberInfo.Parse(query);
        AddPhone(records, query, "地区", phone.Location);
        AddPhone(records, query, "地区代码", phone.RegionCode);
        AddPhone(records, query, "时区", phone.Timezones);
        AddPhone(records, query, "运营商", phone.Operator);
        AddPhone(records, query, "号码有效性", phone.IsValid ? "true" : "false");
        AddPhone(records, query, "号码可能性", phone.IsPossible ? "true" : "false");
        AddPhone(records, query, "国际格式", phone.International);
        AddPhone(records, query, "手机拨号格式", phone.MobileDialing);
        AddPhone(records, query, "原始号码", phone.National);
        AddPhone(records, query, "E.164 格式", phone.E164);
        AddPhone(records, query, "国家代码", phone.CountryCode);
        AddPhone(records, query, "本地号码", phone.National);
        AddPhone(records, query, "号码类型", phone.NumberType);
        records.Add(Make("phone", query, "号码解析说明", phone.Detail, "restricted",
            "本模块不查询实时 HLR、个人身份或当前设备位置"));
        records.Add(Make("phone", query, "手机号追踪", phone.E164, phone.IsValid ? "success" : "warning"));
    }

    private static async Task TrackUsername(List<NativeScanRecord> records, string username, NativeScanRequest request,
        NativeExecutionContext context, int timeout, CancellationToken cancellationToken)
    {
        if (username.Length > 200 || username.Any(char.IsControl)) throw new InvalidOperationException("用户名长度或字符无效");
        var threads = request.OptionInt("threads", request.OptionInt("t", 4, 1, 10), 1, 10);
        var delay = request.OptionInt("delay_ms", 500, 0, 5000);
        var encoded = Uri.EscapeDataString(username);
        var indexed = SocialPlatforms.Select((platform, index) => (Platform: platform, Index: index)).ToArray();
        var found = new ConcurrentBag<(int Index, NativeScanRecord Record)>();
        var completed = 0;
        context.Log($"正在检测 {SocialPlatforms.Length} 个社交平台条目，{threads} 路并发；存在性仅为 HTTP 指示");
        await Parallel.ForEachAsync(indexed, new ParallelOptions
        {
            MaxDegreeOfParallelism = threads,
            CancellationToken = cancellationToken,
        }, async (item, token) =>
        {
            if (delay > 0)
                await Task.Delay(TimeSpan.FromMilliseconds(delay * (item.Index % threads)), token).ConfigureAwait(false);
            var url = string.Format(CultureInfo.InvariantCulture, item.Platform.Template, encoded);
            var record = await CheckPlatform(item.Platform.Name, username, url, timeout, token).ConfigureAwait(false);
            found.Add((item.Index, record));
            var done = Interlocked.Increment(ref completed);
            context.Progress(5 + done * 90 / SocialPlatforms.Length, $"社交平台 {done}/{SocialPlatforms.Length}：{item.Platform.Name}");
        }).ConfigureAwait(false);
        foreach (var item in found.OrderBy(item => item.Index)) records.Add(item.Record);
    }

    private static async Task<NativeScanRecord> CheckPlatform(string platform, string username, string url, int timeout,
        CancellationToken cancellationToken)
    {
        var record = Make("username", username, platform, url);
        record.Data["platform"] = platform;
        record.Data["url"] = url;
        try
        {
            var response = await NativeHttp.GetAsync(url, null, true, timeout, cancellationToken).ConfigureAwait(false);
            record.Data["http_status"] = response.StatusCode.ToString(CultureInfo.InvariantCulture);
            record.Data["final_url"] = response.Uri.ToString();
            var body = response.Text;
            var finalUrl = response.Uri.AbsoluteUri;
            if (response.StatusCode == 200 && (finalUrl.Contains("404", StringComparison.OrdinalIgnoreCase) || HasNotFoundMarker(body)))
            {
                record.Value = "不存在";
                record.Status = "empty";
                record.Detail = "页面或最终跳转明确表示未找到";
                record.Data["detection"] = "不存在";
            }
            else if (response.StatusCode == 200 && HasRestrictionMarker(body))
            {
                record.Value = "访问受限";
                record.Status = "restricted";
                record.Detail = "命中验证码、反爬或访问限制页面，无法据此判断用户名";
                record.Data["detection"] = "受限";
            }
            else if (response.StatusCode == 200)
            {
                record.Value = "存在（HTTP 指示）";
                record.Status = "success";
                record.Detail = "HTTP 200 且未命中未找到/限制标记；未登录核验，仍可能存在平台误判";
                record.Data["detection"] = "存在";
            }
            else if (response.StatusCode is 404 or 410)
            {
                record.Value = "不存在";
                record.Status = "empty";
                record.Detail = $"HTTP {response.StatusCode}";
                record.Data["detection"] = "不存在";
            }
            else if (response.StatusCode is 401 or 403 or 405 or 407 or 423 or 429 or 451 or 503 || response.StatusCode is >= 300 and < 400)
            {
                record.Value = "访问受限";
                record.Status = "restricted";
                record.Detail = $"HTTP {response.StatusCode}；登录墙、地区限制、拒绝访问或限流，不能视为用户名不存在";
                record.Data["detection"] = "受限";
            }
            else
            {
                record.Value = "无法访问";
                record.Status = "error";
                record.Detail = $"HTTP {response.StatusCode}，服务未给出可判断的公开资料页";
                record.Data["detection"] = "无法访问";
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException or OperationCanceledException)
        {
            record.Value = "无法访问";
            record.Status = "error";
            record.Detail = (error is OperationCanceledException ? "请求超时或连接中断" : error.Message) + "；不能据此判断用户名不存在";
            record.Data["detection"] = "无法访问";
        }
        return record;
    }

    private static bool HasNotFoundMarker(string body)
    {
        var markers = new[] { "page not found", "not found", "doesn't exist", "does not exist", "user not found",
            "content unavailable", "sorry, this page", "用户不存在", "页面不存在", "找不到页面" };
        return markers.Any(marker => body.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }

    private static bool HasRestrictionMarker(string body)
    {
        var markers = new[] { "cf-chl", "captcha", "verify you are human", "unusual traffic", "access denied",
            "temporarily blocked", "too many requests", "请完成安全验证", "访问过于频繁" };
        return markers.Any(marker => body.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }

    private static void AddField(List<NativeScanRecord> records, string module, string target, string title, JsonNode? value) =>
        records.Add(Make(module, target, title, IntelligenceShared.Unknown(IntelligenceShared.Text(value))));

    private static void AddPhone(List<NativeScanRecord> records, string target, string title, string value) =>
        records.Add(Make("phone", target, title, IntelligenceShared.Unknown(value)));

    private static NativeScanRecord Make(string module, string target, string title, string value,
        string status = "info", string detail = "") => IntelligenceShared.Record(title, value, status, detail, module, target);
}

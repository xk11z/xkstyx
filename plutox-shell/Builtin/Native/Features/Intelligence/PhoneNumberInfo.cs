using System.Globalization;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

internal sealed record PhoneMetadata(
    string Location,
    string RegionCode,
    string Timezones,
    string Operator,
    bool IsValid,
    bool IsPossible,
    string International,
    string MobileDialing,
    string National,
    string E164,
    string CountryCode,
    string NumberType,
    string Detail);

/// <summary>无需外部库的 E.164 号码解析与常用国家/地区号段元数据。</summary>
internal static class PhoneNumberInfo
{
    private sealed record Country(string Region, string Name, string Timezone);

    // ITU-T E.164 已分配国家码。前三位优先匹配，1/7 等共享码再按国内号段细化。
    private static readonly HashSet<int> AssignedCountryCodes =
    [
        1, 7, 20, 27, 30, 31, 32, 33, 34, 36, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49,
        51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 65, 66, 81, 82, 84, 86, 90,
        91, 92, 93, 94, 95, 98, 211, 212, 213, 216, 218, 220, 221, 222, 223, 224, 225,
        226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241,
        242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257,
        258, 260, 261, 262, 263, 264, 265, 266, 267, 268, 269, 290, 291, 297, 298, 299,
        350, 351, 352, 353, 354, 355, 356, 357, 358, 359, 370, 371, 372, 373, 374, 375,
        376, 377, 378, 379, 380, 381, 382, 383, 385, 386, 387, 389, 420, 421, 423, 500,
        501, 502, 503, 504, 505, 506, 507, 508, 509, 590, 591, 592, 593, 594, 595, 596,
        597, 598, 599, 670, 672, 673, 674, 675, 676, 677, 678, 679, 680, 681, 682, 683,
        685, 686, 687, 688, 689, 690, 691, 692, 800, 808, 850, 852, 853, 855, 856, 870,
        878, 880, 881, 882, 883, 886, 888, 960, 961, 962, 963, 964, 965, 966, 967, 968,
        970, 971, 972, 973, 974, 975, 976, 977, 979, 992, 993, 994, 995, 996, 998,
    ];

    private static readonly Dictionary<int, Country> Countries = new()
    {
        [1] = new("US", "美国/加拿大及北美编号计划地区", "America/New_York"),
        [7] = new("RU", "俄罗斯/哈萨克斯坦", "Europe/Moscow"),
        [20] = new("EG", "埃及", "Africa/Cairo"), [27] = new("ZA", "南非", "Africa/Johannesburg"),
        [30] = new("GR", "希腊", "Europe/Athens"), [31] = new("NL", "荷兰", "Europe/Amsterdam"),
        [32] = new("BE", "比利时", "Europe/Brussels"), [33] = new("FR", "法国", "Europe/Paris"),
        [34] = new("ES", "西班牙", "Europe/Madrid"), [36] = new("HU", "匈牙利", "Europe/Budapest"),
        [39] = new("IT", "意大利", "Europe/Rome"), [40] = new("RO", "罗马尼亚", "Europe/Bucharest"),
        [41] = new("CH", "瑞士", "Europe/Zurich"), [43] = new("AT", "奥地利", "Europe/Vienna"),
        [44] = new("GB", "英国", "Europe/London"), [45] = new("DK", "丹麦", "Europe/Copenhagen"),
        [46] = new("SE", "瑞典", "Europe/Stockholm"), [47] = new("NO", "挪威", "Europe/Oslo"),
        [48] = new("PL", "波兰", "Europe/Warsaw"), [49] = new("DE", "德国", "Europe/Berlin"),
        [51] = new("PE", "秘鲁", "America/Lima"), [52] = new("MX", "墨西哥", "America/Mexico_City"),
        [53] = new("CU", "古巴", "America/Havana"), [54] = new("AR", "阿根廷", "America/Argentina/Buenos_Aires"),
        [55] = new("BR", "巴西", "America/Sao_Paulo"), [56] = new("CL", "智利", "America/Santiago"),
        [57] = new("CO", "哥伦比亚", "America/Bogota"), [58] = new("VE", "委内瑞拉", "America/Caracas"),
        [60] = new("MY", "马来西亚", "Asia/Kuala_Lumpur"), [61] = new("AU", "澳大利亚", "Australia/Sydney"),
        [62] = new("ID", "印度尼西亚", "Asia/Jakarta"), [63] = new("PH", "菲律宾", "Asia/Manila"),
        [64] = new("NZ", "新西兰", "Pacific/Auckland"), [65] = new("SG", "新加坡", "Asia/Singapore"),
        [66] = new("TH", "泰国", "Asia/Bangkok"), [81] = new("JP", "日本", "Asia/Tokyo"),
        [82] = new("KR", "韩国", "Asia/Seoul"), [84] = new("VN", "越南", "Asia/Ho_Chi_Minh"),
        [86] = new("CN", "中国", "Asia/Shanghai"), [90] = new("TR", "土耳其", "Europe/Istanbul"),
        [91] = new("IN", "印度", "Asia/Kolkata"), [92] = new("PK", "巴基斯坦", "Asia/Karachi"),
        [93] = new("AF", "阿富汗", "Asia/Kabul"), [94] = new("LK", "斯里兰卡", "Asia/Colombo"),
        [95] = new("MM", "缅甸", "Asia/Yangon"), [98] = new("IR", "伊朗", "Asia/Tehran"),
        [212] = new("MA", "摩洛哥", "Africa/Casablanca"), [213] = new("DZ", "阿尔及利亚", "Africa/Algiers"),
        [216] = new("TN", "突尼斯", "Africa/Tunis"), [218] = new("LY", "利比亚", "Africa/Tripoli"),
        [233] = new("GH", "加纳", "Africa/Accra"), [234] = new("NG", "尼日利亚", "Africa/Lagos"),
        [254] = new("KE", "肯尼亚", "Africa/Nairobi"), [255] = new("TZ", "坦桑尼亚", "Africa/Dar_es_Salaam"),
        [351] = new("PT", "葡萄牙", "Europe/Lisbon"), [352] = new("LU", "卢森堡", "Europe/Luxembourg"),
        [353] = new("IE", "爱尔兰", "Europe/Dublin"), [354] = new("IS", "冰岛", "Atlantic/Reykjavik"),
        [355] = new("AL", "阿尔巴尼亚", "Europe/Tirane"), [356] = new("MT", "马耳他", "Europe/Malta"),
        [357] = new("CY", "塞浦路斯", "Asia/Nicosia"), [358] = new("FI", "芬兰", "Europe/Helsinki"),
        [370] = new("LT", "立陶宛", "Europe/Vilnius"), [371] = new("LV", "拉脱维亚", "Europe/Riga"),
        [372] = new("EE", "爱沙尼亚", "Europe/Tallinn"), [380] = new("UA", "乌克兰", "Europe/Kyiv"),
        [381] = new("RS", "塞尔维亚", "Europe/Belgrade"), [385] = new("HR", "克罗地亚", "Europe/Zagreb"),
        [420] = new("CZ", "捷克", "Europe/Prague"), [421] = new("SK", "斯洛伐克", "Europe/Bratislava"),
        [852] = new("HK", "中国香港", "Asia/Hong_Kong"), [853] = new("MO", "中国澳门", "Asia/Macau"),
        [855] = new("KH", "柬埔寨", "Asia/Phnom_Penh"), [856] = new("LA", "老挝", "Asia/Vientiane"),
        [880] = new("BD", "孟加拉国", "Asia/Dhaka"), [886] = new("TW", "中国台湾", "Asia/Taipei"),
        [960] = new("MV", "马尔代夫", "Indian/Maldives"), [961] = new("LB", "黎巴嫩", "Asia/Beirut"),
        [962] = new("JO", "约旦", "Asia/Amman"), [963] = new("SY", "叙利亚", "Asia/Damascus"),
        [964] = new("IQ", "伊拉克", "Asia/Baghdad"), [965] = new("KW", "科威特", "Asia/Kuwait"),
        [966] = new("SA", "沙特阿拉伯", "Asia/Riyadh"), [967] = new("YE", "也门", "Asia/Aden"),
        [968] = new("OM", "阿曼", "Asia/Muscat"), [970] = new("PS", "巴勒斯坦", "Asia/Gaza"),
        [971] = new("AE", "阿联酋", "Asia/Dubai"), [972] = new("IL", "以色列", "Asia/Jerusalem"),
        [973] = new("BH", "巴林", "Asia/Bahrain"), [974] = new("QA", "卡塔尔", "Asia/Qatar"),
        [975] = new("BT", "不丹", "Asia/Thimphu"), [976] = new("MN", "蒙古", "Asia/Ulaanbaatar"),
        [977] = new("NP", "尼泊尔", "Asia/Kathmandu"), [992] = new("TJ", "塔吉克斯坦", "Asia/Dushanbe"),
        [993] = new("TM", "土库曼斯坦", "Asia/Ashgabat"), [994] = new("AZ", "阿塞拜疆", "Asia/Baku"),
        [995] = new("GE", "格鲁吉亚", "Asia/Tbilisi"), [996] = new("KG", "吉尔吉斯斯坦", "Asia/Bishkek"),
        [998] = new("UZ", "乌兹别克斯坦", "Asia/Tashkent"),
    };

    private static readonly HashSet<string> ChinaMobile = new(StringComparer.Ordinal)
    {
        "134", "135", "136", "137", "138", "139", "147", "150", "151", "152", "157", "158", "159",
        "172", "178", "182", "183", "184", "187", "188", "195", "197", "198",
    };
    private static readonly HashSet<string> ChinaUnicom = new(StringComparer.Ordinal)
    {
        "130", "131", "132", "145", "155", "156", "166", "167", "171", "175", "176", "185", "186", "196",
    };
    private static readonly HashSet<string> ChinaTelecom = new(StringComparer.Ordinal)
    {
        "133", "149", "153", "162", "173", "174", "177", "180", "181", "189", "190", "191", "193", "199",
    };

    private static readonly Dictionary<string, string> ChinaAreas = new(StringComparer.Ordinal)
    {
        ["010"] = "北京", ["021"] = "上海", ["020"] = "广东广州", ["022"] = "天津", ["023"] = "重庆",
        ["024"] = "辽宁沈阳", ["025"] = "江苏南京", ["027"] = "湖北武汉", ["028"] = "四川成都", ["029"] = "陕西西安",
        ["0571"] = "浙江杭州", ["0755"] = "广东深圳", ["0532"] = "山东青岛", ["0592"] = "福建厦门",
        ["0512"] = "江苏苏州", ["0731"] = "湖南长沙", ["0371"] = "河南郑州", ["0531"] = "山东济南",
        ["0574"] = "浙江宁波", ["0591"] = "福建福州", ["0551"] = "安徽合肥", ["0791"] = "江西南昌",
        ["0871"] = "云南昆明", ["0851"] = "贵州贵阳", ["0771"] = "广西南宁", ["0891"] = "西藏拉萨",
        ["0898"] = "海南", ["0451"] = "黑龙江哈尔滨", ["0431"] = "吉林长春", ["0311"] = "河北石家庄",
        ["0351"] = "山西太原", ["0471"] = "内蒙古呼和浩特", ["0931"] = "甘肃兰州", ["0951"] = "宁夏银川",
        ["0971"] = "青海西宁", ["0991"] = "新疆乌鲁木齐",
    };

    public static PhoneMetadata Parse(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) throw new InvalidOperationException("手机号或电话号码不能为空");
        var normalized = Regex.Replace(input.Trim(), @"[\s()\-. ]", "");
        if (normalized.StartsWith("00", StringComparison.Ordinal)) normalized = "+" + normalized[2..];
        if (!normalized.StartsWith('+'))
        {
            normalized = normalized.TrimStart('0');
            normalized = "+86" + normalized;
        }
        if (normalized.Count(character => character == '+') != 1 || normalized[0] != '+' || !normalized[1..].All(char.IsAsciiDigit))
            throw new InvalidOperationException("号码格式无效，请使用 +国家代码号码，例如 +8618811112222");
        var digits = normalized[1..];
        var countryCode = FindCountryCode(digits);
        var national = digits[countryCode.ToString(CultureInfo.InvariantCulture).Length..];
        if (national.Length is < 4 or > 14 || digits.Length > 15)
            throw new InvalidOperationException("号码长度不符合 E.164（连国家码最多 15 位）");
        var possible = digits.Length is >= 7 and <= 15;
        Countries.TryGetValue(countryCode, out var country);
        country ??= new Country("", "国家码 +" + countryCode, "未知");
        return countryCode switch
        {
            86 => ParseChina(countryCode, national, country, possible),
            1 => ParseNanp(countryCode, national, country, possible),
            44 => ParseUnitedKingdom(countryCode, national, country, possible),
            _ => ParseGeneric(countryCode, national, country, possible),
        };
    }

    private static PhoneMetadata ParseChina(int countryCode, string national, Country country, bool possible)
    {
        var mobile = national.Length == 11 && Regex.IsMatch(national, "^1[3-9]\\d{9}$");
        var tollFree = national.Length == 10 && (national.StartsWith("400", StringComparison.Ordinal) || national.StartsWith("800", StringComparison.Ordinal));
        var area = ChinaAreas.Keys.OrderByDescending(key => key.Length).FirstOrDefault(key => ("0" + national).StartsWith(key, StringComparison.Ordinal));
        var fixedLine = area is not null && national.Length is >= 9 and <= 11;
        var valid = mobile || tollFree || fixedLine;
        var type = mobile ? "手机号码" : fixedLine ? "固定电话" : tollFree ? " toll-free/企业服务热线" : "其他类型";
        var prefix = national.Length >= 3 ? national[..3] : "";
        var carrier = "未知";
        if (ChinaMobile.Contains(prefix)) carrier = "中国移动";
        else if (ChinaUnicom.Contains(prefix)) carrier = "中国联通";
        else if (ChinaTelecom.Contains(prefix)) carrier = "中国电信";
        else if (prefix == "192") carrier = "中国广电";
        else if (prefix is "165" or "170") carrier = "移动转售/虚拟运营商（需实时数据确认）";
        var location = mobile ? "中国（手机号码归属地需更完整号段库确认）" : area is not null ? ChinaAreas[area] : "中国";
        var international = mobile
            ? $"+86 {national[..3]} {national.Substring(3, 4)} {national[7..]}"
            : "+86 " + string.Join(' ', Group(national, 3));
        var dialing = fixedLine ? "0" + national : national;
        var detail = "离线号段规则可识别中国大陆运营商；携号转网、实时归属地与当前使用状态需运营商数据确认";
        return new PhoneMetadata(location, country.Region, country.Timezone, carrier, valid, possible,
            international, dialing, national, "+86" + national, "86", type, detail);
    }

    private static PhoneMetadata ParseNanp(int countryCode, string national, Country country, bool possible)
    {
        var valid = national.Length == 10 && national[0] is >= '2' and <= '9' && national[3] is >= '2' and <= '9';
        if (!valid && national.Length != 10) possible = false;
        var area = national.Length >= 3 ? national[..3] : "";
        var canadianAreas = new HashSet<string> { "204", "226", "236", "249", "250", "289", "306", "343", "365", "403", "416", "418", "431", "437", "438", "450", "506", "514", "519", "548", "579", "581", "587", "604", "613", "639", "647", "705", "709", "778", "780", "782", "807", "819", "825", "867", "873", "902", "905" };
        var isCanada = canadianAreas.Contains(area);
        var region = isCanada ? "CA" : "US";
        var timezone = area is "604" or "250" or "778" or "236" ? "America/Vancouver" : isCanada ? "America/Toronto" : "America/New_York（按区号仅能作近似判断）";
        var international = valid ? $"+1 {area}-{national.Substring(3, 3)}-{national[6..]}" : "+1 " + national;
        return new PhoneMetadata(isCanada ? "加拿大（按区号判断）" : "美国/北美编号计划地区（按区号判断）", region, timezone,
            "未知（NANP 手机与固话共用号段）", valid, possible, international, valid ? $"({area}) {national.Substring(3, 3)}-{national[6..]}" : national,
            national, "+1" + national, "1", "固定电话或手机号码", "NANP 国家与运营商需更完整区号及携号转网数据确认");
    }

    private static PhoneMetadata ParseUnitedKingdom(int countryCode, string national, Country country, bool possible)
    {
        var mobile = national.Length == 10 && national.StartsWith('7');
        var valid = (national.Length is 9 or 10) && national.All(char.IsAsciiDigit);
        var international = national.Length > 4 ? $"+44 {national[..4]} {national[4..]}" : "+44 " + national;
        return new PhoneMetadata("英国", "GB", "Europe/London（夏令时由系统时区规则决定）", "未知（未内置英国运营商分配表）",
            valid, possible, international, "0" + national, national, "+44" + national, "44", mobile ? "手机号码" : "固定电话或其他类型",
            "英国号码类型按号段前缀判断，运营商需实时数据确认");
    }

    private static PhoneMetadata ParseGeneric(int countryCode, string national, Country country, bool possible)
    {
        var valid = possible && national.Length is >= 6 and <= 12;
        var international = "+" + countryCode.ToString(CultureInfo.InvariantCulture) + " " + string.Join(' ', Group(national, 3));
        return new PhoneMetadata(country.Name, Intelligence(country.Region), country.Timezone, "未知（该地区未内置运营商号段）",
            valid, possible, international, national, national,
            "+" + countryCode.ToString(CultureInfo.InvariantCulture) + national,
            countryCode.ToString(CultureInfo.InvariantCulture), "其他类型/需地区规则进一步确认",
            "已按 E.164 和已分配国家码验证；具体城市、号码类型与运营商需对应地区的完整离线元数据");
    }

    private static string Intelligence(string region) => string.IsNullOrWhiteSpace(region) ? "未知" : region;

    private static int FindCountryCode(string digits)
    {
        for (var length = 3; length >= 1; length--)
        {
            if (digits.Length < length) continue;
            var code = int.Parse(digits[..length], CultureInfo.InvariantCulture);
            if (AssignedCountryCodes.Contains(code)) return code;
        }
        throw new InvalidOperationException("号码包含未分配或不受支持的 E.164 国家代码");
    }

    private static IEnumerable<string> Group(string value, int size)
    {
        for (var offset = 0; offset < value.Length; offset += size)
            yield return value.Substring(offset, Math.Min(size, value.Length - offset));
    }
}

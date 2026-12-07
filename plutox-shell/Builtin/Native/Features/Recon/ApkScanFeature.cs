using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>
/// APK 静态分析（ApkAnalyser / apkinfo / APKDeepLens / AppInfoScanner 的进程内合并实现）。
/// 解析 AndroidManifest（AXML 与明文 XML）、DEX 字符串、签名、壳特征，输出信息收集与安全审计结果。
/// 全程不调用 Python / Java / adb，也不接触真机。
/// </summary>
public sealed class ApkScanFeature : INativeFeature
{
    public string Id => "apkscan";

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private static readonly Regex UrlPattern = new(@"https?://[^\s""'<>\\)]{4,300}",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex IpPattern = new(
        @"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex EmailPattern = new(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex PhonePattern = new(@"(?<!\d)1[3-9]\d{9}(?!\d)",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex IdCardPattern = new(
        @"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex BankCardPattern = new(@"(?<!\d)\d{16,19}(?!\d)",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex JwtPattern = new(
        @"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex DbUrlPattern = new(
        @"(?:jdbc:[a-z0-9]+|mysql|redis|mongodb(?:\+srv)?|postgresql|oracle)://[^\s""'<>]{4,512}",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex DbUserPattern = new(
        @"(?i)(?:spring\.datasource\.username|db\.username|jdbc\.username|database\.user(?:name)?)\s*[:=]\s*[""']?([A-Za-z0-9_\-.]{2,64})",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex DbPasswordPattern = new(
        @"(?i)(?:spring\.datasource\.password|db\.password|jdbc\.password|database\.password)\s*[:=]\s*[""']?([^\s""'<>]{4,128})",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex PrivateKeyPattern = new(
        @"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----(?:[\s\S]{1,8000}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)?",
        RegexOptions.Compiled, RegexTimeout);
    private static readonly Regex GenericSecretPattern = new(
        @"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|app[_-]?secret)\s*[:=]\s*[""']([A-Za-z0-9_\-./+=]{6,64})[""']",
        RegexOptions.Compiled, RegexTimeout);

    private static readonly (string Label, string Category, Regex Pattern, bool HighRisk)[] Credentials =
    [
        ("阿里云 AccessKeyId", "AccessKey", new Regex(@"\bLTAI[0-9A-Za-z]{12,20}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("腾讯云 SecretId", "AccessKey", new Regex(@"\bAKID[0-9A-Za-z]{13,40}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("AWS AccessKey", "AccessKey", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("Google API Key", "AccessKey", new Regex(@"\bAIza[0-9A-Za-z_\-]{35}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("GitHub Token", "Secret", new Regex(@"\bgh[pousr]_[A-Za-z0-9]{36,}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("GitLab Token", "Secret", new Regex(@"\bglpat-[A-Za-z0-9_\-]{20,}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("Slack Token", "Secret", new Regex(@"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("Stripe Key", "Secret", new Regex(@"\bsk_live_[0-9A-Za-z]{20,}\b", RegexOptions.Compiled, RegexTimeout), true),
        ("私钥", "私钥", PrivateKeyPattern, true),
        ("JWT", "JWT", JwtPattern, false),
        ("数据库连接", "数据库连接", DbUrlPattern, false),
        ("数据库用户名", "数据库连接", DbUserPattern, false),
        ("数据库口令", "数据库连接", DbPasswordPattern, true),
        ("通用口令/密钥", "敏感配置", GenericSecretPattern, true),
    ];

    private static readonly (string Title, string Severity, string Owasp, string[] Markers)[] AuditRules =
    [
        ("WebView JavaScript 接口暴露", "HIGH", "M4", ["addJavascriptInterface"]),
        ("WebView 允许访问本地文件", "HIGH", "M4",
            ["setAllowFileAccess(true)", "setAllowUniversalAccessFromFileURLs(true)", "setAllowFileAccessFromFileURLs(true)"]),
        ("SSL 证书校验被禁用", "HIGH", "M5",
            ["TrustAllCerts", "ALLOW_ALL_HOSTNAME_VERIFIER", "setHostnameVerifier", "checkServerTrusted"]),
        ("动态代码加载", "HIGH", "M7", ["DexClassLoader", "PathClassLoader("]),
        ("命令执行 API", "HIGH", "M4", ["Runtime.getRuntime().exec", "ProcessBuilder"]),
        ("弱加密算法或 ECB 模式", "MEDIUM", "M10", ["AES/ECB", "DES/", "ECB/", "MD5", "SHA1"]),
        ("不安全随机数", "LOW", "M10", ["java.util.Random"]),
        ("敏感数据写入外部存储", "MEDIUM", "M9",
            ["getExternalStorageDirectory", "getExternalStoragePublicDirectory"]),
        ("World 可读/可写存储模式", "HIGH", "M9", ["MODE_WORLD_READABLE", "MODE_WORLD_WRITABLE"]),
        ("日志输出可能泄露数据", "LOW", "M6", ["System.out.println", "printStackTrace"]),
        ("粘性广播", "MEDIUM", "M4", ["sendStickyBroadcast"]),
        ("SQLite 明文数据库", "MEDIUM", "M9", ["SQLiteDatabase.openOrCreateDatabase", "rawQuery"]),
        ("Zip 路径穿越风险", "MEDIUM", "M4", ["ZipEntry", "getNextEntry"]),
        ("网络安全配置允许明文", "MEDIUM", "M5", ["cleartextTrafficPermitted=\"true\""]),
        ("WebView 忽略 SSL 错误", "HIGH", "M5", ["onReceivedSslError"]),
        ("动态注册广播接收器", "MEDIUM", "M4", ["registerReceiver"]),
        ("剪贴板读写敏感数据", "MEDIUM", "M6", ["setPrimaryClip", "getPrimaryClip"]),
        ("设备标识采集", "MEDIUM", "M6", ["getDeviceId", "getImei", "getSubscriberId"]),
        ("WebView 启用 JavaScript", "LOW", "M4", ["setJavaScriptEnabled(true)"]),
    ];

    private static readonly (string Name, string[] Markers)[] Sdks =
    [
        ("微信开放 SDK", ["com.tencent.mm.opensdk"]),
        ("支付宝 SDK", ["com.alipay.sdk", "com.alipay.android.app"]),
        ("友盟统计", ["com.umeng"]),
        ("极光推送", ["cn.jpush", "cn.jiguang"]),
        ("个推推送", ["com.igexin"]),
        ("小米推送", ["com.xiaomi.mipush", "com.xiaomi.push"]),
        ("华为 HMS", ["com.huawei.hms", "com.huawei.android.hms"]),
        ("Firebase", ["com.google.firebase"]),
        ("Google Play Services", ["com.google.android.gms"]),
        ("Facebook SDK", ["com.facebook.login", "com.facebook.share", "com.facebook.appevents"]),
        ("高德地图", ["com.amap.api"]),
        ("百度地图", ["com.baidu.mapapi", "com.baidu.location"]),
        ("腾讯地图", ["com.tencent.map", "com.tencent.mapsdk"]),
        ("TalkingData", ["com.tendcloud"]),
        ("GrowingIO", ["com.growingio"]),
        ("神策数据", ["com.sensorsdata.analytics"]),
        ("Bugly", ["com.tencent.bugly"]),
        ("腾讯 X5 内核", ["com.tencent.smtt"]),
        ("OkHttp", ["okhttp3.OkHttpClient", "com.squareup.okhttp3"]),
        ("Retrofit", ["retrofit2.Retrofit"]),
        ("Glide", ["com.bumptech.glide"]),
        ("Picasso", ["com.squareup.picasso"]),
        ("穿山甲广告", ["com.bytedance.sdk.openadsdk"]),
        ("快手广告", ["com.kwad"]),
        ("腾讯优量汇", ["com.qq.e.ads", "com.qq.e.comm"]),
        ("Flutter", ["io.flutter.embedding"]),
        ("React Native", ["com.facebook.react"]),
        ("Cordova", ["org.apache.cordova"]),
        ("Capacitor", ["com.getcapacitor"]),
        ("Unity", ["com.unity3d.player"]),
    ];

    private static readonly (string Name, string[] Markers)[] Packers =
    [
        ("360 加固", ["libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so"]),
        ("腾讯乐固", ["libshella", "libshellx", "libshell.so"]),
        ("梆梆加固", ["libsecexe.so", "libsecmain.so", "libdexhelper.so"]),
        ("爱加密", ["libexec.so", "libexecmain.so", "ijiami"]),
        ("阿里加固", ["libmobisec.so", "aliprotect"]),
        ("百度加固", ["libbaiduprotect.so", "baiduprotect"]),
        ("网易易盾", ["libnesec.so", "libyidun"]),
        ("顶象", ["libdxs.so", "libdxprotect"]),
        ("娜迦", ["libchaosvmp.so", "libddog.so"]),
        ("几维", ["libkwscmm.so", "libkwscr.so"]),
    ];

    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".xml", ".json", ".txt", ".properties", ".js", ".html", ".htm", ".yml", ".yaml",
        ".config", ".ini", ".conf", ".md", ".csv", ".sql",
    };

    private static readonly string[] DangerousPermissions =
    [
        "READ_CONTACTS", "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "CAMERA", "RECORD_AUDIO",
        "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_EXTERNAL_STORAGE",
        "MANAGE_EXTERNAL_STORAGE", "READ_PHONE_STATE",
    ];

    private sealed class ManifestInfo
    {
        public string Package = "";
        public string VersionName = "";
        public int? VersionCode;
        public int? MinSdk;
        public int? TargetSdk;
        public bool Debuggable;
        public bool AllowBackup;
        public bool Cleartext;
        public bool HasNetworkSecurityConfig;
        public readonly List<string> Permissions = [];
        public readonly List<ComponentInfo> Components = [];
    }

    private sealed class ComponentInfo
    {
        public string Type = "";
        public string Name = "";
        public bool Exported;
        public bool ExportExplicit;
        public bool HasIntentFilter;
    }

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var target = request.Target.Trim();
        if (target.Length == 0) throw new InvalidOperationException("请填写 APK 文件或 Smali 目录路径");
        var input = request.Option("input", "auto").Trim().ToLowerInvariant();
        if (input is not ("auto" or "apk" or "smali"))
            throw new InvalidOperationException("输入类型仅支持 auto、apk、smali");
        var modules = ParseModules(request.Option("modules", "all"));
        var deep = IsTrue(request.Option("deep", "false"));
        var jadxPath = request.Option("jadx", "").Trim();
        var targets = CollectTargets(target, input);
        if (targets.Count == 0)
            throw new InvalidOperationException(input == "smali"
                ? $"未找到 Smali 文件：{target}"
                : $"未找到 APK 文件：{target}");

        var records = new List<NativeScanRecord>();
        var index = 0;
        foreach (var item in targets.Take(50))
        {
            cancellationToken.ThrowIfCancellationRequested();
            index++;
            context.Progress(index * 100 / Math.Max(1, Math.Min(targets.Count, 50)),
                $"分析 {index}/{Math.Min(targets.Count, 50)}：{Path.GetFileName(item.Path)}");
            try
            {
                if (item.Kind == "smali")
                {
                    ScanSmaliDir(item.Path, modules, records, context);
                }
                else
                {
                    ScanApk(item.Path, modules, records, context);
                    if (deep)
                        await ScanDeepAsync(item.Path, jadxPath, records, context, cancellationToken)
                            .ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error)
            {
                context.Log($"{Path.GetFileName(item.Path)} 分析失败：{error.Message}", "warning");
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        var ordered = records.OrderBy(r => r.Data["target"], StringComparer.Ordinal)
            .ThenBy(r => r.Data["category"], StringComparer.Ordinal)
            .ThenBy(r => r.Title, StringComparer.Ordinal).ToArray();
        var result = new NativeScanResult
        {
            Summary = $"APK 安全分析完成：{targets.Count} 个目标，输出记录 {ordered.Length} 条",
        };
        result.Records.AddRange(ordered);
        if (request.SaveResults)
        {
            var csv = await NativeOutput.WriteCsvAsync(request, context, "apkscan",
                ["目标", "类别", "严重级别", "OWASP", "结果", "标题", "证据"],
                ordered.Select(r => (IEnumerable<object?>)[r.Data["target"], r.Data["category"], r.Data["severity"],
                    r.Data["owasp"], r.Data["result"], r.Title, r.Detail]),
                cancellationToken).ConfigureAwait(false);
            if (csv.Length > 0) result.Files.Add(csv);
            var html = await NativeOutput.WriteTextAsync(request, context, "apkscan", ".html",
                BuildHtml(ordered), cancellationToken).ConfigureAwait(false);
            if (html.Length > 0) result.Files.Add(html);
        }
        context.Progress(100, result.Summary);
        return result;
    }

    private static IReadOnlyList<string> ParseModules(string text)
    {
        var names = text.Trim().TrimStart('[').TrimEnd(']').Replace("\"", "")
            .Split([',', '，', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(x => x.ToLowerInvariant()).Distinct().ToArray();
        if (names.Length == 0 || names.Contains("all")) return ["info", "secrets", "audit"];
        var known = new[] { "info", "secrets", "audit" };
        var unknown = names.Where(x => !known.Contains(x)).ToArray();
        if (unknown.Length > 0) throw new InvalidOperationException($"未知 APK 检测项：{string.Join("、", unknown)}");
        return names;
    }

    private sealed record ScanTarget(string Kind, string Path);

    private static List<ScanTarget> CollectTargets(string target, string input)
    {
        if (input == "smali")
        {
            var dir = Directory.Exists(target)
                ? target
                : Path.GetDirectoryName(Path.GetFullPath(target)) ?? "";
            return dir.Length > 0 && LooksLikeSmaliDir(dir)
                ? [new ScanTarget("smali", Path.GetFullPath(dir))]
                : [];
        }
        if (input == "apk")
            return CollectApks(target).Select(path => new ScanTarget("apk", path)).ToList();

        if (File.Exists(target))
        {
            var full = Path.GetFullPath(target);
            if (full.EndsWith(".apk", StringComparison.OrdinalIgnoreCase)) return [new ScanTarget("apk", full)];
            var dir = Path.GetDirectoryName(full) ?? "";
            return LooksLikeSmaliDir(dir) ? [new ScanTarget("smali", dir)] : [];
        }
        if (Directory.Exists(target))
        {
            if (LooksLikeSmaliDir(target)) return [new ScanTarget("smali", Path.GetFullPath(target))];
            var apks = CollectApks(target);
            return apks.Count > 0
                ? apks.Select(path => new ScanTarget("apk", path)).ToList()
                : [new ScanTarget("smali", Path.GetFullPath(target))];
        }
        return CollectApks(target).Select(path => new ScanTarget("apk", path)).ToList();
    }

    private static bool LooksLikeSmaliDir(string dir)
    {
        if (dir.Length == 0 || !Directory.Exists(dir)) return false;
        if (File.Exists(Path.Combine(dir, "apktool.yml"))) return true;
        return Directory.EnumerateFiles(dir, "*.smali", SearchOption.AllDirectories).Any();
    }

    private static List<string> CollectApks(string target)
    {
        var list = new List<string>();
        if (File.Exists(target)) return [Path.GetFullPath(target)];
        if (Directory.Exists(target))
        {
            list.AddRange(Directory.EnumerateFiles(target, "*.apk", SearchOption.TopDirectoryOnly));
            if (list.Count == 0)
                list.AddRange(Directory.EnumerateFiles(target, "*.apk", SearchOption.AllDirectories));
            return list.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }
        var dir = Path.GetDirectoryName(target);
        var pattern = Path.GetFileName(target);
        if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) && pattern.Contains('*'))
            list.AddRange(Directory.EnumerateFiles(dir, pattern));
        return list.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ScanApk(string apk, IReadOnlyList<string> modules, List<NativeScanRecord> records,
        NativeExecutionContext context)
    {
        using var stream = File.OpenRead(apk);
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        var manifestEntry = zip.Entries.FirstOrDefault(e =>
            e.FullName.Equals("AndroidManifest.xml", StringComparison.OrdinalIgnoreCase));
        var manifest = manifestEntry is null ? null : ReadEntry(manifestEntry) is { } bytes ? ParseManifest(bytes) : null;

        var strings = new HashSet<string>(StringComparer.Ordinal);
        var textParts = new List<string>();
        foreach (var entry in zip.Entries)
        {
            if (entry.FullName.EndsWith(".dex", StringComparison.OrdinalIgnoreCase))
            {
                if (entry.Length > 64L * 1024 * 1024) continue;
                ExtractDexStrings(ReadEntry(entry), strings);
                continue;
            }
            var ext = Path.GetExtension(entry.FullName);
            if (!TextExtensions.Contains(ext) || entry.Length is 0 or > 2L * 1024 * 1024) continue;
            var text = Encoding.UTF8.GetString(ReadEntry(entry));
            textParts.Add(text);
            if (textParts.Sum(p => p.Length) > 16 * 1024 * 1024) break;
        }

        var packer = DetectPacker(zip);
        if (modules.Contains("info"))
        {
            AddManifestRecords(apk, manifest, records);
            AddSignatureRecord(apk, zip, records);
            if (packer.Length > 0)
                records.Add(Record(apk, "APK 信息", "加固特征", "INFO", "-", "warning", $"检测到 {packer}", true));
            AddSdkRecords(apk, string.Join("\n", strings) + "\n" + string.Join("\n", textParts), records);
        }
        if (modules.Contains("secrets")) AddSecretRecords(apk, strings, textParts, records);
        if (modules.Contains("audit")) AddAuditRecords(apk, manifest, strings, textParts, records);
        context.Log($"APK 已分析：{Path.GetFileName(apk)}（字符串 {strings.Count} 条）", "info");
    }

    /// <summary>脱壳后的 Smali 目录：从 apktool 产物中提取字符串并执行同一套审计规则。</summary>
    private static void ScanSmaliDir(string dir, IReadOnlyList<string> modules, List<NativeScanRecord> records,
        NativeExecutionContext context)
    {
        var manifestPath = Path.Combine(dir, "AndroidManifest.xml");
        var manifest = File.Exists(manifestPath) ? ParseManifest(File.ReadAllBytes(manifestPath)) : null;
        var strings = new HashSet<string>(StringComparer.Ordinal);
        var textParts = new List<string>();
        var total = 0;
        foreach (var file in Directory.EnumerateFiles(dir, "*.smali", SearchOption.AllDirectories))
        {
            if (new FileInfo(file).Length > 2L * 1024 * 1024) continue;
            var text = File.ReadAllText(file);
            textParts.Add(text);
            total += text.Length;
            foreach (Match match in Regex.Matches(text, @"const-string(?:/jumbo)?\s+v\d+,\s*""((?:[^""\\]|\\.)*)"""))
                strings.Add(Regex.Unescape(match.Groups[1].Value));
            if (total > 64 * 1024 * 1024) break;
        }

        if (modules.Contains("info"))
        {
            records.Add(Record(dir, "APK 信息", "输入类型", "INFO", "-", "info", "Smali 目录（脱壳产物）", false));
            AddManifestRecords(dir, manifest, records);
            AddSdkRecords(dir, string.Join("\n", strings) + "\n" + string.Join("\n", textParts), records);
        }
        if (modules.Contains("secrets")) AddSecretRecords(dir, strings, textParts, records);
        if (modules.Contains("audit")) AddAuditRecords(dir, manifest, strings, textParts, records);
        context.Log($"Smali 目录已分析：{dir}（字符串 {strings.Count} 条）", "info");
    }

    private static byte[] ReadEntry(ZipArchiveEntry entry)
    {
        using var input = entry.Open();
        using var memory = new MemoryStream();
        input.CopyTo(memory);
        return memory.ToArray();
    }

    private static void AddManifestRecords(string apk, ManifestInfo? manifest, List<NativeScanRecord> records)
    {
        if (manifest is null)
        {
            records.Add(Record(apk, "APK 信息", "Manifest 解析失败", "INFO", "-", "info",
                "无法解析 AndroidManifest.xml（可能被加固或格式异常）", false));
            return;
        }
        var info = $"包名 {manifest.Package}；版本 {manifest.VersionName} ({manifest.VersionCode?.ToString() ?? "-"})；" +
                   $"minSdk {manifest.MinSdk?.ToString() ?? "-"}；targetSdk {manifest.TargetSdk?.ToString() ?? "-"}；" +
                   $"权限 {manifest.Permissions.Count} 项；组件 {manifest.Components.Count} 个";
        records.Add(Record(apk, "APK 信息", "基本信息", "INFO", "-", "info", info, false));

        var dangerous = manifest.Permissions
            .Where(p => DangerousPermissions.Any(d => p.Contains(d, StringComparison.OrdinalIgnoreCase))).ToArray();
        if (manifest.Permissions.Count > 0)
        {
            var detail = ListDetail(manifest.Permissions);
            if (dangerous.Length > 0) detail += $"\n敏感权限 {dangerous.Length} 项";
            records.Add(Record(apk, "APK 信息", "权限清单", "INFO", "-", "info", detail, false));
        }
        foreach (var component in manifest.Components.Where(c => c.Exported).Take(20))
            records.Add(Record(apk, "APK 审计", "导出组件", "HIGH", "M8", "warning",
                $"{component.Type} {component.Name} 显式导出，可被外部应用调用", true));
    }

    private static void AddSignatureRecord(string apk, ZipArchive zip, List<NativeScanRecord> records)
    {
        foreach (var entry in zip.Entries)
        {
            var name = entry.FullName;
            if (!(name.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase) &&
                  (name.EndsWith(".RSA", StringComparison.OrdinalIgnoreCase) ||
                   name.EndsWith(".DSA", StringComparison.OrdinalIgnoreCase) ||
                   name.EndsWith(".EC", StringComparison.OrdinalIgnoreCase)))) continue;
            try
            {
                var collection = new X509Certificate2Collection();
                collection.Import(ReadEntry(entry));
                var cert = collection.Cast<X509Certificate2>().FirstOrDefault();
                if (cert is null) continue;
                records.Add(Record(apk, "APK 信息", "签名证书", "INFO", "-", "info",
                    $"Subject={cert.Subject}；Issuer={cert.Issuer}；NotAfter={cert.NotAfter:yyyy-MM-dd}；" +
                    $"SHA1={cert.Thumbprint}", false));
                return;
            }
            catch
            {
                // 证书解析失败不影响其它结果
            }
        }
    }

    private static void AddSdkRecords(string target, string haystack, List<NativeScanRecord> records)
    {
        if (haystack.Length == 0) return;
        foreach (var (name, markers) in Sdks)
        {
            var hit = markers.FirstOrDefault(m => haystack.Contains(m, StringComparison.OrdinalIgnoreCase));
            if (hit is null) continue;
            records.Add(Record(target, "第三方 SDK", name, "INFO", "-", "info",
                $"SDK 特征：{hit}", false));
        }
    }

    private static IEnumerable<string> BuildHtml(IReadOnlyList<NativeScanRecord> records)
    {
        var html = new StringBuilder(4096);
        html.Append("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
            .Append("<title>APK 安全分析报告</title><style>")
            .Append("body{font-family:Segoe UI,Microsoft YaHei,sans-serif;margin:24px;color:#222;background:#fafafa}")
            .Append("h1{font-size:20px}table{border-collapse:collapse;width:100%;background:#fff}")
            .Append("th,td{border:1px solid #ddd;padding:6px 8px;font-size:12px;vertical-align:top;word-break:break-all}")
            .Append("th{background:#263238;color:#fff;text-align:left}tr:nth-child(even){background:#f5f5f5}")
            .Append(".HIGH{color:#c62828;font-weight:600}.MEDIUM{color:#ef6c00}.LOW{color:#1565c0}")
            .Append("</style></head><body>")
            .Append($"<h1>APK 安全分析报告</h1><p>生成时间：{DateTime.Now:yyyy-MM-dd HH:mm:ss}；共 {records.Count} 条记录</p>")
            .Append("<table><thead><tr><th>目标</th><th>类别</th><th>级别</th><th>OWASP</th><th>标题</th><th>证据</th></tr></thead><tbody>");
        foreach (var record in records)
        {
            html.Append("<tr><td>").Append(EscapeHtml(record.Data["target"]))
                .Append("</td><td>").Append(EscapeHtml(record.Data["category"]))
                .Append("</td><td class=\"").Append(EscapeHtml(record.Data["severity"]))
                .Append("\">").Append(EscapeHtml(record.Data["severity"]))
                .Append("</td><td>").Append(EscapeHtml(record.Data["owasp"]))
                .Append("</td><td>").Append(EscapeHtml(record.Title))
                .Append("</td><td>").Append(EscapeHtml(record.Detail))
                .Append("</td></tr>");
        }
        html.Append("</tbody></table></body></html>");
        return [html.ToString()];
    }

    private static string EscapeHtml(string value) => value
        .Replace("&", "&amp;", StringComparison.Ordinal)
        .Replace("<", "&lt;", StringComparison.Ordinal)
        .Replace(">", "&gt;", StringComparison.Ordinal)
        .Replace("\"", "&quot;", StringComparison.Ordinal);

    private static string DetectPacker(ZipArchive zip)
    {
        var names = zip.Entries.Select(e => e.FullName.ToLowerInvariant()).ToArray();
        foreach (var (name, markers) in Packers)
        {
            if (markers.Any(m => names.Any(n => n.Contains(m, StringComparison.Ordinal))))
                return name;
        }
        return "";
    }

    private static void AddSecretRecords(string apk, HashSet<string> strings, List<string> textParts,
        List<NativeScanRecord> records)
    {
        var sources = new List<string>(textParts) { string.Join("\n", strings) };
        AddSecretFindings(apk, "敏感信息", "", CollectSecrets(sources), records);
    }

    internal static Dictionary<string, SortedSet<string>> CollectSecrets(IEnumerable<string> sources)
    {
        var list = sources as IReadOnlyList<string> ?? sources.ToList();
        var found = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        void Collect(string label, Regex pattern, Func<string, bool> keep, int cap)
        {
            if (!found.TryGetValue(label, out var set))
            {
                set = new SortedSet<string>(StringComparer.Ordinal);
                found[label] = set;
            }
            foreach (var source in list)
            {
                if (set.Count >= cap) break;
                foreach (Match match in pattern.Matches(source))
                {
                    if (set.Count >= cap) break;
                    var value = match.Value.Trim();
                    if (value.Length >= 4 && IsClean(value) && keep(value)) set.Add(value);
                }
            }
        }

        Collect("URL", UrlPattern, _ => true, 50);
        Collect("IP", IpPattern, v => v != "0.0.0.0", 50);
        Collect("邮箱", EmailPattern, _ => true, 50);
        Collect("手机号", PhonePattern, _ => true, 50);
        Collect("身份证", IdCardPattern, _ => true, 30);
        Collect("银行卡", BankCardPattern, _ => true, 30);
        foreach (var (label, category, pattern, _) in Credentials)
            Collect($"{category}：{label}", pattern, _ => true, 30);
        return found;
    }

    private static void AddSecretFindings(string apk, string category, string titlePrefix,
        Dictionary<string, SortedSet<string>> found, List<NativeScanRecord> records)
    {
        foreach (var pair in found.Where(p => p.Value.Count > 0))
        {
            var highRisk = Credentials.Any(c =>
                pair.Key.EndsWith(c.Label, StringComparison.OrdinalIgnoreCase) && c.HighRisk);
            // 私钥与数据库连接保留完整内容，其他类型最多 200 字符。
            var maxLength = pair.Key.Contains("私钥", StringComparison.Ordinal) ? 8192
                : pair.Key.Contains("数据库", StringComparison.Ordinal) ? 1024 : 200;
            records.Add(Record(apk, category, titlePrefix + pair.Key, highRisk ? "HIGH" : "INFO",
                highRisk ? "M1" : "-", highRisk ? "warning" : "info",
                ListDetail(pair.Value, maxLength), highRisk));
        }
    }

    /// <summary>JADX 深度反编译：调用内置 jadx，扫描还原出的 Java 源码。</summary>
    private static async Task ScanDeepAsync(string apk, string jadxOverride, List<NativeScanRecord> records,
        NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var jadx = ResolveJadx(jadxOverride);
        if (jadx is null)
        {
            records.Add(Record(apk, "深度反编译", "深度模式跳过", "INFO", "-", "info",
                "未找到 JADX（内置 Tools\\jadx\\bin\\jadx.bat 或 --jadx 指定路径）", false));
            return;
        }
        var java = ResolveJava();
        if (java is null)
        {
            records.Add(Record(apk, "深度反编译", "深度模式跳过", "INFO", "-", "info",
                "未找到 Java（JADX 需要 Java 11+，请安装 JRE 或设置 JAVA_HOME）", false));
            return;
        }

        var temp = Path.Combine(Path.GetTempPath(), "plutox_apk_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        var started = DateTime.UtcNow;
        try
        {
            context.Log($"JADX 反编译：{Path.GetFileName(apk)}", "info");
            var home = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(jadx)!, ".."));
            var lib = Path.Combine(home, "lib");
            var info = new ProcessStartInfo
            {
                FileName = java,
                Arguments = $"-Xmx2g -cp \"{lib}\\*\" jadx.cli.JadxCLI -d \"{temp}\" --no-res --no-imports \"{apk}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(info);
            if (process is null)
            {
                records.Add(Record(apk, "深度反编译", "反编译失败", "INFO", "-", "info",
                    "无法启动 JADX 进程", false));
                return;
            }
            var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(true); } catch { /* 忽略终止失败 */ }
                cancellationToken.ThrowIfCancellationRequested();
                records.Add(Record(apk, "深度反编译", "反编译超时", "INFO", "-", "info",
                    "JADX 超过 5 分钟未完成，已终止", false));
                return;
            }

            var output = (await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false));
            // JADX 对个别类反编译失败时仍会输出 ExitCode≠0，但只要 sources 有产物就继续扫描。
            var sourcesDir = Path.Combine(temp, "sources");
            if (!Directory.Exists(sourcesDir))
            {
                records.Add(Record(apk, "深度反编译", "反编译失败", "INFO", "-", "info",
                    $"JADX 退出码 {process.ExitCode}，未生成 sources；{Clip(output, 300)}", false));
                return;
            }

            var text = new StringBuilder();
            var files = 0;
            foreach (var file in Directory.EnumerateFiles(sourcesDir, "*.java", SearchOption.AllDirectories))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (new FileInfo(file).Length > 2L * 1024 * 1024) continue;
                text.AppendLine(File.ReadAllText(file));
                files++;
                if (text.Length > 64 * 1024 * 1024) break;
            }
            if (files == 0)
            {
                records.Add(Record(apk, "深度反编译", "反编译无源码", "INFO", "-", "info",
                    $"JADX 未还原出 Java 文件（退出码 {process.ExitCode}）；{Clip(output, 200)}", false));
                return;
            }

            var sourceText = text.ToString();
            AddSecretFindings(apk, "深度反编译", "源码：", CollectSecrets([sourceText]), records);
            foreach (var (title, severity, owasp, markers) in AuditRules)
            {
                var hit = markers.FirstOrDefault(m => sourceText.Contains(m, StringComparison.OrdinalIgnoreCase));
                if (hit is null) continue;
                if (title.StartsWith("Zip", StringComparison.Ordinal) &&
                    !sourceText.Contains("getNextEntry", StringComparison.OrdinalIgnoreCase)) continue;
                records.Add(Record(apk, "深度反编译", "源码：" + title, severity, owasp,
                    severity is "HIGH" or "CRITICAL" ? "warning" : "info", $"特征：{hit}", true));
            }

            records.Add(Record(apk, "深度反编译", "反编译完成", "INFO", "-", "info",
                $"JADX 还原 {files} 个 Java 文件，耗时 {(DateTime.UtcNow - started).TotalSeconds:F1} 秒", false));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            records.Add(Record(apk, "深度反编译", "反编译异常", "INFO", "-", "info", error.Message, false));
        }
        finally
        {
            try { Directory.Delete(temp, true); } catch { /* 临时目录清理失败不影响结果 */ }
        }
    }

    private static string? ResolveJadx(string overridePath)
    {
        if (overridePath.Length > 0) return File.Exists(overridePath) ? overridePath : null;
        var bases = new[]
        {
            AppContext.BaseDirectory,
            Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory,
        };
        foreach (var baseDir in bases.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            foreach (var relative in new[]
                     {
                         Path.Combine("Tools", "jadx", "bin", "jadx.bat"),
                         Path.Combine("tools", "jadx", "bin", "jadx.bat"),
                     })
            {
                var candidate = Path.Combine(baseDir, relative);
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }

    private static string? ResolveJava()
    {
        var home = Environment.GetEnvironmentVariable("JAVA_HOME");
        if (!string.IsNullOrWhiteSpace(home))
        {
            var exe = Path.Combine(home.Trim('"'), "bin", "java.exe");
            if (File.Exists(exe)) return exe;
        }
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "")
                     .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var exe = Path.Combine(dir.Trim('"'), "java.exe");
                if (File.Exists(exe)) return exe;
            }
            catch
            {
                // 非法 PATH 项直接跳过
            }
        }
        return null;
    }

    private static bool IsTrue(string value) =>
        value.Equals("true", StringComparison.OrdinalIgnoreCase) || value == "1" ||
        value.Equals("yes", StringComparison.OrdinalIgnoreCase);

    private static bool IsClean(string value) =>
        !value.Any(c => char.IsControl(c) || c == '\uFFFD');

    private static string ListDetail(IEnumerable<string> values, int maxLength = 200)
    {
        var list = values as IReadOnlyCollection<string> ?? values.ToList();
        var sample = list
            .Select(v => v.Length > maxLength ? v[..maxLength] + "…" : v)
            .Select(v => "· " + v);
        return $"共 {list.Count} 条\n{string.Join("\n", sample)}";
    }

    private static string Clip(string value, int length) =>
        value.Length <= length ? value : value[..length];

    private static void AddAuditRecords(string apk, ManifestInfo? manifest, HashSet<string> strings,
        List<string> textParts, List<NativeScanRecord> records)
    {
        if (manifest is not null)
        {
            if (manifest.Debuggable)
                records.Add(Record(apk, "APK 审计", "应用可调试", "HIGH", "M7", "warning",
                    "android:debuggable=true，可被调试与动态注入", true));
            if (manifest.AllowBackup)
                records.Add(Record(apk, "APK 审计", "允许备份", "MEDIUM", "M8", "warning",
                    "android:allowBackup=true，可被 adb backup 导出应用数据", true));
            if (manifest.Cleartext)
                records.Add(Record(apk, "APK 审计", "允许明文流量", "HIGH", "M5", "warning",
                    "android:usesCleartextTraffic=true，存在明文通信风险", true));
            foreach (var component in manifest.Components)
            {
                if (component.Exported || component.ExportExplicit || !component.HasIntentFilter) continue;
                if ((manifest.TargetSdk ?? 30) >= 31) continue;
                records.Add(Record(apk, "APK 审计", "隐式导出组件", "MEDIUM", "M8", "warning",
                    $"{component.Type} {component.Name} 含 intent-filter 且未显式 exported=false（targetSdk<31）", true));
            }
        }

        var haystack = string.Join("\n", strings) + "\n" + string.Join("\n", textParts);
        foreach (var (title, severity, owasp, markers) in AuditRules)
        {
            var hit = markers.FirstOrDefault(m => haystack.Contains(m, StringComparison.OrdinalIgnoreCase));
            if (hit is null) continue;
            // Zip 穿越需要同时出现 ZipEntry 与解压相关调用，避免仅因类名误报。
            if (title.StartsWith("Zip", StringComparison.Ordinal) &&
                !haystack.Contains("getNextEntry", StringComparison.OrdinalIgnoreCase)) continue;
            records.Add(Record(apk, "APK 审计", title, severity, owasp,
                severity is "HIGH" or "CRITICAL" ? "warning" : "info",
                $"特征：{hit}", true));
        }
    }

    private static NativeScanRecord Record(string apk, string category, string title, string severity, string owasp,
        string status, string detail, bool confirmed) => new()
    {
        Title = title,
        Value = apk,
        Status = status,
        Detail = detail,
        Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["target"] = apk,
            ["category"] = category,
            ["module"] = "apkscan",
            ["severity"] = severity,
            ["owasp"] = owasp,
            ["result"] = confirmed ? "存在" : "信息",
            ["confirmed"] = confirmed ? "True" : "False",
        },
    };

    private static ManifestInfo? ParseManifest(byte[] data)
    {
        if (data.Length == 0) return null;
        try
        {
            if (data[0] == '<' || (data.Length > 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF))
                return ParseXmlManifest(Encoding.UTF8.GetString(data));
            return ParseAxmlManifest(data);
        }
        catch
        {
            return null;
        }
    }

    private static ManifestInfo ParseXmlManifest(string text)
    {
        var doc = XDocument.Parse(text);
        var root = doc.Root ?? throw new InvalidOperationException("空 Manifest");
        var info = new ManifestInfo
        {
            Package = Attr(root, "package"),
            VersionName = Attr(root, "versionName"),
            VersionCode = IntAttr(root, "versionCode"),
        };
        var sdk = root.Elements().FirstOrDefault(e => e.Name.LocalName == "uses-sdk");
        if (sdk is not null)
        {
            info.MinSdk = IntAttr(sdk, "minSdkVersion");
            info.TargetSdk = IntAttr(sdk, "targetSdkVersion");
        }
        foreach (var permission in root.Elements().Where(e => e.Name.LocalName == "uses-permission"))
            info.Permissions.Add(Attr(permission, "name"));
        var application = root.Elements().FirstOrDefault(e => e.Name.LocalName == "application");
        if (application is not null)
        {
            info.Debuggable = BoolAttr(application, "debuggable");
            info.AllowBackup = BoolAttr(application, "allowBackup");
            info.Cleartext = BoolAttr(application, "usesCleartextTraffic");
            info.HasNetworkSecurityConfig = Attr(application, "networkSecurityConfig").Length > 0;
            foreach (var child in application.Elements())
            {
                var type = child.Name.LocalName;
                if (type is not ("activity" or "service" or "receiver" or "provider")) continue;
                var exportedAttr = child.Attributes()
                    .FirstOrDefault(a => a.Name.LocalName.Equals("exported", StringComparison.OrdinalIgnoreCase));
                info.Components.Add(new ComponentInfo
                {
                    Type = type,
                    Name = Attr(child, "name"),
                    Exported = exportedAttr is not null && bool.TryParse(exportedAttr.Value, out var exported) && exported,
                    ExportExplicit = exportedAttr is not null,
                    HasIntentFilter = child.Elements().Any(e => e.Name.LocalName == "intent-filter"),
                });
            }
        }
        return info;
    }

    private static ManifestInfo ParseAxmlManifest(byte[] data)
    {
        var info = new ManifestInfo();
        var strings = new List<string>();
        var stack = new List<(string Name, ComponentInfo? Component)>();
        var pos = 0;
        while (pos + 8 <= data.Length)
        {
            var type = ReadU16(data, pos);
            var headerSize = ReadU16(data, pos + 2);
            var size = (int)ReadU32(data, pos + 4);
            if (size < 8 || pos + size > data.Length) break;
            // 顶层 RES_XML 容器覆盖整个文件，必须只跳过它的头，继续解析子 chunk。
            if (type == 0x0003)
            {
                pos += headerSize;
                continue;
            }
            if (type == 0x0001)
            {
                strings = ReadStringPool(data, pos, headerSize);
            }
            else if (type == 0x0102)
            {
                var nameIndex = (int)ReadU32(data, pos + 20);
                var name = nameIndex >= 0 && nameIndex < strings.Count ? strings[nameIndex] : "";
                var attributeStart = ReadU16(data, pos + 24);
                var attributeSize = ReadU16(data, pos + 26);
                var attributeCount = ReadU16(data, pos + 28);
                var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                // attributeStart 相对 ResXMLTree_attrExt（chunk 头 + line/comment 之后，即 pos+16）。
                for (var i = 0; i < attributeCount; i++)
                {
                    var offset = pos + 16 + attributeStart + i * attributeSize;
                    if (offset + 20 > pos + size) break;
                    var attrNameIndex = (int)ReadU32(data, offset + 4);
                    var rawValue = (int)ReadU32(data, offset + 8);
                    var dataType = data[offset + 15];
                    var typedData = ReadU32(data, offset + 16);
                    var key = attrNameIndex >= 0 && attrNameIndex < strings.Count ? strings[attrNameIndex] : "";
                    string value;
                    if (rawValue >= 0 && rawValue < strings.Count) value = strings[rawValue];
                    else if (dataType == 0x03 && typedData < strings.Count) value = strings[(int)typedData];
                    else if (dataType == 0x12) value = typedData != 0 ? "true" : "false";
                    else value = typedData.ToString();
                    if (key.Length > 0) attributes[key] = value;
                }
                var component = ApplyAxmlElement(info, name, attributes);
                if (name == "intent-filter")
                {
                    for (var i = stack.Count - 1; i >= 0; i--)
                        if (stack[i].Component is not null)
                        {
                            stack[i].Component!.HasIntentFilter = true;
                            break;
                        }
                }
                stack.Add((name, component));
            }
            else if (type == 0x0103 && stack.Count > 0)
            {
                stack.RemoveAt(stack.Count - 1);
            }
            pos += size;
        }
        return info;
    }

    private static ComponentInfo? ApplyAxmlElement(ManifestInfo info, string name,
        IReadOnlyDictionary<string, string> attributes)
    {
        switch (name)
        {
            case "manifest":
                info.Package = Get(attributes, "package");
                info.VersionName = Get(attributes, "versionName");
                info.VersionCode = ParseInt(Get(attributes, "versionCode"));
                break;
            case "uses-sdk":
                info.MinSdk = ParseInt(Get(attributes, "minSdkVersion"));
                info.TargetSdk = ParseInt(Get(attributes, "targetSdkVersion"));
                break;
            case "uses-permission":
                var permission = Get(attributes, "name");
                if (permission.Length > 0) info.Permissions.Add(permission);
                break;
            case "application":
                info.Debuggable = Get(attributes, "debuggable") == "true";
                info.AllowBackup = Get(attributes, "allowBackup") == "true";
                info.Cleartext = Get(attributes, "usesCleartextTraffic") == "true";
                info.HasNetworkSecurityConfig = Get(attributes, "networkSecurityConfig").Length > 0;
                break;
            case "activity" or "service" or "receiver" or "provider":
                var component = new ComponentInfo
                {
                    Type = name,
                    Name = Get(attributes, "name"),
                    ExportExplicit = attributes.ContainsKey("exported"),
                    Exported = Get(attributes, "exported") == "true",
                };
                info.Components.Add(component);
                return component;
        }
        return null;
    }

    private static List<string> ReadStringPool(byte[] data, int pos, int headerSize)
    {
        var result = new List<string>();
        var count = (int)ReadU32(data, pos + 8);
        var flags = (int)ReadU32(data, pos + 16);
        var stringsStart = pos + (int)ReadU32(data, pos + 20);
        var utf8 = (flags & 0x100) != 0;
        var offsetsStart = pos + headerSize;
        for (var i = 0; i < count; i++)
        {
            var offset = offsetsStart + i * 4;
            if (offset + 4 > data.Length) break;
            var p = stringsStart + (int)ReadU32(data, offset);
            if (p < 0 || p >= data.Length)
            {
                result.Add("");
                continue;
            }
            try
            {
                result.Add(utf8 ? ReadUtf8String(data, ref p) : ReadUtf16String(data, ref p));
            }
            catch
            {
                result.Add("");
            }
        }
        return result;
    }

    private static string ReadUtf8String(byte[] data, ref int p)
    {
        // UTF-8 字符串：先 UTF-16 码元长度，再 UTF-8 字节长度，最后是字节内容。
        ReadLength(data, ref p);
        var byteLength = ReadLength(data, ref p);
        if (p + byteLength > data.Length) byteLength = Math.Max(0, data.Length - p);
        return Encoding.UTF8.GetString(data, p, byteLength);
    }

    private static int ReadLength(byte[] data, ref int p)
    {
        if (p >= data.Length) return 0;
        int length = data[p++];
        if ((length & 0x80) != 0 && p < data.Length) length = ((length & 0x7F) << 8) | data[p++];
        return length;
    }

    private static string ReadUtf16String(byte[] data, ref int p)
    {
        var length = ReadU16(data, p);
        p += 2;
        if ((length & 0x8000) != 0)
        {
            length = ((length & 0x7FFF) << 16) | ReadU16(data, p);
            p += 2;
        }
        if (p + length * 2 > data.Length) length = Math.Max(0, (data.Length - p) / 2);
        return Encoding.Unicode.GetString(data, p, length * 2);
    }

    private static void ExtractDexStrings(byte[] dex, HashSet<string> into)
    {
        if (dex.Length < 0x70 || dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x') return;
        var stringIdsSize = ReadU32(dex, 0x38);
        var stringIdsOff = ReadU32(dex, 0x3C);
        if (stringIdsOff + stringIdsSize * 4 > dex.Length) return;
        var count = (int)Math.Min(stringIdsSize, 300000u);
        for (var i = 0; i < count; i++)
        {
            var dataOff = ReadU32(dex, (int)stringIdsOff + i * 4);
            if (dataOff >= dex.Length) continue;
            var p = (int)dataOff;
            ReadUleb128(dex, ref p);
            var start = p;
            while (p < dex.Length && dex[p] != 0) p++;
            if (p <= start) continue;
            var value = Encoding.UTF8.GetString(dex, start, p - start).Replace('\0', ' ');
            if (value.Length >= 4) into.Add(value);
            if (into.Count >= 300000) break;
        }
    }

    private static void ReadUleb128(byte[] data, ref int p)
    {
        var shift = 0;
        while (p < data.Length)
        {
            var b = data[p++];
            if ((b & 0x80) == 0) break;
            shift += 7;
            if (shift > 28) break;
        }
    }

    private static int ReadU16(byte[] data, int offset) =>
        offset + 2 <= data.Length ? data[offset] | (data[offset + 1] << 8) : 0;

    private static uint ReadU32(byte[] data, int offset) =>
        offset + 4 <= data.Length
            ? (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24))
            : 0;

    private static string Attr(XElement element, string name) =>
        element.Attributes()
            .FirstOrDefault(a => a.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value ?? "";

    private static bool BoolAttr(XElement element, string name) =>
        bool.TryParse(Attr(element, name), out var value) && value;

    private static int? IntAttr(XElement element, string name) => ParseInt(Attr(element, name));

    private static int? ParseInt(string value) =>
        int.TryParse(value, out var number) ? number : null;

    private static string Get(IReadOnlyDictionary<string, string> attributes, string key) =>
        attributes.TryGetValue(key, out var value) ? value : "";
}

using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>
/// 微信小程序 wxapkg 解包、AES 解密、API 提取与敏感信息检测（jaysenwxapkg 的进程内实现）。
/// 全程使用 .NET 内置密码学与文件 API，不调用任何外部进程。
/// </summary>
public sealed class WxapkgFeature : INativeFeature
{
    public string Id => "wxapkg";

    /// <summary>加密包文件头标识。</summary>
    private const string EncryptFlag = "V1MMWX";

    /// <summary>加密包头部使用 AES 加密的固定长度。</summary>
    private const int AesHeadLength = 1024;

    /// <summary>明文包固定文件头长度：0xBE + 4 + 4 + 4 + 0xED + 4(文件数)。</summary>
    private const int HeaderLength = 18;

    private static readonly byte[] Salt = Encoding.ASCII.GetBytes("saltiest");
    private static readonly byte[] AesIv = Encoding.ASCII.GetBytes("the iv: 16 bytes");

    private static readonly Regex AppIdPattern = new("wx[a-f0-9]{16}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    /// <summary>默认 API 提取正则，只保留带引号包裹的路径与绝对地址。</summary>
    private static readonly Regex DefaultApiPattern = new(
        """(?:"|')((?:https?:)?//[^"'\s]{4,300}|/[a-zA-Z0-9_\-./]{2,240})(?:"|')""",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(3));

    /// <summary>常见静态资源与页面路径前缀，命中即视为噪声。</summary>
    private static readonly string[] ApiPrefixBlacklist =
    [
        "pages/", "components/", "static/", "uni_modules/", "uview-ui/", "node_modules/",
        "common/", "assets/", "icons/", "images/", "fonts/", "utils/", "mixins/", "store/",
    ];

    /// <summary>常见非接口后缀，命中即视为静态资源。</summary>
    private static readonly string[] ApiSuffixBlacklist =
    [
        ".js", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".wxml", ".wxss", ".json",
        ".mp3", ".mp4", ".ico", ".ttf", ".woff", ".woff2", ".css", ".map", ".html",
    ];

    private static readonly string[] TextExtensions =
        [".js", ".json", ".wxml", ".wxs", ".wxss", ".html", ".xml", ".txt", ".ts", ".vue"];

    private static readonly (string Type, string Pattern)[] SensitivePatterns =
    [
        ("session_key", @"session_?key\s*[:=]\s*['""]([^'""]{8,128})['""]"),
        ("app_secret", @"(?:app_?secret|AppSecret)\s*[:=]\s*['""]([a-f0-9]{32})['""]"),
        ("phone", @"(?<!\d)1[3-9]\d{9}(?!\d)"),
        ("id_card", @"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
        ("email", @"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
        ("ip", @"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"),
        ("plate", @"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼使领][A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳]"),
    ];

    private sealed record Entry(string Name, uint Offset, uint Size);

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var target = request.Target.Trim();
        if (target.Length == 0) throw new InvalidOperationException("请填写 wxapkg 文件或目录路径");

        var packages = CollectPackages(target);
        if (packages.Count == 0) throw new InvalidOperationException($"未找到 wxapkg 文件：{target}");

        var outputRoot = request.Option("out");
        if (outputRoot.Length == 0) outputRoot = Path.Combine(context.OutputDirectory, "wxapkg");
        outputRoot = Path.GetFullPath(outputRoot);
        Directory.CreateDirectory(outputRoot);

        var appIdOverride = request.Option("appid").Trim();
        var online = request.OptionBool("online", true);
        var apiPattern = BuildApiRegex(request.Option("api-regex").Trim());
        var sensitivePatterns = BuildSensitivePatterns(request.Option("sensitive-regex").Trim());

        var records = new List<NativeScanRecord>();
        var apiSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sensitiveHits = new List<(string Type, string Value, string Source)>();
        var extracted = 0;
        var appIdSeen = "";

        for (var index = 0; index < packages.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var packagePath = packages[index];
            var packageName = Path.GetFileNameWithoutExtension(packagePath);
            context.Progress(index * 85 / packages.Count, $"解包 {Path.GetFileName(packagePath)}");

            try
            {
                var raw = await File.ReadAllBytesAsync(packagePath, cancellationToken).ConfigureAwait(false);
                var encrypted = IsEncrypted(raw);
                var appId = appIdOverride.Length > 0 ? appIdOverride : DetectAppId(raw, packagePath);
                if (appId.Length > 0) appIdSeen = appId;
                var plain = encrypted ? Decrypt(raw, appId) : raw;
                var entries = ParseFileTable(plain);
                var packageDir = Path.Combine(outputRoot, SanitizeSegment(packageName));
                Directory.CreateDirectory(packageDir);

                foreach (var entry in entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var relative = SecureRelativePath(entry.Name);
                    if (relative is null) continue;
                    var destination = Path.GetFullPath(Path.Combine(packageDir, relative));
                    if (!destination.StartsWith(packageDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) continue;
                    Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                    var payload = plain.AsSpan((int)entry.Offset, (int)entry.Size).ToArray();
                    await File.WriteAllBytesAsync(destination, payload, cancellationToken).ConfigureAwait(false);
                    extracted++;
                    if (IsTextFile(entry.Name)) Analyze(entry.Name, payload, apiPattern, sensitivePatterns, apiSet, sensitiveHits);
                }

                records.Add(new NativeScanRecord
                {
                    Title = "解包成功",
                    Value = Path.GetFileName(packagePath),
                    Status = "success",
                    Detail = $"AppID {OrUnknown(appId)} · {entries.Count} 个文件 · {(encrypted ? "已解密" : "明文")}",
                    Data =
                    {
                        ["package"] = packagePath,
                        ["appid"] = appId,
                        ["files"] = entries.Count.ToString(),
                        ["dir"] = packageDir,
                    },
                });
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or InvalidOperationException or UnauthorizedAccessException)
            {
                records.Add(new NativeScanRecord
                {
                    Title = "解包失败", Value = packagePath, Status = "error",
                    Detail = error.Message,
                });
                context.Log($"解包 {packagePath} 失败：{error.Message}", "warning");
            }
        }

        context.Progress(88, "汇总 API 与敏感信息");
        if (online && appIdSeen.Length > 0)
        {
            try
            {
                var info = await QueryOnlineAsync(appIdSeen, cancellationToken).ConfigureAwait(false);
                if (info.Length > 0)
                {
                    records.Add(new NativeScanRecord
                    {
                        Title = "小程序信息", Value = appIdSeen, Status = "info",
                        Detail = info.Length > 400 ? info[..400] : info,
                        Data = { ["appid"] = appIdSeen, ["source"] = "kainy.cn" },
                    });
                }
            }
            catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException)
            {
                context.Log($"在线查询失败（不影响解包）：{error.Message}", "warning");
            }
        }

        records.AddRange(apiSet.Order().Select(api => new NativeScanRecord
        {
            Title = "API", Value = api, Status = "info", Detail = "来自小程序代码",
        }));
        records.AddRange(sensitiveHits
            .GroupBy(hit => (hit.Type, hit.Value))
            .Select(group => new NativeScanRecord
            {
                Title = "敏感信息",
                Value = group.Key.Value,
                Status = "warning",
                Detail = $"{group.Key.Type} · 出现 {group.Count()} 次 · 例如 {group.First().Source}",
                Data = { ["type"] = group.Key.Type },
            }));

        var result = new NativeScanResult
        {
            Summary = $"解包 {packages.Count} 个包、写出 {extracted} 个文件，提取 API {apiSet.Count} 条，命中敏感信息 {sensitiveHits.Count} 处",
        };
        result.Records.AddRange(records);

        if (!string.IsNullOrWhiteSpace(request.Output))
        {
            var csv = await NativeOutput.WriteCsvAsync(request, context, "wxapkg",
                ["类型", "项目", "状态", "说明"],
                result.Records.Select(record => (IEnumerable<object?>)[record.Title, record.Value, record.Status, record.Detail]),
                cancellationToken).ConfigureAwait(false);
            result.Files.Add(csv);
        }
        context.Progress(100, "小程序解包完成");
        return result;
    }

    private static void Analyze(string name, byte[] payload, Regex apiPattern,
        IReadOnlyList<(string Type, Regex Pattern)> sensitivePatterns,
        HashSet<string> apiSet, List<(string Type, string Value, string Source)> sensitiveHits)
    {
        var text = Encoding.UTF8.GetString(payload);
        try
        {
            foreach (Match match in apiPattern.Matches(text))
            {
                var candidate = match.Groups[1].Value.Trim().Trim('"', '\'');
                if (IsApiCandidate(candidate)) apiSet.Add(candidate);
            }
        }
        catch (RegexMatchTimeoutException) { }

        foreach (var (type, pattern) in sensitivePatterns)
        {
            try
            {
                foreach (Match match in pattern.Matches(text))
                {
                    var value = match.Groups[1].Success && match.Groups[1].Value.Length > 0 ? match.Groups[1].Value : match.Value;
                    sensitiveHits.Add((type, value, name));
                }
            }
            catch (RegexMatchTimeoutException) { }
        }
    }

    private static bool IsApiCandidate(string candidate)
    {
        if (candidate.Length < 3 || candidate.Length > 300) return false;
        var lower = candidate.ToLowerInvariant();
        if (ApiPrefixBlacklist.Any(prefix => lower.Contains(prefix, StringComparison.Ordinal))) return false;
        var path = lower.Split('?')[0];
        if (ApiSuffixBlacklist.Any(suffix => path.EndsWith(suffix, StringComparison.Ordinal))) return false;
        if (lower.StartsWith('#') || lower.Contains("{{") || lower.Contains("}}")) return false;
        return candidate.Contains('/');
    }

    private static Regex BuildApiRegex(string custom)
    {
        if (custom.Length == 0) return DefaultApiPattern;
        return new Regex(custom, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(3));
    }

    private static List<(string Type, Regex Pattern)> BuildSensitivePatterns(string custom)
    {
        var list = SensitivePatterns
            .Select(item => (item.Type, new Regex(item.Pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(3))))
            .ToList();
        if (custom.Length > 0)
            list.Add(("custom", new Regex(custom, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(3))));
        return list;
    }

    private static List<string> CollectPackages(string target)
    {
        if (File.Exists(target)) return [Path.GetFullPath(target)];
        if (!Directory.Exists(target)) throw new InvalidOperationException($"路径不存在：{target}");
        return Directory.EnumerateFiles(target, "*.wxapkg", SearchOption.AllDirectories)
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool IsEncrypted(byte[] raw)
    {
        if (raw.Length < EncryptFlag.Length) return false;
        for (var i = 0; i < EncryptFlag.Length; i++)
            if (raw[i] != (byte)EncryptFlag[i]) return false;
        return true;
    }

    private static string DetectAppId(byte[] raw, string path)
    {
        var fromName = AppIdPattern.Match(Path.GetFileNameWithoutExtension(path));
        if (fromName.Success) return fromName.Value;
        if (IsEncrypted(raw)) return "";
        var sample = Encoding.UTF8.GetString(raw, 0, Math.Min(raw.Length, 512 * 1024));
        var fromBody = AppIdPattern.Match(sample);
        return fromBody.Success ? fromBody.Value : "";
    }

    /// <summary>
    /// 加密格式：V1MMWX 标识 + 前 1024 字节 AES-CBC(PKCS7) + 其余逐字节 XOR。
    /// 密钥由 AppID 经 PBKDF2-HMAC-SHA1（1000 轮，32 字节）派生，XOR 密钥取 AppID 倒数第二个字符。
    /// </summary>
    private static byte[] Decrypt(byte[] raw, string appId)
    {
        if (appId.Length < 2)
            throw new InvalidOperationException("加密的 wxapkg 需要 AppID（wx 开头的 18 位标识）才能解密");
        if (raw.Length <= EncryptFlag.Length + AesHeadLength)
            throw new InvalidDataException("加密 wxapkg 长度不足");

        var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(appId), Salt, 1000, HashAlgorithmName.SHA1, 32);
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        aes.IV = AesIv;
        using var decryptor = aes.CreateDecryptor();

        var cipher = raw.AsSpan(EncryptFlag.Length).ToArray();
        var head = decryptor.TransformFinalBlock(cipher, 0, AesHeadLength);
        var padLength = head[^1];
        if (padLength is < 1 or > 16) padLength = 1;
        var plainHead = head.AsSpan(0, AesHeadLength - padLength).ToArray();

        var xorKey = (byte)appId[^2];
        var tailLength = cipher.Length - AesHeadLength;
        var result = new byte[plainHead.Length + tailLength];
        plainHead.CopyTo(result, 0);
        for (var i = 0; i < tailLength; i++)
            result[plainHead.Length + i] = (byte)(cipher[AesHeadLength + i] ^ xorKey);
        return result;
    }

    private static List<Entry> ParseFileTable(byte[] data)
    {
        if (data.Length < HeaderLength) throw new InvalidDataException("wxapkg 文件头不完整");
        if (data[0] != 0xBE || data[13] != 0xED) throw new InvalidDataException("不是有效的 wxapkg 文件（文件头校验失败）");

        var count = ReadUInt32(data, 14);
        if (count == 0 || count > 200_000) throw new InvalidDataException("wxapkg 文件表数量异常");

        var entries = new List<Entry>((int)count);
        var position = HeaderLength;
        for (var i = 0; i < count; i++)
        {
            if (position + 4 > data.Length) throw new InvalidDataException("wxapkg 文件表越界");
            var nameLength = ReadUInt32(data, position);
            position += 4;
            if (nameLength == 0 || nameLength > 4096 || position + nameLength + 8 > data.Length)
                throw new InvalidDataException("wxapkg 文件表损坏");
            var name = Encoding.UTF8.GetString(data, position, (int)nameLength);
            position += (int)nameLength;
            var offset = ReadUInt32(data, position);
            position += 4;
            var size = ReadUInt32(data, position);
            position += 4;
            if ((ulong)offset + size > (ulong)data.Length) continue;
            entries.Add(new Entry(name, offset, size));
        }
        return entries;
    }

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)((data[offset] << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3]);

    private static bool IsTextFile(string name) =>
        TextExtensions.Any(extension => name.EndsWith(extension, StringComparison.OrdinalIgnoreCase));

    /// <summary>过滤路径穿越与非法字符，返回安全的相对路径；非法返回 null。</summary>
    private static string? SecureRelativePath(string name)
    {
        var normalized = name.Replace('\\', '/').TrimStart('/');
        if (normalized.Length == 0 || normalized.Contains(':')) return null;
        var segments = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || segments.Any(segment => segment is "." or "..")) return null;
        return string.Join(Path.DirectorySeparatorChar, segments);
    }

    private static string SanitizeSegment(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var builder = new StringBuilder(name.Length);
        foreach (var ch in name) builder.Append(invalid.Contains(ch) ? '_' : ch);
        var result = builder.ToString().Trim();
        return result.Length == 0 ? "package" : result;
    }

    private static string OrUnknown(string value) => value.Length == 0 ? "未知" : value;

    private static async Task<string> QueryOnlineAsync(string appId, CancellationToken cancellationToken)
    {
        using var form = NativeHttp.Form([new KeyValuePair<string, string>("appid", appId)]);
        var response = await NativeHttp.SendAsync("http://kainy.cn/api/weapp/info/", HttpMethod.Post,
            null, form, false, 10, cancellationToken).ConfigureAwait(false);
        return response.IsSuccess ? response.Text.Trim() : "";
    }
}

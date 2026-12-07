using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>CMS 指纹识别，支持 JSON、Rapid、HoldSword 与 Fast 全部规则。</summary>
public sealed class CmsFeature : INativeFeature
{
    private sealed record Fingerprint(string Path, string Name, string Expression, string Md5);
    public string Id => "cms";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var mode = request.Option("cms-mode", "rapid").ToLowerInvariant();
        var baseUrl = NativeHttp.Url(request.Target).ToString().TrimEnd('/');
        var fingerprints = Load(mode);
        context.Log($"CMS {mode} 模式已加载 {fingerprints.Count} 条指纹");
        NativeScanRecord? matched = null;
        var checkedCount = 0;
        foreach (var item in fingerprints)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var url = baseUrl + item.Path;
            try
            {
                var response = await NativeHttp.GetAsync(url, followRedirects: true, timeoutSeconds: 10, cancellationToken: cancellationToken).ConfigureAwait(false);
                var text = response.Text;
                var hit = mode switch
                {
                    "rapid" => response.StatusCode == 200,
                    "fast" => item.Md5.Length > 0 && Md5Text(text).Equals(item.Md5, StringComparison.OrdinalIgnoreCase),
                    _ => (item.Expression.Length > 0 && Regex.IsMatch(text, item.Expression, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                         || (item.Md5.Length > 0 && Md5Text(text).Equals(item.Md5, StringComparison.OrdinalIgnoreCase)),
                };
                if (hit)
                {
                    matched = new NativeScanRecord
                    {
                        Title = "识别到 CMS", Value = item.Name, Status = "success",
                        Detail = $"来源 {response.Uri} · 模式 {mode}" + (item.Expression.Length > 0 ? $" · 特征 {item.Expression}" : "") + (item.Md5.Length > 0 ? $" · MD5 {item.Md5}" : ""),
                        Data = { ["url"] = response.Uri.ToString(), ["mode"] = mode, ["name"] = item.Name },
                    };
                    context.Log($"识别结果：{item.Name}（{response.Uri}）", "success");
                    break;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or RegexMatchTimeoutException)
            {
                if (request.Debug) context.Log($"检查 {url} 失败：{error.Message}", "warning");
            }
            checkedCount++;
            context.Progress(checkedCount * 100 / fingerprints.Count, $"CMS 指纹检查 {checkedCount}/{fingerprints.Count}");
        }

        var result = new NativeScanResult { Summary = matched is null ? "未识别到已知 CMS" : $"目标 CMS：{matched.Value}" };
        if (matched is not null) result.Records.Add(matched);
        else result.Records.Add(new NativeScanRecord { Title = "识别结果", Value = "未识别到已知 CMS", Status = "info", Detail = $"已检查 {checkedCount} 条 {mode} 指纹" });
        if (!string.IsNullOrWhiteSpace(request.Output))
        {
            var file = await NativeOutput.WriteCsvAsync(request, context, "cms",
                ["目标URL", "扫描模式", "识别结果", "证据URL", "扫描时间"],
                [[request.Target, mode, result.Summary, matched?.Data.GetValueOrDefault("url") ?? "", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")]],
                cancellationToken).ConfigureAwait(false);
            result.Files.Add(file);
        }
        return result;
    }

    private static List<Fingerprint> Load(string mode)
    {
        var list = new List<Fingerprint>();
        switch (mode)
        {
            case "json":
                var root = JsonNode.Parse(NativeResources.ReadText("cms/data.json")) as JsonArray
                    ?? throw new InvalidOperationException("CMS JSON 指纹格式错误");
                foreach (var node in root.OfType<JsonObject>())
                    list.Add(new Fingerprint(node["url"]?.GetValue<string>() ?? "", node["name"]?.GetValue<string>() ?? "未知",
                        node["re"]?.GetValue<string>() ?? "", node["md5"]?.GetValue<string>() ?? ""));
                break;
            case "rapid":
                foreach (var line in NativeResources.ReadLines("cms/rapid.txt"))
                {
                    var split = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
                    if (split.Length == 2) list.Add(new Fingerprint(split[0], split[1], "", ""));
                }
                break;
            case "holdsword":
                foreach (var name in NativeResources.Names("cms/yjcms/").Where(x => x.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)))
                foreach (var line in NativeResources.ReadLines(name))
                {
                    var split = line.Split("------", StringSplitOptions.None);
                    if (split.Length == 3) list.Add(new Fingerprint(split[0], split[2], split[1], ""));
                }
                break;
            case "fast":
                foreach (var line in NativeResources.ReadLines("cms/fast.txt"))
                {
                    var split = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                    if (split.Length == 3) list.Add(new Fingerprint(split[0], split[1], "", split[2]));
                }
                break;
            default: throw new InvalidOperationException("CMS 模式仅支持 json、rapid、holdsword、fast");
        }
        return list.Where(x => x.Path.StartsWith('/') && x.Name.Length > 0).ToList();
    }

    private static string Md5Text(string text) => Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
}

using System.Collections.Concurrent;
using System.Security.Cryptography;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Recon;

/// <summary>目录扫描：完整保留原项目的 32 类字典及请求/绕过规则。</summary>
public sealed class DirScanFeature : INativeFeature
{
    private sealed record WildcardBaseline(int Status, long Length, string Hash, string Location, string ContentType)
    {
        public static readonly WildcardBaseline None = new(0, 0, "", "", "");
    }

    private static readonly IReadOnlyDictionary<string, string> Modules = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["shell"]="dic/SHELL.txt", ["dir"]="dic/DIR.txt", ["asp"]="dic/ASP.txt", ["aspx"]="dic/ASPX.txt",
        ["php"]="dic/PHP.txt", ["py"]="dic/PY.txt", ["sql"]="dic/SQL.txt", ["pl"]="dic/PL.txt",
        ["cgi"]="dic/CGI.txt", ["cfm"]="dic/CFM.txt", ["thinkphp"]="dic/THINKPHP.txt", ["jsp"]="dic/JSP.txt",
        ["mdb"]="dic/MDB.txt", ["fck"]="dic/FCK.txt", ["springboot"]="dic/SPRINGBOOT.txt", ["backup"]="dic/BACKUP.txt",
        ["tophigh"]="dic/TOPHIGH.txt", ["wordpress"]="dic/WORDPRESS3.5.txt", ["phpmyadmin"]="dic/PHPMYADMIN.txt",
        ["phpcms"]="dic/PHPCMS9.5.7.txt", ["discuz"]="dic/DISCUZ3.1.txt", ["dedecms"]="dic/DEDECMSV5.7.txt",
        ["ecshop"]="dic/ECSHOPV2.7.2.txt", ["ewebeditor"]="dic/EWEBEDITOR.txt", ["empire"]="dic/EMPIREV7.0.txt",
        ["mdir"]="dic/max/MDIR.txt", ["masp"]="dic/max/MASP.txt", ["maspx"]="dic/max/MASPX.txt",
        ["mjsp"]="dic/max/MJSP.txt", ["mmdb"]="dic/max/MMDB.txt", ["mfck"]="dic/max/MFCK.txt", ["mphp"]="dic/max/MPHP.txt",
    };

    public static IEnumerable<string> ModuleNames => Modules.Keys;
    public string Id => "dir";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var module = request.Option("module", "tophigh").ToLowerInvariant();
        if (!Modules.TryGetValue(module, out var resource))
            throw new InvalidOperationException($"未知目录模块 {module}，可选：{string.Join("、", Modules.Keys)}");
        var methodName = request.Option("m", "get").ToUpperInvariant();
        var method = methodName switch { "GET" => HttpMethod.Get, "HEAD" => HttpMethod.Head, "POST" => HttpMethod.Post,
            _ => throw new InvalidOperationException("请求方法仅支持 GET、HEAD、POST") };
        var threads = request.OptionInt("t", 10, 1, 100);
        var timeout = request.OptionInt("timeout", 5, 1, 30);
        var baseUri = NativeHttp.Url(request.Target);
        var baseUrl = baseUri.ToString().TrimEnd('/');
        var words = NativeResources.ReadLines(resource).Select(x => x.TrimStart('/'))
            .Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
        if (words.Length == 0) throw new InvalidOperationException("目录字典为空");

        context.Log($"已加载 {module} 字典，共 {words.Length} 条，并发 {threads}，超时 {timeout}s");
        // 先用随机路径探测通配响应（SPA 软 404 / WAF 统一拦截页），再据此过滤同内容结果。
        var baseline = await ProbeWildcardAsync(baseUrl, timeout, cancellationToken).ConfigureAwait(false);
        if (baseline.Status != 0)
            context.Log($"检测到通配响应：HTTP {baseline.Status} · {baseline.Length} 字节，相似结果将被过滤", "warning");
        var seen = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
        var filtered = 0;
        var failed = 0;
        var found = new ConcurrentBag<NativeScanRecord>();
        var completed = 0;
        var lastProgress = -1;
        await Parallel.ForEachAsync(words, new ParallelOptions { MaxDegreeOfParallelism = threads, CancellationToken = cancellationToken },
            async (word, ct) =>
            {
                var url = baseUrl + "/" + word;
                try
                {
                    var response = await NativeHttp.SendAsync(url, method, timeoutSeconds: timeout, cancellationToken: ct).ConfigureAwait(false);
                    var bypassed = false;
                    if (response.StatusCode is 401 or 403)
                    {
                        response = await NativeHttp.SendAsync(url, method,
                            new Dictionary<string, string> { ["X-Forwarded-For"] = "127.0.0.1" },
                            timeoutSeconds: timeout, cancellationToken: ct).ConfigureAwait(false);
                        bypassed = true;
                    }
                    if (baseline.Status != 0 && IsWildcardResponse(response, baseline))
                    {
                        Interlocked.Increment(ref filtered);
                        return;
                    }
                    if (baseline.Status == 200 && response.StatusCode == 200 && methodName != "HEAD" && response.Body.Length > 0 &&
                        !seen.TryAdd(response.Length + ":" + Fingerprint(response.Body), 0))
                    {
                        Interlocked.Increment(ref filtered);
                        return;
                    }
                    if (response.StatusCode is 200 or 302 or 401 or 403)
                    {
                        found.Add(new NativeScanRecord
                        {
                            Title = response.StatusCode == 200 ? "发现可访问路径" : "发现受限路径",
                            Value = response.Uri.ToString(),
                            Status = response.StatusCode == 200 ? "success" : "warning",
                            Detail = $"HTTP {response.StatusCode} · {response.Length} 字节" + (bypassed ? " · 已尝试 X-Forwarded-For" : ""),
                            Data = { ["status"] = response.StatusCode.ToString(), ["length"] = response.Length.ToString(), ["bypass"] = bypassed.ToString(), ["method"] = methodName },
                        });
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException)
                {
                    Interlocked.Increment(ref failed);
                    if (request.Debug) context.Log($"{url}：{error.Message}", "warning");
                }
                finally
                {
                    var done = Interlocked.Increment(ref completed);
                    var percent = done * 100 / words.Length;
                    if (Interlocked.Exchange(ref lastProgress, percent) != percent)
                        context.Progress(percent, $"目录扫描 {done}/{words.Length}，发现 {found.Count}");
                }
            }).ConfigureAwait(false);

        if (failed == words.Length)
            throw new InvalidOperationException($"目录扫描 {words.Length} 条请求全部失败：请检查目标可达性、超时设置（当前 {timeout}s）或 WAF 拦截");
        if (failed > 0)
            context.Log($"{failed} 条请求失败（超时/连接错误），可调大超时或降低线程数后重试", "warning");

        var summary = $"扫描 {words.Length} 条，发现 {found.Count} 条有效路径";
        if (filtered > 0) summary += $"，已过滤 {filtered} 条通配/重复响应";
        if (failed > 0) summary += $"，{failed} 条请求失败";
        if (found.Count == 0 && filtered > 0)
            summary += "；全部结果被通配响应过滤，可换字典或用 HEAD 方法复核";
        var result = new NativeScanResult { Summary = summary };
        result.Records.AddRange(found.OrderBy(x => x.Value, StringComparer.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(request.Output))
        {
            var file = await NativeOutput.WriteCsvAsync(request, context, "dirscan",
                ["序号", "URL", "状态码", "内容长度", "是否尝试绕过", "请求方法"],
                result.Records.Select((record, index) => (IEnumerable<object?>) [index + 1, record.Value,
                    record.Data["status"], record.Data["length"], record.Data["bypass"], methodName]), cancellationToken).ConfigureAwait(false);
            result.Files.Add(file);
        }
        return result;
    }

    private static async Task<WildcardBaseline> ProbeWildcardAsync(string baseUrl, int timeout,
        CancellationToken cancellationToken)
    {
        var token = Guid.NewGuid().ToString("N")[..12];
        foreach (var suffix in new[] { $"/xk{token}.html", $"/xk{token}/" })
        {
            try
            {
                var response = await NativeHttp.SendAsync(baseUrl + suffix, HttpMethod.Get, timeoutSeconds: timeout,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                // 403/401 也纳入基线：WAF 对所有未知路径返回统一拦截页时，避免整本字典被记为“受限路径”。
                if (response.StatusCode is 200 or 301 or 302 or 307 or 308 or 401 or 403)
                {
                    return new WildcardBaseline(response.StatusCode, ContentLength(response), Fingerprint(response.Body),
                        response.Header("Location"), ContentType(response));
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException) { }
        }
        return WildcardBaseline.None;
    }

    private static bool IsWildcardResponse(NativeHttpResponse response, WildcardBaseline baseline)
    {
        if (response.StatusCode != baseline.Status) return false;
        if (baseline.Status is 301 or 302 or 307 or 308)
            return baseline.Location.Length > 0 &&
                string.Equals(response.Header("Location"), baseline.Location, StringComparison.OrdinalIgnoreCase);
        if (baseline.Hash.Length > 0 && response.Body.Length > 0 &&
            string.Equals(Fingerprint(response.Body), baseline.Hash, StringComparison.Ordinal)) return true;
        return baseline.Length > 0 && ContentLength(response) == baseline.Length &&
            string.Equals(ContentType(response), baseline.ContentType, StringComparison.OrdinalIgnoreCase);
    }

    private static long ContentLength(NativeHttpResponse response) =>
        long.TryParse(response.Header("Content-Length"), out var value) && value > 0 ? value : response.Length;

    private static string ContentType(NativeHttpResponse response) =>
        response.Header("Content-Type").Split(';')[0].Trim();

    private static string Fingerprint(byte[] body) => body.Length == 0 ? "" : Convert.ToHexString(SHA256.HashData(body));
}

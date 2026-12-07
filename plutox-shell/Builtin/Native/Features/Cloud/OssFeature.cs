using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Cloud;

/// <summary>对象存储桶公开列举：解析 S3/OSS 兼容的 ListObjects XML，支持分页、前缀与敏感文件识别。</summary>
public sealed class OssFeature : INativeFeature
{
    private static readonly Regex Sensitive = new(
        @"(^|/)(\.git|\.svn|\.env|\.ds_store|id_rsa|id_dsa|\.htaccess|web\.config|wp-config\.php|config\.php|config\.json|database\.(yml|yaml|json)|credentials|backup|dump)(/|$)|\.(sql|bak|backup|zip|rar|7z|tar|gz|tgz|log|pem|key|p12|pfx|ovpn|db|sqlite|mdb|dump|old|swp|env)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public string Id => "oss";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        var endpoint = new UriBuilder(NativeHttp.Url(request.Target)) { Query = "" };
        var bucket = endpoint.Uri.ToString().TrimEnd('/');
        var prefix = request.Option("prefix", "").Trim();
        var maxPages = request.OptionInt("max-pages", 10, 1, 100);
        var pageSize = request.OptionInt("max-keys", 1000, 1, 1000);
        var timeout = request.OptionInt("timeout", 15, 1, 120);

        var result = new NativeScanResult();
        var rows = new List<object?[]>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var files = 0;
        var sensitive = 0;
        long totalBytes = 0;
        var marker = "";
        context.Log($"开始列举桶 {bucket}，每页 {pageSize} 条，最多 {maxPages} 页", "info");

        for (var page = 1; page <= maxPages; page++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var query = $"?max-keys={pageSize}" +
                        (prefix.Length > 0 ? $"&prefix={Uri.EscapeDataString(prefix)}" : "") +
                        (marker.Length > 0 ? $"&marker={Uri.EscapeDataString(marker)}" : "");
            NativeHttpResponse response;
            try
            {
                response = await NativeHttp.GetAsync(bucket + query, followRedirects: true,
                    timeoutSeconds: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or OperationCanceledException)
            {
                throw new InvalidOperationException("存储桶请求失败：" + error.Message, error);
            }

            if (response.StatusCode is 401 or 403)
            {
                result.Records.Add(Make("桶状态", $"HTTP {response.StatusCode}", "warning", "桶不允许匿名列举，可能需要鉴权", bucket));
                result.Summary = $"桶 {bucket} 拒绝匿名访问（HTTP {response.StatusCode}），未获取到对象列表";
                return result;
            }
            if (response.StatusCode != 200)
                throw new InvalidOperationException($"存储桶返回 HTTP {response.StatusCode}，可能不是 S3/OSS 兼容接口");

            XDocument document;
            try
            {
                document = XDocument.Parse(response.Text);
            }
            catch (Exception error)
            {
                throw new InvalidOperationException("响应不是合法的 ListObjects XML：" + error.Message, error);
            }

            var contents = document.Descendants().Where(node => node.Name.LocalName == "Contents").ToList();
            if (contents.Count == 0)
            {
                result.Records.Add(Make("桶状态", "可访问，当前页无对象", "info",
                    prefix.Length > 0 ? $"前缀 {prefix} 下没有对象" : "桶为空或不允许列举对象", bucket));
                break;
            }

            string? lastKey = null;
            foreach (var item in contents)
            {
                var key = Value(item, "Key");
                if (string.IsNullOrEmpty(key) || !seen.Add(key)) continue;
                lastKey = key;
                var sizeText = Value(item, "Size");
                long.TryParse(sizeText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var size);
                var modified = Value(item, "LastModified");
                var etag = Value(item, "ETag").Trim('"');
                var url = bucket + "/" + string.Join("/", key.TrimStart('/').Split('/').Select(Uri.EscapeDataString));
                var isSensitive = Sensitive.IsMatch(key);
                files++;
                totalBytes += size;
                if (isSensitive) sensitive++;
                rows.Add([rows.Count + 1, key, sizeText, modified, etag, url, isSensitive ? "是" : "否"]);
                if (result.Records.Count >= 1500) continue;
                var record = Make(isSensitive ? "敏感文件" : "对象", key, isSensitive ? "warning" : "info",
                    $"{FormatSize(size)} · {modified}" + (isSensitive ? " · 命中敏感规则" : ""), bucket);
                record.Data["key"] = key;
                record.Data["size"] = sizeText;
                record.Data["modified"] = modified;
                record.Data["etag"] = etag;
                record.Data["url"] = url;
                record.Data["sensitive"] = isSensitive.ToString();
                result.Records.Add(record);
            }

            context.Log($"第 {page} 页：{contents.Count} 个对象，累计 {files} 个", "info");
            context.Progress(page * 100 / maxPages, $"已列举 {files} 个对象，敏感 {sensitive} 个");
            var truncated = string.Equals(Value(document, "IsTruncated"), "true", StringComparison.OrdinalIgnoreCase);
            var next = Value(document, "NextMarker");
            marker = !string.IsNullOrEmpty(next) ? next : truncated && lastKey is not null ? lastKey : "";
            if (marker.Length == 0) break;
        }

        if (result.Records.Count == 0)
            result.Records.Add(Make("桶状态", "未发现任何对象", "empty", prefix.Length > 0 ? $"前缀 {prefix}" : "", bucket));
        if (rows.Count > 0)
        {
            var file = await NativeOutput.WriteCsvAsync(request, context, "oss",
                ["序号", "Key", "大小", "最后修改", "ETag", "完整 URL", "敏感"],
                rows, cancellationToken).ConfigureAwait(false);
            result.Files.Add(file);
        }
        result.Summary = $"桶 {bucket} 共列举 {files} 个对象，合计 {FormatSize(totalBytes)}，命中敏感规则 {sensitive} 个" +
                         (files > 1500 ? $"，界面仅显示前 1500 条，完整列表见 CSV" : "");
        return result;
    }

    private static string Value(XContainer container, string name) =>
        container.Descendants().FirstOrDefault(node => node.Name.LocalName == name)?.Value?.Trim() ?? "";

    private static string FormatSize(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):F2} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):F2} MB",
        >= 1L << 10 => $"{bytes / (double)(1L << 10):F2} KB",
        _ => $"{bytes} B",
    };

    private static NativeScanRecord Make(string title, string value, string status, string detail, string target) => new()
    {
        Title = title, Value = value, Status = status, Detail = detail,
        Data = { ["module"] = "oss", ["target"] = target },
    };
}

using Microsoft.Web.WebView2.Core;

namespace PlutoxShell.Core;

/// <summary>
/// 前端资源以 EmbeddedResource 形式随 exe 一起分发，运行时直接作为 WebView2 响应返回，
/// 因此发布目录只需要 xkstyx.exe，不再需要额外的 wwwroot 文件夹。
/// </summary>
public static class EmbeddedWeb
{
    private const string HostPrefix = "https://plutox.local/";
    private const string ResourcePrefix = "wwwroot/";

    private static readonly Dictionary<string, string> ResourceIndex = BuildIndex();

    public static bool IsAvailable => ResourceIndex.Count > 0;

    public static int ResourceCount => ResourceIndex.Count;

    private static Dictionary<string, string> BuildIndex()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in typeof(EmbeddedWeb).Assembly.GetManifestResourceNames())
        {
            var normalized = name.Replace('\\', '/');
            var marker = normalized.IndexOf(ResourcePrefix, StringComparison.OrdinalIgnoreCase);
            if (marker < 0)
            {
                continue;
            }
            var path = normalized[(marker + ResourcePrefix.Length)..];
            if (path.Length == 0)
            {
                continue;
            }
            map[path] = name;
        }
        return map;
    }

    public static Stream? Open(string? path)
    {
        var key = (path ?? "").Replace('\\', '/').TrimStart('/');
        if (key.Length == 0)
        {
            key = "index.html";
        }
        return ResourceIndex.TryGetValue(key, out var resourceName)
            ? typeof(EmbeddedWeb).Assembly.GetManifestResourceStream(resourceName)
            : null;
    }

    /// <summary>接管 https://plutox.local/ 的全部请求；无嵌入资源时返回 false，由调用方回退到磁盘目录。</summary>
    public static bool TryAttach(CoreWebView2 core, CoreWebView2Environment environment)
    {
        if (!IsAvailable)
        {
            return false;
        }

        core.AddWebResourceRequestedFilter(HostPrefix + "*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += (_, args) =>
        {
            string path;
            try
            {
                path = Uri.UnescapeDataString(new Uri(args.Request.Uri).AbsolutePath);
            }
            catch
            {
                path = "/";
            }

            var stream = Open(path);
            if (stream is null)
            {
                args.Response = environment.CreateWebResourceResponse(
                    null, 404, "Not Found", "Content-Type: text/plain; charset=utf-8");
                return;
            }

            args.Response = environment.CreateWebResourceResponse(
                stream, 200, "OK", $"Content-Type: {ContentType(path)}\r\nCache-Control: no-store");
        };
        return true;
    }

    private static string ContentType(string path)
    {
        var extension = Path.GetExtension(path).ToLowerInvariant();
        return extension switch
        {
            ".html" or ".htm" => "text/html; charset=utf-8",
            ".js" or ".mjs" => "text/javascript; charset=utf-8",
            ".css" => "text/css; charset=utf-8",
            ".json" or ".map" => "application/json; charset=utf-8",
            ".svg" => "image/svg+xml",
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".gif" => "image/gif",
            ".webp" => "image/webp",
            ".ico" => "image/x-icon",
            ".woff" => "font/woff",
            ".woff2" => "font/woff2",
            ".ttf" => "font/ttf",
            ".otf" => "font/otf",
            ".eot" => "application/vnd.ms-fontobject",
            ".txt" => "text/plain; charset=utf-8",
            _ => "application/octet-stream",
        };
    }
}

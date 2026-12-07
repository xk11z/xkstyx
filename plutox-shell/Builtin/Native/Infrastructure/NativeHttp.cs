using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>进程内 HTTP 响应，统一保留最终地址、响应头与原始字节。</summary>
public sealed class NativeHttpResponse
{
    public required Uri Uri { get; init; }
    public required int StatusCode { get; init; }
    public required byte[] Body { get; init; }
    public required IReadOnlyDictionary<string, string> Headers { get; init; }
    public string Text => Encoding.UTF8.GetString(Body);
    public long Length => Body.LongLength;
    public bool IsSuccess => StatusCode is >= 200 and < 400;
    public string Header(string name) => Headers.TryGetValue(name, out var value) ? value : "";
}

/// <summary>共享 HttpClient。扫描模块通过异步请求访问已获授权的目标，不创建外部进程。</summary>
public static class NativeHttp
{
    public const string DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

    private static readonly object Sync = new();
    private static HttpClient? _direct;
    private static HttpClient? _redirecting;
    private static int _version = -1;

    public static HttpClient Direct => Client(false);
    public static HttpClient Redirecting => Client(true);

    private static HttpClient Client(bool redirects)
    {
        var version = NativeProxy.Version;
        lock (Sync)
        {
            if (_version != version)
            {
                _direct?.Dispose();
                _redirecting?.Dispose();
                _direct = CreateClient(false);
                _redirecting = CreateClient(true);
                _version = version;
            }
            return redirects ? _redirecting! : _direct!;
        }
    }

    private static HttpClient CreateClient(bool redirects)
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = redirects,
            MaxAutomaticRedirections = 8,
            AutomaticDecompression = DecompressionMethods.All,
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
            UseProxy = NativeProxy.Address.Length > 0,
            Proxy = NativeProxy.Create(),
        };
        return new HttpClient(handler, true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public static Uri Url(string target)
    {
        target = target.Trim();
        if (!target.Contains("://", StringComparison.Ordinal)) target = "http://" + target;
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrWhiteSpace(uri.Host))
            throw new InvalidOperationException("请输入有效的 HTTP/HTTPS 目标地址");
        return uri;
    }

    public static string Combine(string baseUrl, string path)
    {
        var baseUri = Url(baseUrl);
        if (Uri.TryCreate(path, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https") return absolute.ToString();
        if (path.StartsWith("//", StringComparison.Ordinal)) return baseUri.Scheme + ":" + path;
        return new Uri(baseUri, path).ToString();
    }

    public static async Task<NativeHttpResponse> GetAsync(string url, IReadOnlyDictionary<string, string>? headers = null,
        bool followRedirects = false, int timeoutSeconds = 10, CancellationToken cancellationToken = default) =>
        await SendAsync(url, HttpMethod.Get, headers, null, followRedirects, timeoutSeconds, cancellationToken).ConfigureAwait(false);

    public static async Task<NativeHttpResponse> SendAsync(string url, HttpMethod method,
        IReadOnlyDictionary<string, string>? headers = null, HttpContent? content = null,
        bool followRedirects = false, int timeoutSeconds = 10, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 300)));
        using var message = new HttpRequestMessage(method, Url(url));
        message.Content = content;
        message.Headers.TryAddWithoutValidation("User-Agent", DefaultUserAgent);
        if (headers is not null)
        {
            foreach (var pair in headers)
            {
                if (string.IsNullOrWhiteSpace(pair.Key)) continue;
                if (!message.Headers.TryAddWithoutValidation(pair.Key, pair.Value) && message.Content is not null)
                    message.Content.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
            }
        }

        using var response = await (followRedirects ? Redirecting : Direct)
            .SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        var body = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
        var responseHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in response.Headers) responseHeaders[pair.Key] = string.Join(",", pair.Value);
        foreach (var pair in response.Content.Headers) responseHeaders[pair.Key] = string.Join(",", pair.Value);
        return new NativeHttpResponse
        {
            Uri = response.RequestMessage?.RequestUri ?? message.RequestUri!,
            StatusCode = (int)response.StatusCode,
            Body = body,
            Headers = responseHeaders,
        };
    }

    public static FormUrlEncodedContent Form(IEnumerable<KeyValuePair<string, string>> values) => new(values);

    public static MultipartFormDataContent Multipart() => new();
}

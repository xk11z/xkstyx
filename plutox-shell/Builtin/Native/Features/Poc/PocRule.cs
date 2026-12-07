using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Poc;

/// <summary>一条由 xkinfoscan/config/sword 源文件迁移而来的原生规则。</summary>
public sealed class PocRule
{
    public required string Source { get; init; }
    public required string Mode { get; init; }
    public required string Title { get; init; }
    public required string About { get; init; }
    public required Func<PocExecution, Task<PocOutcome>> VerifyAsync { get; init; }
    public Func<PocExecution, Task<PocOutcome>>? AttackAsync { get; init; }
    public List<PocRequestMetadata> Requests { get; } = [];
    public string Name => Path.GetFileNameWithoutExtension(Source);
    public bool CanAttack => AttackAsync is not null;

    public PocRule Document(string action, string method, string path, string success,
        IReadOnlyDictionary<string, string>? headers = null, string body = "")
    {
        Requests.Add(new PocRequestMetadata(action, method, path, headers ?? new Dictionary<string, string>(), body, success));
        return this;
    }
}

public sealed record PocRequestMetadata(string Action, string Method, string Path,
    IReadOnlyDictionary<string, string> Headers, string Body, string Success);

public sealed class PocOutcome
{
    public bool Matched { get; set; }
    public string Detail { get; set; } = "";
    public string Url { get; set; } = "";
    public int StatusCode { get; set; }
    public string Response { get; set; } = "";
    public Dictionary<string, string> Data { get; } = new(StringComparer.OrdinalIgnoreCase);

    public static PocOutcome No(string detail = "未满足规则成功条件", NativeHttpResponse? response = null) =>
        From(false, detail, response);

    public static PocOutcome Yes(string detail, NativeHttpResponse? response = null) =>
        From(true, detail, response);

    public static PocOutcome From(bool matched, string detail, NativeHttpResponse? response = null) => new()
    {
        Matched = matched,
        Detail = detail,
        Url = response?.Uri.ToString() ?? "",
        StatusCode = response?.StatusCode ?? 0,
        Response = response is null ? "" : PocText.Excerpt(response.Text),
    };
}

/// <summary>单条规则执行时的受限工具集，仅使用进程内 HTTP、Socket 与文件 API。</summary>
public sealed class PocExecution
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    public PocExecution(PocRule rule, NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        Rule = rule;
        Request = request;
        Context = context;
        CancellationToken = cancellationToken;
        Target = NativeHttp.Url(request.Target);
        Timeout = request.OptionInt("timeout", 8, 1, 120);
    }

    public PocRule Rule { get; }
    public NativeScanRequest Request { get; }
    public NativeExecutionContext Context { get; }
    public CancellationToken CancellationToken { get; }
    public Uri Target { get; }
    public int Timeout { get; }
    public string Host => Target.Host;
    public int Port(int fallback) => Request.OptionInt("port", Target.IsDefaultPort ? fallback : Target.Port, 1, 65535);
    public string Option(string name, string fallback = "") => Request.Option(name, fallback);
    public int OptionInt(string name, int fallback, int minimum = int.MinValue, int maximum = int.MaxValue) =>
        Request.OptionInt(name, fallback, minimum, maximum);
    public bool OptionBool(string name, bool fallback = false) => Request.OptionBool(name, fallback);
    public string Command(string fallback = "whoami")
    {
        var command = Option("command", Option("cmd", fallback)).Trim();
        if (command.Length == 0) throw new InvalidOperationException("options.command 不能为空");
        return command;
    }

    public string Url(string path)
    {
        if (path.Length == 0) return Target.ToString();
        if (Uri.TryCreate(path, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https") return path;
        if (path.StartsWith("//", StringComparison.Ordinal)) return Target.Scheme + ":" + path;
        if (path.StartsWith("/", StringComparison.Ordinal)) return Target.GetLeftPart(UriPartial.Authority).TrimEnd('/') + path;
        return NativeHttp.Combine(Target.ToString(), path);
    }

    public Task<NativeHttpResponse> GetAsync(string path = "", IReadOnlyDictionary<string, string>? headers = null,
        bool redirects = false) => SendAsync(HttpMethod.Get, path, headers, null, redirects);

    public Task<NativeHttpResponse> SendAsync(HttpMethod method, string path,
        IReadOnlyDictionary<string, string>? headers = null, HttpContent? content = null, bool redirects = false) =>
        PocHttp.SendAsync(Url(path), method, MergeHeaders(headers), content, redirects, Timeout, CancellationToken);

    public Task<NativeHttpResponse> SendAsync(string method, string path, string? body = null,
        IReadOnlyDictionary<string, string>? headers = null, string contentType = "", bool redirects = false)
    {
        HttpContent? content = body is null ? null : new StringContent(body, Encoding.UTF8);
        if (content is not null && contentType.Length > 0)
            content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        return SendAsync(new HttpMethod(method), path, headers, content, redirects);
    }

    public Task<NativeHttpResponse> SendBytesAsync(string method, string path, byte[] body,
        IReadOnlyDictionary<string, string>? headers = null, string contentType = "application/octet-stream",
        bool redirects = false)
    {
        var content = new ByteArrayContent(body);
        content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        return SendAsync(new HttpMethod(method), path, headers, content, redirects);
    }

    public Task<NativeHttpResponse> FormAsync(string path, IEnumerable<KeyValuePair<string, string>> fields,
        IReadOnlyDictionary<string, string>? headers = null, string method = "POST", bool redirects = false)
    {
        var content = new FormUrlEncodedContent(fields);
        return SendAsync(new HttpMethod(method), path, headers, content, redirects);
    }

    public async Task<NativeHttpResponse> MultipartAsync(string path, IEnumerable<KeyValuePair<string, string>> fields,
        string fileField, string fileName, byte[] fileBody, string mime = "application/octet-stream",
        IReadOnlyDictionary<string, string>? headers = null, string method = "POST")
    {
        using var multipart = NativeHttp.Multipart();
        foreach (var field in fields)
        {
            var value = new StringContent(field.Value, Encoding.UTF8);
            value.Headers.ContentType = null;
            multipart.Add(value, field.Key);
        }
        var file = new ByteArrayContent(fileBody);
        file.Headers.TryAddWithoutValidation("Content-Type", mime);
        multipart.Add(file, fileField, fileName);
        return await SendAsync(new HttpMethod(method), path, headers, multipart).ConfigureAwait(false);
    }

    public bool Match(string pattern, string text, bool singleline = false) =>
        Regex.IsMatch(text, pattern, RegexOptions.CultureInvariant | (singleline ? RegexOptions.Singleline : 0), RegexTimeout);

    public string Capture(string pattern, string text, int group = 1)
    {
        var match = Regex.Match(text, pattern, RegexOptions.CultureInvariant | RegexOptions.Singleline, RegexTimeout);
        return match.Success && match.Groups.Count > group ? match.Groups[group].Value : match.Success ? match.Value : "";
    }

    public Dictionary<string, string> Headers(params string[] pairs)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index + 1 < pairs.Length; index += 2) headers[pairs[index]] = pairs[index + 1];
        return headers;
    }

    public byte[] ShellBytes(string fallback) => Encoding.UTF8.GetBytes(Option("shell-content", fallback));

    public async Task<string> SaveShellIfRequestedAsync(string content)
    {
        var path = Option("shell-output").Trim();
        if (path.Length == 0) return "";
        path = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? Context.OutputDirectory);
        await File.WriteAllTextAsync(path, content, new UTF8Encoding(false), CancellationToken).ConfigureAwait(false);
        return path;
    }

    public async Task<PocOutcome> OutcomeAsync(bool matched, string detail, NativeHttpResponse? response = null,
        string responseText = "")
    {
        var outcome = PocOutcome.From(matched, detail, response);
        if (responseText.Length > 0 && response is null) outcome = new PocOutcome
        {
            Matched = matched, Detail = detail, Response = PocText.Excerpt(responseText), Url = Target.ToString(),
        };
        await Task.CompletedTask.ConfigureAwait(false);
        return outcome;
    }

    private IReadOnlyDictionary<string, string> MergeHeaders(IReadOnlyDictionary<string, string>? headers)
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var extra = Option("headers").Trim();
        if (extra.Length > 0)
        {
            foreach (var line in extra.Split(new[] { "\r\n", "\n", ";" }, StringSplitOptions.RemoveEmptyEntries))
            {
                var colon = line.IndexOf(':');
                if (colon > 0) merged[line[..colon].Trim()] = line[(colon + 1)..].Trim();
            }
        }
        var cookie = Option("cookie").Trim();
        if (cookie.Length > 0) merged["Cookie"] = cookie;
        if (headers is not null)
            foreach (var pair in headers) merged[pair.Key] = pair.Value;
        return merged;
    }
}

public static class PocText
{
    public static string Excerpt(string? value, int maximum = 12000)
    {
        value ??= "";
        return value.Length <= maximum ? value : value[..maximum] + "\n...[truncated]";
    }

    public static string Token(int length = 10)
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        return string.Create(length, Random.Shared, static (span, random) =>
        {
            for (var index = 0; index < span.Length; index++) span[index] = alphabet[random.Next(alphabet.Length)];
        });
    }

    public static string UrlEncode(string value) => Uri.EscapeDataString(value);
    public static string Html(string value) => WebUtility.HtmlEncode(value);
    public static string Xml(string value) => System.Security.SecurityElement.Escape(value) ?? "";
}

internal static class PocHttp
{
    private static HttpClient Direct => NativeHttp.Direct;
    private static HttpClient Redirecting => NativeHttp.Redirecting;

    public static async Task<NativeHttpResponse> SendAsync(string url, HttpMethod method,
        IReadOnlyDictionary<string, string>? headers, HttpContent? content, bool followRedirects,
        int timeoutSeconds, CancellationToken cancellationToken)
    {
        url = url.Trim();
        if (!url.Contains("://", StringComparison.Ordinal)) url = "http://" + url;
        var options = new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true };
        if (!Uri.TryCreate(url, options, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrWhiteSpace(uri.Host))
            throw new InvalidOperationException("请输入有效的 HTTP/HTTPS 目标地址");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 300)));
        using var message = new HttpRequestMessage(method, uri) { Content = content };
        message.Headers.TryAddWithoutValidation("User-Agent", NativeHttp.DefaultUserAgent);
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
}

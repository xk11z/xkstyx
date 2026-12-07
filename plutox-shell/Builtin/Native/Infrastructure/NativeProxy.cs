using System.Net;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>进程级代理配置：内置工具的 HTTP 请求统一读取全局配置。</summary>
public static class NativeProxy
{
    private static volatile string _address = "";
    private static int _version;

    /// <summary>每次代理变更递增，用于让共享 HttpClient 按需重建。</summary>
    public static int Version => Volatile.Read(ref _version);

    public static string Address => _address;

    public static void Configure(string? address)
    {
        var text = (address ?? "").Trim();
        if (text.Length > 0 && !text.Contains("://", StringComparison.Ordinal)) text = "http://" + text;
        if (text.Length > 0 && !Uri.TryCreate(text, UriKind.Absolute, out var uri))
            throw new InvalidOperationException("代理地址无效，请填写 http://host:port 或 socks5://host:port");
        if (string.Equals(text, _address, StringComparison.OrdinalIgnoreCase)) return;
        _address = text;
        Interlocked.Increment(ref _version);
    }

    public static IWebProxy? Create()
    {
        var text = _address;
        if (text.Length == 0) return null;
        var uri = new Uri(text, UriKind.Absolute);
        var proxy = new WebProxy(uri) { BypassProxyOnLocal = false };
        if (uri.UserInfo.Length > 0)
        {
            var parts = uri.UserInfo.Split(':', 2);
            proxy.Credentials = new NetworkCredential(
                Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
        }
        return proxy;
    }
}

using System.Net.Sockets;
using System.Text;

namespace PlutoxShell.Builtin.Native.Features.Poc;

/// <summary>异步 TCP 与原样字节读写，供 Redis、Rsync、Zookeeper、T3 和 IIOP 规则使用。</summary>
public static class PocProtocols
{
    public static async Task<byte[]> ExchangeAsync(PocExecution execution, string host, int port, byte[] payload,
        int maximumBytes = 65536, bool serverSpeaksFirst = false)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(execution.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(execution.Timeout));
        using var client = new TcpClient();
        await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        using var output = new MemoryStream();
        if (serverSpeaksFirst) await ReadAvailableAsync(stream, output, maximumBytes, timeout.Token).ConfigureAwait(false);
        if (payload.Length > 0) await stream.WriteAsync(payload, timeout.Token).ConfigureAwait(false);
        if (output.Length >= maximumBytes) return output.ToArray();
        await ReadAvailableAsync(stream, output, maximumBytes, timeout.Token).ConfigureAwait(false);
        return output.ToArray();
    }

    public static async Task<byte[]> ReadOnceAsync(NetworkStream stream, int maximumBytes, CancellationToken cancellationToken)
    {
        var buffer = new byte[Math.Clamp(maximumBytes, 1, 65536)];
        var count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        return count == 0 ? [] : buffer[..count];
    }

    public static async Task WriteAsciiAsync(NetworkStream stream, string value, CancellationToken cancellationToken) =>
        await stream.WriteAsync(Encoding.ASCII.GetBytes(value), cancellationToken).ConfigureAwait(false);

    public static async Task<TcpClient> ConnectAsync(PocExecution execution, string host, int port)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(execution.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(execution.Timeout));
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task ReadAvailableAsync(NetworkStream stream, MemoryStream output, int maximumBytes,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[8192];
        while (output.Length < maximumBytes)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, maximumBytes - output.Length)), cancellationToken)
                .ConfigureAwait(false);
            if (count == 0) break;
            output.Write(buffer, 0, count);
            if (count < buffer.Length) break;
        }
    }
}

/// <summary>可配置的带外 DNS 回连；检查端点由调用方明确提供，不依赖 Python dnslog 模块。</summary>
public sealed class PocOobSession(PocExecution execution)
{
    public string Token { get; } = PocText.Token(8).ToLowerInvariant();
    public string Domain
    {
        get
        {
            var template = execution.Option("dnslog-domain").Trim();
            if (template.Length == 0)
                throw new InvalidOperationException("此带外规则需要 options.dnslog-domain（可含 {token} 占位符）");
            var hasPlaceholder = template.Contains("{token}", StringComparison.OrdinalIgnoreCase);
            var domain = template.Replace("{token}", Token, StringComparison.OrdinalIgnoreCase);
            return hasPlaceholder ? domain : Token + "." + domain;
        }
    }

    public async Task<(bool Observed, string Evidence)> CheckAsync()
    {
        var wait = execution.OptionInt("dnslog-wait", 3, 0, 60);
        if (wait > 0) await Task.Delay(TimeSpan.FromSeconds(wait), execution.CancellationToken).ConfigureAwait(false);
        var endpoint = execution.Option("dnslog-check-url").Trim();
        if (endpoint.Length > 0)
        {
            endpoint = endpoint.Replace("{token}", Token, StringComparison.OrdinalIgnoreCase)
                .Replace("{domain}", Uri.EscapeDataString(Domain), StringComparison.OrdinalIgnoreCase);
            var response = await execution.GetAsync(endpoint, redirects: true).ConfigureAwait(false);
            var observed = response.IsSuccess && response.Text.Contains(Token, StringComparison.OrdinalIgnoreCase);
            return (observed, PocText.Excerpt(response.Text));
        }
        try
        {
            var addresses = await System.Net.Dns.GetHostAddressesAsync(Domain, execution.CancellationToken).ConfigureAwait(false);
            return (addresses.Length > 0, string.Join(", ", addresses.Select(address => address.ToString())));
        }
        catch (SocketException error)
        {
            return (false, error.Message);
        }
    }
}

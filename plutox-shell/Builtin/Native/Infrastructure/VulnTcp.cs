using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>有超时与取消语义的小型异步 TCP/TLS 协议基元。</summary>
internal static class VulnTcp
{
    public static CancellationTokenSource Timeout(int seconds, CancellationToken cancellationToken)
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(seconds, 1, 300)));
        return timeout;
    }

    public static async Task<TcpClient> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            client.NoDelay = true;
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public static async Task<SslStream> TlsAsync(Stream inner, string host, CancellationToken cancellationToken)
    {
        var tls = new SslStream(inner, false, static (_, _, _, _) => true);
        try
        {
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.None,
                CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
            }, cancellationToken).ConfigureAwait(false);
            return tls;
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public static Task WriteAsciiAsync(Stream stream, string text, CancellationToken cancellationToken) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(text), cancellationToken).AsTask();

    public static Task WriteUtf8Async(Stream stream, string text, CancellationToken cancellationToken) =>
        stream.WriteAsync(Encoding.UTF8.GetBytes(text), cancellationToken).AsTask();

    public static async Task<string?> ReadLineAsync(Stream stream, int maximumBytes, CancellationToken cancellationToken)
    {
        using var line = new MemoryStream();
        var buffer = new byte[1];
        while (line.Length < maximumBytes)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0) return line.Length == 0 ? null : Encoding.UTF8.GetString(line.ToArray()).TrimEnd('\r', '\n');
            if (buffer[0] == (byte)'\n') break;
            line.WriteByte(buffer[0]);
        }
        return Encoding.UTF8.GetString(line.ToArray()).TrimEnd('\r');
    }

    public static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        var data = new byte[count];
        var offset = 0;
        while (offset < count)
        {
            var read = await stream.ReadAsync(data.AsMemory(offset, count - offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException($"协议连接提前关闭，尚需 {count - offset} 字节");
            offset += read;
        }
        return data;
    }

    public static async Task<byte[]> ReadOnceAsync(Stream stream, int maximumBytes, CancellationToken cancellationToken)
    {
        var buffer = new byte[Math.Clamp(maximumBytes, 1, 1024 * 1024)];
        var count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        return count == 0 ? [] : buffer[..count];
    }

    public static async Task<string> ReadUntilAsync(Stream stream, string[] terminators, int maximumBytes, CancellationToken cancellationToken)
    {
        using var content = new MemoryStream();
        var buffer = new byte[1];
        while (content.Length < maximumBytes)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            content.WriteByte(buffer[0]);
            var text = Encoding.ASCII.GetString(content.ToArray());
            if (terminators.Any(end => text.Contains(end, StringComparison.OrdinalIgnoreCase))) return text;
        }
        return Encoding.ASCII.GetString(content.ToArray());
    }

    public static string Ascii(byte[] bytes) => Encoding.ASCII.GetString(bytes);
    public static string Utf8(byte[] bytes) => Encoding.UTF8.GetString(bytes);
}

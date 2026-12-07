using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>最小 svnserve ra_svn 2.0/CRAM-MD5 客户端，用于验证凭据并读取最新版本号。</summary>
internal static class VulnSvnClient
{
    public static async Task<string> BannerAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        return await VulnTcp.ReadLineAsync(stream, 65536, timeout.Token).ConfigureAwait(false)
            ?? throw new EndOfStreamException("SVN 服务未返回 ra_svn 能力横幅");
    }

    public static async Task<VulnSvnAuthResult> AuthenticateAsync(string host, int port, string username, string password,
        int timeoutSeconds, CancellationToken cancellationToken)
    {
        if (username.Any(char.IsWhiteSpace) || username.Contains('\r') || username.Contains('\n'))
            throw new InvalidOperationException("SVN CRAM-MD5 用户名不能包含空白字符");
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var greeting = await ReadTuple(stream, timeout.Token).ConfigureAwait(false);
        if (!greeting.StartsWith("( success", StringComparison.OrdinalIgnoreCase))
            throw new IOException("SVN 初始能力响应无效：" + greeting);
        await VulnTcp.WriteAsciiAsync(stream, "( 2 2 ( ) ( ) )\n", timeout.Token).ConfigureAwait(false);
        var authRequest = await ReadTuple(stream, timeout.Token).ConfigureAwait(false);
        if (!authRequest.Contains("CRAM-MD5", StringComparison.OrdinalIgnoreCase))
            return new VulnSvnAuthResult(false, false, false, "服务未提供 CRAM-MD5：" + authRequest);
        await VulnTcp.WriteAsciiAsync(stream, "( CRAM-MD5 ( ) )\n", timeout.Token).ConfigureAwait(false);
        var challenge = await VulnTcp.ReadLineAsync(stream, 8192, timeout.Token).ConfigureAwait(false)
            ?? throw new EndOfStreamException("SVN 未返回 CRAM-MD5 challenge");
        if (challenge.StartsWith("( failure", StringComparison.OrdinalIgnoreCase))
            return new VulnSvnAuthResult(false, false, true, challenge);
        using var hmac = new HMACMD5(Encoding.UTF8.GetBytes(password));
        var digest = hmac.ComputeHash(Encoding.ASCII.GetBytes(challenge.Trim()));
        var response = username + " " + Convert.ToHexString(digest).ToLowerInvariant();
        await VulnTcp.WriteAsciiAsync(stream, response + "\n", timeout.Token).ConfigureAwait(false);
        var authentication = await ReadTuple(stream, timeout.Token).ConfigureAwait(false);
        if (!authentication.StartsWith("( success", StringComparison.OrdinalIgnoreCase))
            return new VulnSvnAuthResult(false, false, true, "CRAM-MD5 认证失败：" + authentication);

        var authority = host.Contains(':') && !host.StartsWith('[') ? "[" + host + "]" : host;
        await VulnTcp.WriteAsciiAsync(stream, $"( svn://{authority}/ ( ) )\n", timeout.Token).ConfigureAwait(false);
        var repository = await ReadTuple(stream, timeout.Token).ConfigureAwait(false);
        if (!repository.StartsWith("( success", StringComparison.OrdinalIgnoreCase))
            return new VulnSvnAuthResult(false, false, false, "凭据已接受，但根仓库 info 失败：" + repository);
        await VulnTcp.WriteAsciiAsync(stream, "( get-latest-rev ( ) )\n", timeout.Token).ConfigureAwait(false);
        var latest = await ReadTuple(stream, timeout.Token).ConfigureAwait(false);
        return latest.StartsWith("( success", StringComparison.OrdinalIgnoreCase)
            ? new VulnSvnAuthResult(true, false, false, "CRAM-MD5 成功且 get-latest-rev 成功：" + latest)
            : new VulnSvnAuthResult(false, false, false, "凭据已接受，但 get-latest-rev 失败：" + latest);
    }

    private static async Task<string> ReadTuple(NetworkStream stream, CancellationToken cancellationToken)
    {
        var value = await VulnTcp.ReadLineAsync(stream, 1024 * 1024, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("SVN 协议连接提前关闭");
        return value.Trim();
    }
}

internal sealed record VulnSvnAuthResult(bool Success, bool AnonymousOnly, bool AuthenticationFailure, string Evidence);

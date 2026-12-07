using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

internal static class VulnFtpClient
{
    public static async Task<VulnFtpResult> LoginAsync(string host, int port, string username, string password,
        int timeoutSeconds, CancellationToken cancellationToken)
    {
        ValidateCredential(username);
        ValidateCredential(password);
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var banner = await ReadReplyAsync(stream, timeout.Token).ConfigureAwait(false);
        if (banner.Code != 220) throw new IOException("FTP 服务未返回 220 横幅：" + banner.Text);
        await VulnTcp.WriteUtf8Async(stream, "USER " + username + "\r\n", timeout.Token).ConfigureAwait(false);
        var user = await ReadReplyAsync(stream, timeout.Token).ConfigureAwait(false);
        if (user.Code == 230)
        {
            await VulnTcp.WriteAsciiAsync(stream, "QUIT\r\n", timeout.Token).ConfigureAwait(false);
            return new VulnFtpResult(true, false, banner.Text, user.Text);
        }
        if (user.Code != 331) return new VulnFtpResult(false, true, banner.Text, user.Text);
        await VulnTcp.WriteUtf8Async(stream, "PASS " + password + "\r\n", timeout.Token).ConfigureAwait(false);
        var pass = await ReadReplyAsync(stream, timeout.Token).ConfigureAwait(false);
        if (pass.Code == 230) await VulnTcp.WriteAsciiAsync(stream, "QUIT\r\n", timeout.Token).ConfigureAwait(false);
        return new VulnFtpResult(pass.Code == 230, pass.Code is 430 or 500 or 501 or 503 or 530 or 532 or 550,
            banner.Text, pass.Text);
    }

    public static async Task<string> BannerAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        return (await ReadReplyAsync(stream, timeout.Token).ConfigureAwait(false)).Text;
    }

    private static async Task<VulnFtpReply> ReadReplyAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var lines = new List<string>();
        var first = await VulnTcp.ReadLineAsync(stream, 8192, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("FTP 未返回响应");
        lines.Add(first);
        if (first.Length < 3 || !int.TryParse(first.AsSpan(0, 3), NumberStyles.None, CultureInfo.InvariantCulture, out var code))
            throw new IOException("FTP 响应格式无效：" + first);
        if (first.Length > 3 && first[3] == '-')
        {
            var prefix = code.ToString(CultureInfo.InvariantCulture) + " ";
            while (true)
            {
                var line = await VulnTcp.ReadLineAsync(stream, 8192, cancellationToken).ConfigureAwait(false)
                    ?? throw new EndOfStreamException("FTP 多行响应提前结束");
                lines.Add(line);
                if (line.StartsWith(prefix, StringComparison.Ordinal)) break;
            }
        }
        return new VulnFtpReply(code, string.Join(" | ", lines));
    }

    private static void ValidateCredential(string value)
    {
        if (value.Contains('\r') || value.Contains('\n')) throw new InvalidOperationException("FTP 凭据包含非法换行");
    }
}

internal sealed record VulnFtpReply(int Code, string Text);
internal sealed record VulnFtpResult(bool Success, bool AuthenticationFailure, string Banner, string Evidence);

internal static class VulnRedisClient
{
    public static async Task<VulnRedisReply> ExecuteAsync(string host, int port, int timeoutSeconds,
        CancellationToken cancellationToken, params string[] arguments)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var payload = new MemoryStream();
        void Write(string text) => payload.Write(Encoding.UTF8.GetBytes(text));
        Write("*" + arguments.Length.ToString(CultureInfo.InvariantCulture) + "\r\n");
        foreach (var argument in arguments)
        {
            var bytes = Encoding.UTF8.GetBytes(argument);
            Write("$" + bytes.Length.ToString(CultureInfo.InvariantCulture) + "\r\n");
            payload.Write(bytes);
            Write("\r\n");
        }
        await stream.WriteAsync(payload.ToArray(), timeout.Token).ConfigureAwait(false);
        return await ReadReplyAsync(stream, 0, timeout.Token).ConfigureAwait(false);
    }

    private static async Task<VulnRedisReply> ReadReplyAsync(NetworkStream stream, int depth, CancellationToken cancellationToken)
    {
        if (depth > 8) throw new IOException("Redis RESP 嵌套过深");
        var prefix = await VulnTcp.ReadExactlyAsync(stream, 1, cancellationToken).ConfigureAwait(false);
        var line = await VulnTcp.ReadLineAsync(stream, 1024 * 1024, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("Redis RESP 响应不完整");
        switch ((char)prefix[0])
        {
            case '+': return new VulnRedisReply("simple", line, false);
            case '-': return new VulnRedisReply("error", line, true);
            case ':': return new VulnRedisReply("integer", line, false);
            case '$':
            {
                var length = int.Parse(line, CultureInfo.InvariantCulture);
                if (length < 0) return new VulnRedisReply("bulk", "", false);
                var data = await VulnTcp.ReadExactlyAsync(stream, length + 2, cancellationToken).ConfigureAwait(false);
                return new VulnRedisReply("bulk", Encoding.UTF8.GetString(data, 0, length), false);
            }
            case '*':
            {
                var length = int.Parse(line, CultureInfo.InvariantCulture);
                if (length < 0 || length > 10000) throw new IOException("Redis RESP 数组长度无效");
                var values = new List<string>();
                for (var i = 0; i < length; i++)
                    values.Add((await ReadReplyAsync(stream, depth + 1, cancellationToken).ConfigureAwait(false)).Text);
                return new VulnRedisReply("array", string.Join(" | ", values), false);
            }
            default: throw new IOException("未知 Redis RESP 类型：" + (char)prefix[0]);
        }
    }
}

internal sealed record VulnRedisReply(string Type, string Text, bool IsError);

internal static class VulnRsyncClient
{
    public static async Task<VulnRsyncResult> ListModulesAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var greeting = await VulnTcp.ReadLineAsync(stream, 1024, timeout.Token).ConfigureAwait(false)
            ?? throw new EndOfStreamException("Rsync 未返回 @RSYNCD 握手");
        if (!greeting.StartsWith("@RSYNCD:", StringComparison.Ordinal))
            throw new IOException("Rsync 握手格式无效：" + greeting);
        var version = greeting.Contains("31.", StringComparison.Ordinal) ? "31.0" : "30.0";
        await VulnTcp.WriteAsciiAsync(stream, $"@RSYNCD: {version}\n", timeout.Token).ConfigureAwait(false);
        var first = await VulnTcp.ReadLineAsync(stream, 8192, timeout.Token).ConfigureAwait(false)
            ?? throw new EndOfStreamException("Rsync 握手后连接关闭");
        if (first.StartsWith("@ERROR", StringComparison.Ordinal)) return new VulnRsyncResult([], greeting + " | " + first, false);
        var lines = new List<string>();
        if (first.StartsWith("@RSYNCD: OK", StringComparison.Ordinal))
            await VulnTcp.WriteAsciiAsync(stream, "\n", timeout.Token).ConfigureAwait(false);
        else if (!first.StartsWith("@RSYNCD: EXIT", StringComparison.Ordinal)) lines.Add(first);
        for (var i = 0; i < 256; i++)
        {
            var line = await VulnTcp.ReadLineAsync(stream, 8192, timeout.Token).ConfigureAwait(false);
            if (line is null || line.StartsWith("@RSYNCD: EXIT", StringComparison.Ordinal)) break;
            if (line.StartsWith("@ERROR", StringComparison.Ordinal)) return new VulnRsyncResult([], greeting + " | " + line, false);
            if (line.Length > 0 && !line.StartsWith("@RSYNCD:", StringComparison.Ordinal)) lines.Add(line);
        }
        var modules = lines.Select(line => line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0])
            .Where(line => line.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return new VulnRsyncResult(modules, greeting + " | " + string.Join(" | ", lines), modules.Length > 0);
    }
}

internal sealed record VulnRsyncResult(IReadOnlyList<string> Modules, string Evidence, bool Success);

internal static class VulnLdapClient
{
    public static async Task<VulnLdapResult> AnonymousBindAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        // LDAPMessage(messageID=1, bindRequest(version=3, name="", simple=""))。
        byte[] request = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00];
        await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
        var response = await VulnTcp.ReadOnceAsync(stream, 8192, timeout.Token).ConfigureAwait(false);
        var bindIndex = Array.IndexOf(response, (byte)0x61);
        if (bindIndex < 0) throw new IOException("LDAP 响应中没有 BindResponse");
        var code = -1;
        for (var i = bindIndex + 1; i < response.Length - 2; i++)
        {
            if (response[i] == 0x0a && response[i + 1] == 0x01)
            {
                code = response[i + 2];
                break;
            }
        }
        if (code < 0) throw new IOException("LDAP BindResponse 缺少 resultCode");
        return new VulnLdapResult(code == 0, code, $"LDAP BindResponse resultCode={code} ({ResultName(code)})");
    }

    private static string ResultName(int code) => code switch
    {
        0 => "success", 1 => "operationsError", 2 => "protocolError", 7 => "authMethodNotSupported",
        48 => "inappropriateAuthentication", 49 => "invalidCredentials", 50 => "insufficientAccessRights",
        53 => "unwillingToPerform", _ => "other",
    };
}

internal sealed record VulnLdapResult(bool Success, int ResultCode, string Evidence);

internal static class VulnMemcachedClient
{
    public static async Task<string> StatsAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        await VulnTcp.WriteAsciiAsync(stream, "stats\r\n", timeout.Token).ConfigureAwait(false);
        var response = await VulnTcp.ReadUntilAsync(stream, ["\r\nEND\r\n", "\nEND\n", "\r\nERROR"], 1024 * 1024, timeout.Token).ConfigureAwait(false);
        if (response.Length == 0) throw new EndOfStreamException("Memcached stats 无响应");
        return response;
    }
}

internal static class VulnVncClient
{
    public static async Task<VulnVncHandshake> HandshakeAsync(string host, int port, int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var banner = VulnTcp.Ascii(await VulnTcp.ReadExactlyAsync(stream, 12, timeout.Token).ConfigureAwait(false));
        if (!banner.StartsWith("RFB ", StringComparison.Ordinal)) throw new IOException("VNC 横幅无效：" + banner);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(NormalizeVersion(banner)), timeout.Token).ConfigureAwait(false);
        var security = await ReadSecurityTypesAsync(stream, banner, timeout.Token).ConfigureAwait(false);
        return new VulnVncHandshake(banner.Trim(), security);
    }

    public static async Task<VulnVncAuthResult> AuthenticateAsync(string host, int port, string password,
        int timeoutSeconds, CancellationToken cancellationToken)
    {
        using var timeout = VulnTcp.Timeout(timeoutSeconds, cancellationToken);
        using var client = await VulnTcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var banner = VulnTcp.Ascii(await VulnTcp.ReadExactlyAsync(stream, 12, timeout.Token).ConfigureAwait(false));
        if (!banner.StartsWith("RFB ", StringComparison.Ordinal)) throw new IOException("VNC 横幅无效：" + banner);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(NormalizeVersion(banner)), timeout.Token).ConfigureAwait(false);
        var security = await ReadSecurityTypesAsync(stream, banner, timeout.Token).ConfigureAwait(false);
        if (security.Contains((byte)1)) return new VulnVncAuthResult(false, true, false, $"服务声明 None 安全类型；类型 {string.Join(',', security)}");
        if (!security.Contains((byte)2)) return new VulnVncAuthResult(false, false, false, $"服务未声明 VNC Authentication；类型 {string.Join(',', security)}");
        await stream.WriteAsync(new byte[] { 2 }, timeout.Token).ConfigureAwait(false);
        var challenge = await VulnTcp.ReadExactlyAsync(stream, 16, timeout.Token).ConfigureAwait(false);
        await stream.WriteAsync(EncryptChallenge(password, challenge), timeout.Token).ConfigureAwait(false);
        var resultBytes = await VulnTcp.ReadExactlyAsync(stream, 4, timeout.Token).ConfigureAwait(false);
        var result = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(resultBytes);
        if (result == 0) return new VulnVncAuthResult(true, false, false, "RFB SecurityResult=0（认证成功）");
        return new VulnVncAuthResult(false, false, true, $"RFB SecurityResult={result}（认证失败）");
    }

    private static string NormalizeVersion(string banner) => banner.StartsWith("RFB 003.003", StringComparison.Ordinal) ? "RFB 003.003\n" : "RFB 003.008\n";

    private static async Task<byte[]> ReadSecurityTypesAsync(NetworkStream stream, string banner, CancellationToken cancellationToken)
    {
        if (banner.StartsWith("RFB 003.003", StringComparison.Ordinal))
        {
            var data = await VulnTcp.ReadExactlyAsync(stream, 4, cancellationToken).ConfigureAwait(false);
            var type = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data);
            return type == 0 || type > 255 ? [] : [(byte)type];
        }
        var count = (await VulnTcp.ReadExactlyAsync(stream, 1, cancellationToken).ConfigureAwait(false))[0];
        if (count == 0)
        {
            var lengthBytes = await VulnTcp.ReadExactlyAsync(stream, 4, cancellationToken).ConfigureAwait(false);
            var length = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
            if (length > 0 && length <= 4096)
            {
                var reason = await VulnTcp.ReadExactlyAsync(stream, (int)length, cancellationToken).ConfigureAwait(false);
                throw new IOException("VNC 握手失败：" + VulnTcp.Utf8(reason));
            }
            return [];
        }
        return await VulnTcp.ReadExactlyAsync(stream, count, cancellationToken).ConfigureAwait(false);
    }

    private static byte[] EncryptChallenge(string password, byte[] challenge)
    {
        var source = Encoding.UTF8.GetBytes(password);
        var key = new byte[8];
        for (var i = 0; i < key.Length; i++)
        {
            var value = i < source.Length ? source[i] : (byte)0;
            key[i] = ReverseBits(value);
        }
        using var des = DES.Create();
        des.Mode = CipherMode.ECB;
        des.Padding = PaddingMode.None;
        des.Key = key;
        using var encryptor = des.CreateEncryptor();
        return encryptor.TransformFinalBlock(challenge, 0, challenge.Length);
    }

    private static byte ReverseBits(byte value)
    {
        value = (byte)(((value & 0xF0) >> 4) | ((value & 0x0F) << 4));
        value = (byte)(((value & 0xCC) >> 2) | ((value & 0x33) << 2));
        return (byte)(((value & 0xAA) >> 1) | ((value & 0x55) << 1));
    }
}

internal sealed record VulnVncHandshake(string Banner, IReadOnlyList<byte> SecurityTypes);
internal sealed record VulnVncAuthResult(bool Success, bool NoAuthentication, bool AuthenticationFailure, string Evidence);

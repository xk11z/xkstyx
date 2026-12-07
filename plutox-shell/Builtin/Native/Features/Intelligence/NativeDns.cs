using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>本模块需要的 DNS 记录类型，数值遵循 RFC 1035 及后续扩展。</summary>
internal enum DnsRecordType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
}

internal sealed record NativeDnsRecord(string Name, DnsRecordType Type, uint Ttl, string Value);

internal sealed class NativeDnsResult
{
    public int ResponseCode { get; init; }
    public string Server { get; init; } = "";
    public List<NativeDnsRecord> Records { get; } = [];
}

/// <summary>
/// 纯托管 DNS 客户端。常规查询使用 UDP Wire，报文被截断时自动切换 TCP；
/// DoH 使用原生 HTTPS JSON API，不调用 nslookup、dig 或其他外部程序。
/// </summary>
internal static class NativeDns
{
    public static async Task<NativeDnsResult> QueryAsync(string name, DnsRecordType type,
        string? server = null, int timeoutSeconds = 5, CancellationToken cancellationToken = default)
    {
        name = NormalizeName(name);
        IReadOnlyList<IPEndPoint> servers = string.IsNullOrWhiteSpace(server)
            ? DefaultServers()
            : [ParseServer(server)];
        Exception? lastError = null;
        foreach (var remote in servers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var query = BuildQuery(name, type, out var id);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 60)));
                var response = await ExchangeUdpAsync(remote, query, timeout.Token).ConfigureAwait(false);
                if (response.Length >= 4 && (response[3] & 0x02) != 0)
                    response = await ExchangeTcpAsync(remote, query, timeout.Token).ConfigureAwait(false);
                return ParseResponse(response, id, remote.Address.ToString());
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception error) when (error is SocketException or IOException or InvalidDataException or OperationCanceledException)
            {
                lastError = error;
            }
        }
        throw new InvalidOperationException($"DNS 查询失败（{name} {type}）：{lastError?.Message ?? "无可用服务器"}", lastError);
    }

    /// <summary>通过公共服务执行 DoH JSON 查询，保留各节点的状态码和 TTL。</summary>
    public static async Task<NativeDnsResult> QueryDohAsync(string name, DnsRecordType type, string endpoint,
        int timeoutSeconds = 6, CancellationToken cancellationToken = default)
    {
        name = NormalizeName(name);
        var separator = endpoint.Contains('?', StringComparison.Ordinal) ? '&' : '?';
        var url = endpoint + separator + "name=" + Uri.EscapeDataString(name) + "&type=" + ((ushort)type).ToString(CultureInfo.InvariantCulture);
        var response = await NativeHttp.GetAsync(url,
            new Dictionary<string, string> { ["Accept"] = "application/dns-json" },
            false, timeoutSeconds, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is < 200 or >= 300)
            throw new InvalidOperationException($"DoH 返回 HTTP {response.StatusCode}");
        using var document = JsonDocument.Parse(response.Body);
        var root = document.RootElement;
        var result = new NativeDnsResult
        {
            ResponseCode = root.TryGetProperty("Status", out var status) ? status.GetInt32() : 0,
            Server = new Uri(endpoint).Host,
        };
        if (!root.TryGetProperty("Answer", out var answers) || answers.ValueKind != JsonValueKind.Array) return result;
        foreach (var answer in answers.EnumerateArray())
        {
            if (!answer.TryGetProperty("type", out var typeNode)) continue;
            var numericType = typeNode.ValueKind == JsonValueKind.Number && typeNode.TryGetInt32(out var numeric)
                ? numeric
                : 0;
            if (numericType <= 0 || numericType > ushort.MaxValue) continue;
            var recordName = answer.TryGetProperty("name", out var nameNode) ? nameNode.GetString() ?? name : name;
            var value = answer.TryGetProperty("data", out var dataNode) ? dataNode.GetString() ?? "" : "";
            var ttl = answer.TryGetProperty("TTL", out var ttlNode) && ttlNode.TryGetUInt32(out var parsedTtl) ? parsedTtl : 0;
            result.Records.Add(new NativeDnsRecord(recordName.TrimEnd('.'), (DnsRecordType)(ushort)numericType, ttl, value));
        }
        return result;
    }

    public static IReadOnlyList<IPEndPoint> DefaultServers()
    {
        var addresses = new List<IPAddress>();
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var address in adapter.GetIPProperties().DnsAddresses)
                {
                    if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) continue;
                    if (!addresses.Contains(address)) addresses.Add(address);
                }
            }
        }
        catch (NetworkInformationException)
        {
            // 某些受限环境不能读取网卡配置，继续使用下列公共递归服务器。
        }
        foreach (var fallback in new[] { "223.5.5.5", "119.29.29.29", "8.8.8.8", "1.1.1.1" })
        {
            var address = IPAddress.Parse(fallback);
            if (!addresses.Contains(address)) addresses.Add(address);
        }
        return addresses.Select(address => new IPEndPoint(address, 53)).ToArray();
    }

    private static IPEndPoint ParseServer(string server)
    {
        if (Uri.TryCreate(server, UriKind.Absolute, out var uri) && uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
            return new IPEndPoint(IPAddress.Parse(uri.Host), uri.IsDefaultPort ? 53 : uri.Port);
        if (!IPAddress.TryParse(server.Trim('[', ']'), out var address))
            throw new InvalidOperationException($"无效的 DNS 服务器地址：{server}");
        return new IPEndPoint(address, 53);
    }

    private static byte[] BuildQuery(string name, DnsRecordType type, out ushort id)
    {
        id = (ushort)Random.Shared.Next(0, 65536);
        using var stream = new MemoryStream(512);
        WriteUInt16(stream, id);
        WriteUInt16(stream, 0x0100); // RD=1，要求递归查询。
        WriteUInt16(stream, 1);
        WriteUInt16(stream, 0);
        WriteUInt16(stream, 0);
        WriteUInt16(stream, 0);
        foreach (var label in name.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var ascii = new IdnMapping().GetAscii(label);
            var bytes = Encoding.ASCII.GetBytes(ascii);
            if (bytes.Length is 0 or > 63) throw new InvalidOperationException("DNS 标签长度无效");
            stream.WriteByte((byte)bytes.Length);
            stream.Write(bytes);
        }
        stream.WriteByte(0);
        WriteUInt16(stream, (ushort)type);
        WriteUInt16(stream, 1); // IN
        return stream.ToArray();
    }

    private static async Task<byte[]> ExchangeUdpAsync(IPEndPoint remote, byte[] query, CancellationToken cancellationToken)
    {
        using var socket = new Socket(remote.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(remote, cancellationToken).ConfigureAwait(false);
        await socket.SendAsync(query, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        var buffer = new byte[8192];
        var length = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        return buffer[..length];
    }

    private static async Task<byte[]> ExchangeTcpAsync(IPEndPoint remote, byte[] query, CancellationToken cancellationToken)
    {
        using var client = new TcpClient(remote.AddressFamily);
        await client.ConnectAsync(remote.Address, remote.Port, cancellationToken).ConfigureAwait(false);
        var stream = client.GetStream();
        var prefix = new byte[2];
        prefix[0] = (byte)(query.Length >> 8);
        prefix[1] = (byte)query.Length;
        await stream.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(query, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(prefix, cancellationToken).ConfigureAwait(false);
        var length = (prefix[0] << 8) | prefix[1];
        if (length < 12) throw new InvalidDataException("DNS TCP 响应长度无效");
        var response = new byte[length];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    private static NativeDnsResult ParseResponse(byte[] message, ushort expectedId, string server)
    {
        if (message.Length < 12) throw new InvalidDataException("DNS 响应过短");
        var id = ReadUInt16(message, 0);
        if (id != expectedId) throw new InvalidDataException("DNS 响应标识不匹配");
        var flags = ReadUInt16(message, 2);
        if ((flags & 0x8000) == 0) throw new InvalidDataException("收到的不是 DNS 响应报文");
        var questions = ReadUInt16(message, 4);
        var answers = ReadUInt16(message, 6);
        var authorities = ReadUInt16(message, 8);
        var additional = ReadUInt16(message, 10);
        var offset = 12;
        for (var i = 0; i < questions; i++)
        {
            ReadName(message, ref offset);
            Ensure(message, offset, 4);
            offset += 4;
        }

        var result = new NativeDnsResult { ResponseCode = flags & 0x000f, Server = server };
        var total = answers + authorities + additional;
        for (var i = 0; i < total; i++)
        {
            var name = ReadName(message, ref offset);
            Ensure(message, offset, 10);
            var type = (DnsRecordType)ReadUInt16(message, offset);
            offset += 2;
            offset += 2; // CLASS
            var ttl = (uint)((message[offset] << 24) | (message[offset + 1] << 16) | (message[offset + 2] << 8) | message[offset + 3]);
            offset += 4;
            var dataLength = ReadUInt16(message, offset);
            offset += 2;
            Ensure(message, offset, dataLength);
            var dataStart = offset;
            var dataEnd = offset + dataLength;
            var value = ReadRecordData(message, type, dataStart, dataLength);
            offset = dataEnd;
            if (i < answers)
                result.Records.Add(new NativeDnsRecord(name, type, ttl, value));
            if (dataStart > message.Length) throw new InvalidDataException("DNS 资源记录越界");
        }
        return result;
    }

    private static string ReadRecordData(byte[] message, DnsRecordType type, int start, int length)
    {
        var end = start + length;
        switch (type)
        {
            case DnsRecordType.A when length == 4:
                return new IPAddress(message.AsSpan(start, 4)).ToString();
            case DnsRecordType.AAAA when length == 16:
                return new IPAddress(message.AsSpan(start, 16)).ToString();
            case DnsRecordType.NS:
            case DnsRecordType.CNAME:
            case DnsRecordType.PTR:
            {
                var offset = start;
                return ReadName(message, ref offset);
            }
            case DnsRecordType.MX:
            {
                if (length < 3) return Convert.ToHexString(message, start, length);
                var preference = ReadUInt16(message, start);
                var offset = start + 2;
                return $"{preference} {ReadName(message, ref offset)}";
            }
            case DnsRecordType.SOA:
            {
                var offset = start;
                var primary = ReadName(message, ref offset);
                var mailbox = ReadName(message, ref offset);
                Ensure(message, offset, 20);
                var serial = ReadUInt32(message, offset);
                var refresh = ReadUInt32(message, offset + 4);
                var retry = ReadUInt32(message, offset + 8);
                var expire = ReadUInt32(message, offset + 12);
                var minimum = ReadUInt32(message, offset + 16);
                return $"{primary} {mailbox} 序列号:{serial} 刷新:{refresh} 重试:{retry} 过期:{expire} 最小TTL:{minimum}";
            }
            case DnsRecordType.TXT:
            {
                var parts = new List<string>();
                var offset = start;
                while (offset < end)
                {
                    var size = message[offset++];
                    if (offset + size > end) throw new InvalidDataException("DNS TXT 字符数组越界");
                    parts.Add(Encoding.UTF8.GetString(message, offset, size));
                    offset += size;
                }
                return string.Concat(parts);
            }
            case DnsRecordType.SRV:
            {
                if (length < 7) return Convert.ToHexString(message, start, length);
                var priority = ReadUInt16(message, start);
                var weight = ReadUInt16(message, start + 2);
                var port = ReadUInt16(message, start + 4);
                var offset = start + 6;
                return $"优先级:{priority} 权重:{weight} 端口:{port} 目标:{ReadName(message, ref offset)}";
            }
            default:
                return Convert.ToHexString(message, start, length);
        }
    }

    private static string ReadName(byte[] message, ref int offset)
    {
        var labels = new List<string>();
        var current = offset;
        int? resumedOffset = null;
        var jumps = 0;
        while (true)
        {
            Ensure(message, current, 1);
            var length = message[current++];
            if (length == 0)
            {
                offset = resumedOffset ?? current;
                return labels.Count == 0 ? "." : string.Join('.', labels);
            }
            if ((length & 0xc0) == 0xc0)
            {
                Ensure(message, current, 1);
                var pointer = ((length & 0x3f) << 8) | message[current++];
                resumedOffset ??= current;
                if (pointer >= message.Length || ++jumps > 32) throw new InvalidDataException("DNS 名称压缩指针无效或形成循环");
                current = pointer;
                continue;
            }
            if ((length & 0xc0) != 0 || length > 63) throw new InvalidDataException("DNS 标签标记无效");
            Ensure(message, current, length);
            var ascii = Encoding.ASCII.GetString(message, current, length);
            try { labels.Add(new IdnMapping().GetUnicode(ascii)); }
            catch (ArgumentException) { labels.Add(ascii); }
            current += length;
            if (labels.Count > 127) throw new InvalidDataException("DNS 名称过长");
        }
    }

    private static string NormalizeName(string name)
    {
        name = name.Trim().TrimEnd('.');
        if (name.Length is 0 or > 253 || name.Any(char.IsWhiteSpace)) throw new InvalidOperationException("DNS 名称无效");
        return name;
    }

    private static void Ensure(byte[] data, int offset, int count)
    {
        if (offset < 0 || count < 0 || offset > data.Length - count) throw new InvalidDataException("DNS 报文存在截断或越界字段");
    }

    private static ushort ReadUInt16(byte[] data, int offset)
    {
        Ensure(data, offset, 2);
        return (ushort)((data[offset] << 8) | data[offset + 1]);
    }

    private static uint ReadUInt32(byte[] data, int offset)
    {
        Ensure(data, offset, 4);
        return ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16) | ((uint)data[offset + 2] << 8) | data[offset + 3];
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }
}

using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Intelligence;

/// <summary>IP 信息收集、Web 发现和原生 Socket 端口扫描。</summary>
public sealed class IpFeature : INativeFeature
{
    private static readonly int[] Ports =
    [
        21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 135, 139, 143, 161,
        389, 443, 445, 465, 512, 513, 514, 587, 631, 636, 873, 902, 990,
        993, 995, 1080, 1099, 1433, 1434, 1521, 1723, 2049, 2082, 2083, 2181,
        2222, 2375, 2376, 2379, 2380, 3000, 3128, 3306, 3389, 3690, 4440, 4848, 5000, 5432,
        5672, 5900, 5984, 6082, 6379, 7001, 8000, 8080, 8081, 8088, 8443, 8888, 9000,
        9090, 9200, 9300, 10000, 10250, 11211, 15672, 27017, 27018, 61616,
    ];

    private static readonly int[] WebPorts = [80, 443, 8080, 81, 8081, 7001, 8000, 8088, 8888];

    private static readonly Dictionary<int, string> ServiceMap = new()
    {
        [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP", [53] = "DNS", [80] = "HTTP",
        [443] = "HTTPS", [110] = "POP3", [139] = "NetBIOS", [143] = "IMAP", [445] = "SMB",
        [3306] = "MySQL", [3389] = "RDP", [5900] = "VNC", [6379] = "Redis", [8080] = "HTTP代理",
        [27017] = "MongoDB", [5432] = "PostgreSQL", [9200] = "Elasticsearch",
    };

    /// <summary>敏感端口风险表：等级 high/medium/info 与对应说明，用于端口扫描结果标注。</summary>
    private static readonly Dictionary<int, (string Level, string Note)> SensitivePorts = new()
    {
        [21] = ("medium", "FTP 明文传输，可能存在匿名登录"),
        [23] = ("medium", "Telnet 明文传输，凭据可被嗅探"),
        [445] = ("medium", "SMB 文件共享，注意远程代码执行漏洞"),
        [873] = ("high", "Rsync 未授权访问，可同步或下载文件"),
        [1433] = ("medium", "MSSQL 数据库，注意弱口令与 SA 账户"),
        [2049] = ("high", "NFS 未授权挂载，可读取共享目录"),
        [2181] = ("high", "Zookeeper 未授权，可读取节点数据"),
        [2375] = ("high", "Docker API 未加密，未授权可控制宿主机"),
        [2376] = ("high", "Docker API TLS 端口，注意证书与未授权访问"),
        [2379] = ("high", "etcd 客户端端口，未授权可读取或篡改键值"),
        [2380] = ("high", "etcd 对等端口，未授权可加入集群"),
        [3306] = ("medium", "MySQL 数据库，注意弱口令"),
        [5432] = ("medium", "PostgreSQL 数据库，注意弱口令"),
        [5672] = ("medium", "RabbitMQ AMQP 端口，注意默认凭据"),
        [5900] = ("medium", "VNC 远程桌面，注意空口令或弱口令"),
        [6379] = ("high", "Redis 未授权访问，可写入公钥或计划任务"),
        [7001] = ("high", "WebLogic 管理端口，注意反序列化漏洞"),
        [8080] = ("info", "常见 Web 管理后台端口"),
        [8081] = ("info", "常见 Web 管理后台端口"),
        [8443] = ("info", "常见 HTTPS 管理后台端口"),
        [9000] = ("info", "常见 Web 管理后台端口"),
        [9200] = ("high", "Elasticsearch HTTP 端口，未授权可读写索引"),
        [9300] = ("high", "Elasticsearch 传输端口，未授权可访问集群"),
        [10250] = ("high", "Kubelet API 未授权，可执行命令"),
        [11211] = ("high", "Memcached 未授权访问，可读取缓存数据"),
        [15672] = ("high", "RabbitMQ 管理后台，注意默认凭据"),
        [27017] = ("high", "MongoDB 未授权访问，可读取数据库"),
        [27018] = ("high", "MongoDB 分片端口，未授权访问"),
        [61616] = ("high", "ActiveMQ OpenWire 端口，注意反序列化漏洞"),
    };

    private static readonly (string Service, byte[] Signature, bool Prefix)[] ServiceSignatures =
    [
        ("ssh", "SSH-"u8.ToArray(), true),
        ("http", "HTTP/1.1"u8.ToArray(), false),
        ("http", "HTTP/1.0"u8.ToArray(), false),
        ("ftp", "220"u8.ToArray(), true),
        ("mysql", "mysql_native_password"u8.ToArray(), false),
        ("redis", "-ERR unknown command"u8.ToArray(), false),
        ("memcached", "ERROR\r\n"u8.ToArray(), true),
        ("rsync", "@RSYNCD:"u8.ToArray(), true),
        ("postgres", "Invalid packet length"u8.ToArray(), false),
        ("db2", "SQLDB2RA"u8.ToArray(), false),
        ("finger", "Login name: "u8.ToArray(), false),
        ("https", "Location: https"u8.ToArray(), false),
        ("backdoor", "GET: command"u8.ToArray(), false),
        ("backdoor", "Microsoft Windows"u8.ToArray(), true),
        ("smb", [0xff, 0x53, 0x4d, 0x42], false),
        ("netbios", [0x79, 0x08], true),
        ("rdp", [0x03, 0x00, 0x00, 0x0b], true),
        ("rdp", [0x03, 0x00, 0x00, 0x11], true),
        ("msrpc", [0x05, 0x00, 0x0d, 0x03], true),
        ("ldap", [0x30, 0x0c, 0x02, 0x01, 0x01, 0x61], true),
    ];

    private sealed record WebService(string Url, string Protocol, int Port, int StatusCode, string Server, string Title, string FinalUrl);
    private sealed record OpenPort(int Port, string Service, string Banner);

    public string Id => "ip";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var mode = IntelligenceShared.Option(request, "mode", "ip-mode", "full").Trim().ToLowerInvariant();
        if (mode is not ("base" or "domain" or "rdap" or "web_discovery" or "geo" or "port_scan" or "full"))
            throw new InvalidOperationException("IP 收集模块应为 base、domain、rdap、web_discovery、geo、port_scan 或 full");
        if (!IPAddress.TryParse(request.Target.Trim(), out var origin)) throw new InvalidOperationException("请输入有效 IP 地址");
        var range = NormalizeRange(IntelligenceShared.Option(request, "range", "scan_range", "single"));
        if (range != "single" && origin.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidOperationException("CIDR、B 段和 A 段范围仅支持 IPv4");
        var total = RangeSize(range);
        var threads = request.OptionInt("threads", request.OptionInt("t", 10, 1, 100), 1, 100);
        if (total > 10000) threads = Math.Min(threads, 50);
        var timeout = request.OptionInt("timeout", 5, 1, 30);
        var rate = request.OptionInt("rate", 0, 0, 5000);
        var maxRecords = request.OptionInt("max_records", 10000, 100, 100000);
        var ports = ParsePorts(request.Option("ports"), Ports);
        var webPorts = ParsePorts(request.Option("web_ports"), WebPorts);
        var result = new NativeScanResult();
        var resultLock = new object();
        long processed = 0;
        long emitted = 0;
        long retained = 0;

        var channel = Channel.CreateBounded<NativeScanRecord>(new BoundedChannelOptions(Math.Max(64, threads * 4))
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        using var execution = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        // 输出 API 会同步枚举记录，独立调度可避免有界通道在启动时相互等待。
        var csvTask = Task.Run(() => NativeOutput.WriteCsvAsync(request, context, $"ip_{mode}",
            ["模块", "目标", "标题", "值", "状态", "详情", "结构化数据"],
            ReadCsvRows(channel.Reader, execution.Token), execution.Token), execution.Token);
        _ = csvTask.ContinueWith(_ => execution.Cancel(), CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        context.Progress(2, $"开始 {range} 范围扫描，共 {total.ToString(CultureInfo.InvariantCulture)} 个地址，{threads} 个并发任务");
        context.Log($"IP 模块 {mode}，范围 {range}，地址流式生成，CSV 实时写入");

        if (rate > 0)
            context.Log($"已启用限速：每秒最多 {rate} 个地址，避免触发目标侧封禁", "info");
        var pace = rate > 0 ? TimeSpan.FromSeconds(1.0 / rate) : TimeSpan.Zero;
        var paceLock = new object();
        var nextSlot = DateTime.UtcNow;
        try
        {
            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = threads,
                CancellationToken = execution.Token,
            };
            await Parallel.ForEachAsync(EnumerateAddresses(origin, range, execution.Token), options,
                async (address, token) =>
                {
                    if (pace > TimeSpan.Zero)
                    {
                        TimeSpan wait;
                        lock (paceLock)
                        {
                            var now = DateTime.UtcNow;
                            if (nextSlot < now) nextSlot = now;
                            wait = nextSlot - now;
                            nextSlot += pace;
                        }
                        if (wait > TimeSpan.Zero) await Task.Delay(wait, token).ConfigureAwait(false);
                    }
                    var records = await ScanAddressAsync(address, mode, threads, timeout, ports, webPorts, token).ConfigureAwait(false);
                    foreach (var record in records)
                    {
                        await channel.Writer.WriteAsync(record, token).ConfigureAwait(false);
                        var current = Interlocked.Increment(ref emitted);
                        if (current <= maxRecords)
                        {
                            lock (resultLock)
                            {
                                result.Records.Add(record);
                                retained++;
                            }
                        }
                    }
                    var done = Interlocked.Increment(ref processed);
                    if (done == total || done % (total > 10000 ? 100 : 1) == 0)
                        context.Progress(2 + (int)(done * 93 / total), $"已完成 {done}/{total}：{address}");
                }).ConfigureAwait(false);

            var omitted = emitted - retained;
            if (omitted > 0)
            {
                var notice = Make("结果记录限制", $"另有 {omitted} 条结构化记录未载入界面", "info",
                    "完整结果已全部写入 CSV；可调整 max_records（上限 100000）", mode, origin.ToString());
                await channel.Writer.WriteAsync(notice, execution.Token).ConfigureAwait(false);
                lock (resultLock) result.Records.Add(notice);
            }
            channel.Writer.Complete();
            var path = await csvTask.ConfigureAwait(false);
            result.Files.Add(path);
            result.Summary = $"IP {mode} 扫描完成：{processed}/{total} 个地址，{emitted} 条记录，{threads} 个并发任务";
            context.Progress(100, result.Summary);
            context.Log($"扫描结果已保存：{path}", "success");
            return result;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && csvTask.IsFaulted)
        {
            // CSV 写入失败会取消扫描，此处重新抛出原始写入异常而非误报为用户取消。
            await csvTask.ConfigureAwait(false);
            throw;
        }
        finally
        {
            channel.Writer.TryComplete();
            if (!csvTask.IsCompletedSuccessfully)
            {
                try { await csvTask.ConfigureAwait(false); }
                catch when (!cancellationToken.IsCancellationRequested) { }
            }
        }
    }

    private static int[] ParsePorts(string value, int[] fallback)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var ports = value.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(item => int.TryParse(item, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
                ? port
                : throw new InvalidOperationException($"无效端口：{item}"))
            .Distinct().Take(256).ToArray();
        if (ports.Length == 0) throw new InvalidOperationException("端口列表不能为空");
        return ports;
    }

    private static string NormalizeRange(string range) => range.Trim().ToLowerInvariant() switch
    {
        "single" => "single",
        "cidr" or "c" or "c_segment" => "cidr",
        "b" or "b_segment" => "b",
        "a" or "a_segment" => "a",
        _ => throw new InvalidOperationException("扫描范围应为 single、cidr、b 或 a"),
    };

    private static long RangeSize(string range) => range switch
    {
        "single" => 1,
        "cidr" => 255,
        "b" => 255L * 255,
        "a" => 255L * 255 * 255,
        _ => 1,
    };

    /// <summary>逐项生成地址，绝不把 A/B 网段展开为 List 或数组。</summary>
    private static IEnumerable<IPAddress> EnumerateAddresses(IPAddress origin, string range, CancellationToken cancellationToken)
    {
        if (range == "single")
        {
            yield return origin;
            yield break;
        }
        var b = origin.GetAddressBytes();
        if (range == "cidr")
        {
            for (var d = 1; d <= 255; d++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return new IPAddress([b[0], b[1], b[2], (byte)d]);
            }
            yield break;
        }
        if (range == "b")
        {
            for (var c = 1; c <= 255; c++)
            for (var d = 1; d <= 255; d++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return new IPAddress([b[0], b[1], (byte)c, (byte)d]);
            }
            yield break;
        }
        for (var second = 1; second <= 255; second++)
        for (var third = 1; third <= 255; third++)
        for (var fourth = 1; fourth <= 255; fourth++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return new IPAddress([b[0], (byte)second, (byte)third, (byte)fourth]);
        }
    }

    private static async Task<List<NativeScanRecord>> ScanAddressAsync(IPAddress address, string mode, int threads,
        int timeoutSeconds, int[] ports, int[] webPorts, CancellationToken cancellationToken)
    {
        var records = new List<NativeScanRecord>();
        var target = address.ToString();
        JsonObject? geo = null;
        string geoError = "";
        if (mode is "base" or "rdap" or "geo" or "full")
        {
            try
            {
                geo = await IntelligenceShared.QueryIpWhoAsync(address, timeoutSeconds, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception error) { geoError = error.Message; }
        }

        try
        {
            switch (mode)
            {
                case "base":
                    AddBase(records, address, geo, geoError);
                    break;
                case "domain":
                    await QueryReverseDomains(records, address, timeoutSeconds, cancellationToken).ConfigureAwait(false);
                    break;
                case "rdap":
                    await QueryRdap(records, address, geo, timeoutSeconds, cancellationToken).ConfigureAwait(false);
                    break;
                case "web_discovery":
                    await DiscoverWeb(records, address, webPorts, timeoutSeconds, cancellationToken).ConfigureAwait(false);
                    break;
                case "geo":
                    AddGeo(records, address, geo, geoError, true);
                    break;
                case "port_scan":
                    await ScanPorts(records, address, ports, threads, cancellationToken).ConfigureAwait(false);
                    break;
                case "full":
                    AddBase(records, address, geo, geoError);
                    try { await QueryRdap(records, address, geo, timeoutSeconds, cancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) { throw; }
                    catch (Exception error) { records.Add(Make("RDAP 查询失败", error.Message, "error", "", mode, target)); }
                    await DiscoverWeb(records, address, webPorts.Take(3), timeoutSeconds, cancellationToken).ConfigureAwait(false);
                    await ScanPorts(records, address, ports, Math.Min(10, threads), cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception error)
        {
            records.Add(Make("IP 查询失败", error.Message, "error", mode, mode, target));
        }
        return records;
    }

    private static void AddBase(List<NativeScanRecord> records, IPAddress address, JsonObject? geo, string geoError)
    {
        var target = address.ToString();
        var privateAddress = IntelligenceShared.IsPrivate(address);
        var cdn = IntelligenceShared.MatchCdn(address, geo);
        records.Add(Make("基础信息", privateAddress ? "内网 IP" : "公网 IP", "success",
            IntelligenceShared.IsPublic(address) ? "可路由公网地址" : "私有、保留或特殊用途地址", "base", target));
        records.Add(Make("CDN 检测", cdn.IsCdn ? "检测到 CDN" : "未检测到 CDN", cdn.IsCdn ? "warning" : "success",
            cdn.Reason, "base", target));
        if (!string.IsNullOrWhiteSpace(cdn.Asn) || !string.IsNullOrWhiteSpace(cdn.Organization))
            records.Add(Make("网络信息", $"ASN {IntelligenceShared.Unknown(cdn.Asn)} | {IntelligenceShared.Unknown(cdn.Organization)}",
                "info", "", "base", target));
        AddGeo(records, address, geo, geoError, false);
    }

    private static void AddGeo(List<NativeScanRecord> records, IPAddress address, JsonObject? geo, string error, bool standalone)
    {
        var target = address.ToString();
        if (geo is null)
        {
            records.Add(Make("地理信息", "查询受限或失败", "restricted", error, "geo", target));
            return;
        }
        var country = IntelligenceShared.Unknown(IntelligenceShared.Text(geo["country"]));
        var city = IntelligenceShared.Unknown(IntelligenceShared.Text(geo["city"]));
        var region = IntelligenceShared.Unknown(IntelligenceShared.Text(geo["region"]));
        var latitude = IntelligenceShared.Text(geo["latitude"]);
        var longitude = IntelligenceShared.Text(geo["longitude"]);
        var record = Make("地理信息", $"{country} | {region} | {city}", "success",
            $"纬度 {IntelligenceShared.Unknown(latitude)}，经度 {IntelligenceShared.Unknown(longitude)}", "geo", target);
        record.Data["country_code"] = IntelligenceShared.Text(geo["country_code"]);
        record.Data["latitude"] = latitude;
        record.Data["longitude"] = longitude;
        record.Data["postal"] = IntelligenceShared.Text(geo["postal"]);
        records.Add(record);
        if (standalone)
        {
            var connection = geo["connection"] as JsonObject;
            var timezone = geo["timezone"] as JsonObject;
            records.Add(Make("运营商", IntelligenceShared.Unknown(IntelligenceShared.Text(connection?["isp"])), "info",
                $"ASN {IntelligenceShared.Unknown(IntelligenceShared.Text(connection?["asn"]))}，组织 {IntelligenceShared.Unknown(IntelligenceShared.Text(connection?["org"]))}",
                "geo", target));
            records.Add(Make("时区", IntelligenceShared.Unknown(IntelligenceShared.Text(timezone?["id"])), "info",
                IntelligenceShared.Unknown(IntelligenceShared.Text(timezone?["current_time"]), ""), "geo", target));
        }
    }

    private static async Task QueryReverseDomains(List<NativeScanRecord> records, IPAddress address, int timeout,
        CancellationToken cancellationToken)
    {
        var target = address.ToString();
        var response = await NativeHttp.GetAsync("http://api.webscan.cc/?action=query&ip=" + Uri.EscapeDataString(target),
            null, false, timeout, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is < 200 or >= 300) throw new InvalidOperationException($"关联域名服务返回 HTTP {response.StatusCode}");
        var array = JsonNode.Parse(response.Body) as JsonArray ?? throw new InvalidOperationException("关联域名服务响应不是 JSON 数组");
        if (array.Count == 0)
        {
            records.Add(Make("关联域名", "未查询到绑定域名", "empty", "", "domain", target));
            return;
        }
        foreach (var item in array.OfType<JsonObject>())
        {
            var domain = IntelligenceShared.Unknown(IntelligenceShared.Text(item["domain"]), "");
            if (string.IsNullOrWhiteSpace(domain)) continue;
            var record = Make("关联域名", domain, "success", IntelligenceShared.Text(item["title"]), "domain", target);
            record.Data["domain"] = domain;
            records.Add(record);
        }
        if (records.Count == 0) records.Add(Make("关联域名", "响应中没有有效域名", "empty", "", "domain", target));
    }

    private static async Task QueryRdap(List<NativeScanRecord> records, IPAddress address, JsonObject? geo, int timeout,
        CancellationToken cancellationToken)
    {
        var target = address.ToString();
        var rdap = await IntelligenceShared.QueryRdapAsync("ip", target, Math.Max(timeout, 10), cancellationToken).ConfigureAwait(false);
        var connection = geo?["connection"] as JsonObject;
        var summary = Make("RDAP 注册信息", IntelligenceShared.Unknown(IntelligenceShared.Text(rdap["name"]), IntelligenceShared.Text(rdap["handle"])),
            "success", $"ASN {IntelligenceShared.Unknown(IntelligenceShared.Text(connection?["asn"]))}，国家/地区 {IntelligenceShared.Unknown(IntelligenceShared.Text(rdap["country"]), IntelligenceShared.Text(geo?["country_code"]))}",
            "rdap", target);
        summary.Data["asn"] = IntelligenceShared.Text(connection?["asn"]);
        summary.Data["handle"] = IntelligenceShared.Text(rdap["handle"]);
        records.Add(summary);
        foreach (var key in new[] { "handle", "name", "type", "country", "startAddress", "endAddress", "ipVersion", "port43" })
        {
            var value = IntelligenceShared.Text(rdap[key]);
            if (!string.IsNullOrWhiteSpace(value)) records.Add(Make("RDAP " + key, value, "info", "", "rdap", target));
        }
        if (rdap["events"] is JsonArray events)
        {
            foreach (var item in events.OfType<JsonObject>())
            {
                var action = IntelligenceShared.Text(item["eventAction"]);
                var date = IntelligenceShared.Text(item["eventDate"]);
                if (!string.IsNullOrWhiteSpace(action) || !string.IsNullOrWhiteSpace(date))
                    records.Add(Make("RDAP 事件", action, "info", date, "rdap", target));
            }
        }
        if (rdap["entities"] is JsonArray entities)
        {
            foreach (var entity in entities.OfType<JsonObject>())
            {
                var handle = IntelligenceShared.Unknown(IntelligenceShared.Text(entity["handle"]), "未命名实体");
                var roles = entity["roles"] is JsonArray rolesNode ? string.Join(',', rolesNode.Select(IntelligenceShared.Text)) : "";
                records.Add(Make("RDAP 实体", handle, "info", roles, "rdap", target));
            }
        }
    }

    private static async Task DiscoverWeb(List<NativeScanRecord> records, IPAddress address, IEnumerable<int> ports,
        int timeout, CancellationToken cancellationToken)
    {
        var target = address.ToString();
        var services = new List<WebService>();
        foreach (var port in ports)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string[] protocols = port == 80 ? ["http"] : port == 443 ? ["https"] : ["http", "https"];
            foreach (var protocol in protocols)
            {
                var host = address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : target;
                var url = $"{protocol}://{host}:{port}";
                try
                {
                    var response = await NativeHttp.GetAsync(url,
                        new Dictionary<string, string> { ["User-Agent"] = "Mozilla/5.0 (compatible; MSIE 11; Windows NT 6.3)" },
                        true, 2, cancellationToken).ConfigureAwait(false);
                    services.Add(new WebService(url, protocol, port, response.StatusCode,
                        IntelligenceShared.Unknown(response.Header("Server").Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()),
                        IntelligenceShared.HtmlTitle(response.Text), response.Uri.ToString()));
                    break;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException or OperationCanceledException)
                {
                    // 当前协议不可用时继续尝试该端口的另一种协议。
                }
            }
        }
        if (services.Count == 0)
        {
            records.Add(Make("Web 服务", "未发现活跃 Web 服务", "empty", "", "web_discovery", target));
            return;
        }
        foreach (var service in services)
        {
            var record = Make("Web 服务", service.Url, "success",
                $"{service.Protocol} | HTTP {service.StatusCode} | {service.Server} | {service.Title}", "web_discovery", target);
            record.Data["port"] = service.Port.ToString(CultureInfo.InvariantCulture);
            record.Data["status_code"] = service.StatusCode.ToString(CultureInfo.InvariantCulture);
            record.Data["title"] = service.Title;
            record.Data["final_url"] = service.FinalUrl;
            // favicon 指纹失败或 404 时静默跳过，不影响其他 Web 服务。
            var favicon = await FetchFaviconHashAsync(service.Url, cancellationToken).ConfigureAwait(false);
            if (favicon is not null)
            {
                record.Data["favicon_hash"] = favicon.Value.ToString(CultureInfo.InvariantCulture);
                record.Detail += $" · favicon {favicon.Value.ToString(CultureInfo.InvariantCulture)}";
            }
            records.Add(record);
        }
    }

    private static async Task ScanPorts(List<NativeScanRecord> records, IPAddress address, int[] ports, int threads,
        CancellationToken cancellationToken)
    {
        var target = address.ToString();
        var open = new ConcurrentBag<OpenPort>();
        await Parallel.ForEachAsync(ports, new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(threads, 1, 100),
            CancellationToken = cancellationToken,
        }, async (port, token) =>
        {
            var found = await ProbePort(address, port, token).ConfigureAwait(false);
            if (found is not null) open.Add(found);
        }).ConfigureAwait(false);
        if (open.IsEmpty)
        {
            records.Add(Make("端口扫描", $"未发现开放端口（已检测 {ports.Length} 个端口）", "empty", "", "port_scan", target));
            return;
        }
        foreach (var port in open.OrderBy(item => item.Port))
        {
            var record = Make("开放端口", port.Port.ToString(CultureInfo.InvariantCulture), "success", port.Service, "port_scan", target);
            record.Data["port"] = port.Port.ToString(CultureInfo.InvariantCulture);
            record.Data["service"] = port.Service;
            if (!string.IsNullOrWhiteSpace(port.Banner)) record.Data["banner"] = port.Banner;
            // 保留已识别的服务名，仅补充风险等级与说明。
            if (SensitivePorts.TryGetValue(port.Port, out var risk))
            {
                record.Data["risk"] = risk.Level;
                record.Data["risk_note"] = risk.Note;
                record.Detail = string.IsNullOrWhiteSpace(record.Detail)
                    ? $"敏感端口：{risk.Note}"
                    : $"{record.Detail} · 敏感端口：{risk.Note}";
            }
            records.Add(record);
        }
    }

    private static async Task<OpenPort?> ProbePort(IPAddress address, int port, CancellationToken cancellationToken)
    {
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectTimeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
            await socket.ConnectAsync(address, port, connectTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            return null;
        }

        var banner = Array.Empty<byte>();
        try
        {
            using var probeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            probeTimeout.CancelAfter(TimeSpan.FromMilliseconds(1500));
            await socket.SendAsync("GET / HTTP/1.0\r\n\r\n"u8.ToArray(), SocketFlags.None, probeTimeout.Token).ConfigureAwait(false);
            var buffer = new byte[256];
            var length = await socket.ReceiveAsync(buffer, SocketFlags.None, probeTimeout.Token).ConfigureAwait(false);
            banner = buffer[..length];
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is SocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // 已建立 TCP 连接即说明端口开放；无横幅仍保留默认端口服务名。
        }
        return new OpenPort(port, IdentifyService(port, banner), PrintableBanner(banner));
    }

    private static string IdentifyService(int port, byte[] banner)
    {
        foreach (var signature in ServiceSignatures)
        {
            if (banner.Length < signature.Signature.Length) continue;
            var match = signature.Prefix
                ? banner.AsSpan(0, signature.Signature.Length).SequenceEqual(signature.Signature)
                : banner.AsSpan().IndexOf(signature.Signature) >= 0;
            if (match) return $"{signature.Service}({port})";
        }
        return ServiceMap.TryGetValue(port, out var service) ? service : $"未知服务({port})";
    }

    private static string PrintableBanner(byte[] banner)
    {
        if (banner.Length == 0) return "";
        var text = Encoding.UTF8.GetString(banner);
        var printable = new string(text.Select(character => char.IsControl(character) && character is not ('\r' or '\n' or '\t') ? ' ' : character).ToArray()).Trim();
        return printable.Length > 180 ? printable[..180] : printable;
    }

    /// <summary>请求 /favicon.ico 并计算 mmh3 指纹，任何失败均返回 null 以便静默跳过。</summary>
    private static async Task<int?> FetchFaviconHashAsync(string baseUrl, CancellationToken cancellationToken)
    {
        try
        {
            var response = await NativeHttp.GetAsync(baseUrl + "/favicon.ico", null, true, 3, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != 200 || response.Body.Length == 0) return null;
            return FaviconHash(response.Body);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is HttpRequestException or InvalidOperationException or IOException or OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>FOFA/Shodan 通用算法：Base64 每 76 字符插入换行后取 ASCII 字节做 mmh3 x86_32。</summary>
    private static int FaviconHash(byte[] body)
    {
        // 仅取前 1MB，避免超大图标拖慢扫描。
        var length = Math.Min(body.Length, 1024 * 1024);
        var base64 = Convert.ToBase64String(body, 0, length);
        var builder = new StringBuilder(base64.Length + base64.Length / 76 + 2);
        for (var offset = 0; offset < base64.Length; offset += 76)
            builder.Append(base64, offset, Math.Min(76, base64.Length - offset)).Append('\n');
        return MurmurHash3(Encoding.ASCII.GetBytes(builder.ToString()));
    }

    /// <summary>MurmurHash3 x86_32（seed=0），自实现以避免引入 NuGet 依赖。</summary>
    private static int MurmurHash3(byte[] data)
    {
        const uint c1 = 0xcc9e2d51;
        const uint c2 = 0x1b873593;
        var length = data.Length;
        var hash = 0u;
        var blocks = length >> 2;
        for (var index = 0; index < blocks; index++)
        {
            var offset = index << 2;
            var k = (uint)(data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 | data[offset + 3] << 24);
            k *= c1;
            k = (k << 15) | (k >> 17);
            k *= c2;
            hash ^= k;
            hash = (hash << 13) | (hash >> 19);
            hash = hash * 5 + 0xe6546b64;
        }
        var tail = blocks << 2;
        var remaining = 0u;
        if ((length & 3) == 3) remaining ^= (uint)data[tail + 2] << 16;
        if ((length & 3) >= 2) remaining ^= (uint)data[tail + 1] << 8;
        if ((length & 3) >= 1)
        {
            remaining ^= data[tail];
            remaining *= c1;
            remaining = (remaining << 15) | (remaining >> 17);
            remaining *= c2;
            hash ^= remaining;
        }
        hash ^= (uint)length;
        hash ^= hash >> 16;
        hash *= 0x85ebca6b;
        hash ^= hash >> 13;
        hash *= 0xc2b2ae35;
        hash ^= hash >> 16;
        return unchecked((int)hash);
    }

    private static NativeScanRecord Make(string title, string value, string status, string detail, string module, string target) =>
        IntelligenceShared.Record(title, value, status, detail, module, target);

    private static IEnumerable<IEnumerable<object?>> ReadCsvRows(ChannelReader<NativeScanRecord> reader,
        CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool available;
            try { available = reader.WaitToReadAsync(cancellationToken).AsTask().GetAwaiter().GetResult(); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { yield break; }
            if (!available) yield break;
            while (reader.TryRead(out var record))
            {
                yield return
                [
                    record.Data.GetValueOrDefault("module", ""), record.Data.GetValueOrDefault("target", ""),
                    record.Title, record.Value, record.Status, record.Detail, JsonSerializer.Serialize(record.Data),
                ];
            }
        }
    }
}

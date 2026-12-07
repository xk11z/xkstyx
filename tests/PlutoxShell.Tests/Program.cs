using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using PlutoxShell.Builtin.Native;
using PlutoxShell.Builtin.Native.Features.Cloud;
using PlutoxShell.Builtin.Native.Features.Generators;
using PlutoxShell.Builtin.Native.Features.Intelligence;
using PlutoxShell.Builtin.Native.Features.Poc;
using PlutoxShell.Builtin.Native.Features.Recon;
using PlutoxShell.Builtin.Native.Features.Vulnerability;
using PlutoxShell.Builtin.Native.Features.Waf;
using PlutoxShell.Builtin.Native.Infrastructure;
using PlutoxShell.Core;

var failures = new List<string>();
var root = Path.Combine(Path.GetTempPath(), "plutox-native-tests", Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);

void Check(bool condition, string message)
{
    if (!condition) failures.Add(message);
}

NativeScanRequest Request(string feature, string target = "", params (string Name, string Value)[] options)
{
    var request = new NativeScanRequest { Feature = feature, Target = target };
    foreach (var (name, value) in options) request.Options[name] = JsonValue.Create(value);
    return request;
}

async Task<NativeScanResult> Execute(INativeFeature feature, NativeScanRequest request)
{
    var output = Path.Combine(root, "direct", feature.Id + "-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(output);
    var context = new NativeExecutionContext("test", output, (_, _) => { }, (_, _) => { });
    return await feature.ExecuteAsync(request, context, CancellationToken.None);
}

async Task<bool> Rejected(NativeScanRequest request, string message)
{
    try { _ = await Execute(new VulnScanFeature(), request); return false; }
    catch (InvalidOperationException error) { return error.Message.Contains(message, StringComparison.OrdinalIgnoreCase); }
}

bool Restored(NativeScanResult result, string name, string expected) =>
    result.Records.Any(record => record.Title == name && record.Status == "success" &&
        record.Data.TryGetValue("path", out var path) && File.Exists(path) && File.ReadAllText(path) == expected);

async Task<JsonObject> WaitForJob(NativeJobManager manager, string id)
{
    for (var i = 0; i < 500; i++)
    {
        var snapshot = manager.Get(id);
        if (snapshot["status"]!.GetValue<string>() is "completed" or "failed" or "cancelled") return snapshot;
        await Task.Delay(20);
    }
    return manager.Get(id);
}

foreach (var language in new[] { "php", "php_d", "asp", "aspx", "aspx_d", "jsp" })
{
    var first = ShellGenFeature.Generate(language, new Random(42));
    var second = ShellGenFeature.Generate(language, new Random(42));
    Check(first == second, $"{language}: 相同随机种子应生成相同内容");
    Check(!first.Contains("@C@") && !first.Contains("@P1@"), $"{language}: 模板占位符未替换");
}
Check(ShellGenFeature.Generate("php", new Random(7)).Contains("$_GET[\"pass\"]"), "php: 缺少密码参数");
Check(!ShellGenFeature.Generate("php_d", new Random(7)).Contains("$_GET[\"pass\"]"), "php_d: 不应包含密码参数");
Check(ShellGenFeature.Generate("aspx", new Random(7)).Contains("Request.Form[\"pureqh\"]"), "aspx: 缺少 pureqh");
Check(ShellGenFeature.Generate("aspx_d", new Random(7)).Contains("Request.Form[\"zero\"]"), "aspx_d: 缺少 zero");
Check(ShellGenFeature.Generate("jsp", new Random(7)).Contains("decodeBuffer"), "jsp: 缺少 CLASS 解码器");

await MsmapRegression.RunAsync(Path.Combine(root, "msmap #'测试"), Check);

Check(DirScanFeature.ModuleNames.Count() == 32, "目录扫描应登记 32 类字典");
Check(NativeResources.Names("dic/").Count(x => x.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)) == 32, "应嵌入全部 32 个目录字典");
Check(NativeResources.ReadLines("dic/SPRINGBOOT.txt").Count == 228, "SpringBoot 字典有效规则应为 228 条");
Check(NativeResources.Names("cms/yjcms/").Count > 0, "缺少 HoldSword CMS 指纹资源");
Check(NativeResources.Names("dic/max/").Count == 7 && NativeResources.ReadLines("dic/max/MFCK.txt").Count > 0, "子目录字典资源路径错误");
Check(NativeResources.ReadLines("data/infoleak.json").Count > 0, "缺少信息泄露规则资源");
Check(IntelligenceShared.MatchCdnNetwork(IPAddress.Parse("104.16.1.1")).IsCdn, "内置 CDN 网段判断未命中");
Check(!IntelligenceShared.IsPublic(IPAddress.Parse("192.168.1.1")), "内网地址不应被识别为公网地址");

Check(WafSignatures.SignatureCount == 216 && WafSignatures.All.Select(x => x.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 216,
    "WAF 应包含 216 条名称唯一的原生签名");
Check(WafTampers.TamperCount == 88 && WafTampers.Names.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 88,
    "WAF 应包含 88 个名称唯一的原生 tamper");
Check(WafTampers.Apply("a b", "space2comment,uppercase") == "A/**/B", "tamper 链未按指定顺序执行");
Check(WafTampers.Apply("<A>", "urlencode") == "%60A%62", "urlencode 未保留源规则的十进制 ord 编码");
Check(WafTampers.Apply("A<", "urlencodeall") == "%65%60", "urlencodeall 未保留源规则的十进制 ord 编码");
Check(WafTampers.Apply("' UNION SELECT 'admin'--", "char_concat") == "' UNION SELECT CHAR(97,100,109,105,110)--",
    "char_concat 未按源规则编码 SQL 字符串字面量");
var blankWafResponse = new WafHttpResponse
{
    Uri = new Uri("http://127.0.0.1/"), StatusCode = 200, ReasonPhrase = "OK", Body = [],
    Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
};
var blankInspection = new WafInspection { Normal = blankWafResponse, Attack = blankWafResponse };
foreach (var signature in WafSignatures.All)
{
    try { _ = signature.Matches(blankInspection); }
    catch (Exception error) { Check(false, $"WAF 签名 {signature.Id} 执行异常：{error.Message}"); }
}
var tamperOptions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
{
    ["strategy"] = "0", ["variant"] = "0", ["chunk-size"] = "4", ["charset"] = "IBM037",
};
foreach (var tamper in WafTampers.All)
{
    foreach (var payload in new[] { "' UNION SELECT 'admin'--", "<script>alert(\"XSS\");</script>", "../../etc/passwd", "😀" })
    {
        try { _ = tamper.Transform(payload, tamperOptions); }
        catch (Exception error) { Check(false, $"tamper {tamper.Name} 执行异常：{error.Message}"); }
    }
}
var tamperResult = await Execute(new WafFeature(), Request("waf", "", ("waf-mode", "tamper"),
    ("payload", "a b"), ("tampers", "space2comment,uppercase")));
Check(tamperResult.Records.Any(x => x.Title == "链式改写结果" && x.Value == "A/**/B"), "WAF 原生功能未返回正确的离线链式改写结果");

var phoneRequest = Request("track", "", ("type", "phone"), ("query", "+8618811112222"));
var phone = await Execute(new TrackFeature(), phoneRequest);
Check(phone.Records.Any(x => x.Title == "运营商" && x.Value == "中国移动"), "离线电话解析未识别中国移动号段");
Check(phone.Records.Any(x => x.Title == "E.164 格式" && x.Value == "+8618811112222"), "离线电话解析未生成 E.164");
Check(phone.Records.Any(x => x.Title == "号码有效性" && x.Value == "true"), "有效手机号被误判");
Check(phone.Files.Count == 1 && File.Exists(phone.Files[0]), "电话追踪 CSV 未生成");

Check(VulnScanFeature.UnauthorizedModuleNames.Count == 38 && VulnScanFeature.UnauthorizedModuleNames.Distinct().Count() == 38,
    "vulnscan 应登记 38 个名称唯一的未授权模块");
Check(VulnScanFeature.WeakPasswordModuleNames.Count == 17 && VulnScanFeature.WeakPasswordModuleNames.Distinct().Count() == 17,
    "vulnscan 应登记 17 个名称唯一的弱密码模块");
Check(PocFeature.Rules.Count == 133 && PocFeature.Rules.Select(x => x.Source).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 133,
    "poc 应登记 133 条源路径唯一的原生规则");
foreach (var expected in new Dictionary<string, int> { ["web"] = 31, ["framework"] = 44, ["middleware"] = 25, ["port"] = 5, ["redteam"] = 28 })
    Check(PocFeature.Rules.Count(x => x.Mode == expected.Key) == expected.Value, $"poc {expected.Key} 模式应包含 {expected.Value} 条规则");
Check(PocFeature.Rules.Count(x => x.CanAttack) == 45, "poc 应保留 45 条 attack 委托");
Check(await Rejected(Request("vulnscan", "127.0.0.1", ("vuln-type", "weakpass"), ("modules", "ssh")), "confirm"),
    "主动弱密码扫描缺少 confirm 门槛");
Check(await Rejected(Request("vulnscan", "127.0.0.1", ("modules", "nfs"), ("range", "b")), "confirm"),
    "B 段扫描缺少 confirm 门槛");
Check(await Rejected(Request("vulnscan", "127.0.0.1", ("modules", "nfs"), ("range", "a")), "confirm"),
    "A 段扫描缺少 confirm 门槛");
Check(await Rejected(Request("vulnscan", "127.0.0.1", ("modules", "rsync"), ("custom-port", "true"), ("port", "0")), "port"),
    "自定义端口缺少有效端口校验");

async Task<bool> RejectedCloud(NativeScanRequest request, string message)
{
    try { _ = await Execute(new CloudStsFeature(), request); return false; }
    catch (InvalidOperationException error) { return error.Message.Contains(message, StringComparison.OrdinalIgnoreCase); }
}

var bucketPage1 = """
    <?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
      <Name>bucket</Name><IsTruncated>true</IsTruncated><NextMarker>docs/b.txt</NextMarker>
      <Contents><Key>docs/a.txt</Key><LastModified>2024-01-01T00:00:00.000Z</LastModified><ETag>"etag-a"</ETag><Size>12</Size></Contents>
      <Contents><Key>docs/b.txt</Key><LastModified>2024-01-02T00:00:00.000Z</LastModified><ETag>"etag-b"</ETag><Size>2048</Size></Contents>
    </ListBucketResult>
    """;
var bucketPage2 = """
    <?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult>
      <Name>bucket</Name><IsTruncated>false</IsTruncated>
      <Contents><Key>backup/db.sql</Key><LastModified>2024-01-03T00:00:00.000Z</LastModified><ETag>"etag-c"</ETag><Size>4096</Size></Contents>
    </ListBucketResult>
    """;
await using (var oss = PagedXmlFixture.Start(query => query.Contains("marker=") ? (200, bucketPage2) : (200, bucketPage1)))
{
    var result = await Execute(new OssFeature(), Request("oss", oss.BaseUrl + "bucket", ("max-pages", "5")));
    Check(result.Records.Count(record => record.Title is "对象" or "敏感文件") == 3, "OSS 分页解析应得到 3 个对象");
    Check(result.Records.Any(record => record.Value == "backup/db.sql" && record.Status == "warning"), "OSS 未标记敏感文件");
    Check(result.Records.Any(record => record.Data.TryGetValue("sensitive", out var flag) && flag == "True"), "OSS 敏感标记字段缺失");
    Check(result.Files.Count == 1 && File.Exists(result.Files[0]) && File.ReadAllText(result.Files[0]).Contains("backup/db.sql"),
        "OSS CSV 未包含全部对象");
    Check(result.Summary.Contains("3 个对象"), "OSS 摘要统计错误");
}
Check(await RejectedCloud(Request("cloud"), "confirm"), "云凭证验证缺少 confirm 门槛");
Check(await RejectedCloud(Request("cloud", "", ("confirm", "true")), "access-key"), "云凭证验证缺少凭证校验");

var swaggerDoc = """
    {"swagger":"2.0","paths":{"/user/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"type":"integer"},{"name":"url","in":"query","type":"string"}]}},"/login":{"post":{"parameters":[{"name":"username","in":"formData","type":"string"}]}}}}
    """;
await using (var swagger = PagedXmlFixture.Start(pathAndQuery => pathAndQuery switch
{
    "/v2/api-docs" => (200, swaggerDoc),
    "/user/1?url=test" => (200, "{\"ok\":true}"),
    _ => (404, ""),
}))
{
    var result = await Execute(new SwaggerFeature(), Request("swagger", swagger.BaseUrl));
    Check(result.Records.Any(record => record.Title == "接口文档暴露" && record.Value.EndsWith("/v2/api-docs")),
        "Swagger 文档发现失败");
    Check(result.Records.Any(record => record.Title == "GET /user/{id}" && record.Data["status"] == "200"),
        "Swagger 接口解析或未授权探测失败");
    Check(result.Records.Any(record => record.Title == "疑似 SSRF / 开放重定向参数" && record.Value.Contains("url")),
        "Swagger 敏感参数识别失败");
    Check(result.Files.Count == 1 && File.Exists(result.Files[0]) && File.ReadAllText(result.Files[0]).Contains("/user/1"),
        "Swagger CSV 未包含接口结果");
}

var jwtToken = LocalJwt("secret", """{"sub":"1","role":"user","exp":9999999999}""");
var jwtResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", jwtToken)));
Check(jwtResult.Records.Any(record => record.Title == "弱 HMAC 密钥" && record.Value == "secret"),
    "JWT 弱密钥检测失败");
Check(jwtResult.Records.Any(record => record.Title.Contains("alg=none", StringComparison.Ordinal)),
    "JWT alg=none 载荷未生成");
Check(jwtResult.Records.Any(record => record.Title == "敏感声明" && record.Value.Contains("role")),
    "JWT 权限声明识别失败");
var customResult = await Execute(new JwtFeature(), Request("jwt", "",
    ("jwt", jwtToken),
    ("payload-json", """{"sub":"1","role":"admin"}"""),
    ("sign-alg", "HS512"),
    ("sign-key", "secret")));
var customToken = customResult.Records.FirstOrDefault(record => record.Title == "自定义 Token")?.Value;
Check(customToken is not null && customToken.Split('.').Length == 3, "JWT 自定义 Header/Payload 重签失败");

var modeSecret = "jwt-mode-secret";
var modeSecretBytes = Encoding.UTF8.GetBytes(modeSecret);
var modeMd5 = Convert.ToHexString(MD5.HashData(modeSecretBytes)).ToLowerInvariant();
var encodedSecrets = new (string Mode, string Candidate, byte[] Key)[]
{
    ("UTF-8", modeSecret, modeSecretBytes),
    ("Base64", Convert.ToBase64String(modeSecretBytes), modeSecretBytes),
    ("Hex", Convert.ToHexString(modeSecretBytes), modeSecretBytes),
    ("MD5", modeSecret, Encoding.ASCII.GetBytes(modeMd5)),
    ("16MD5", modeSecret, Encoding.ASCII.GetBytes(modeMd5[8..24])),
};
foreach (var item in encodedSecrets)
{
    var encodedToken = LocalJwtBytes(item.Key, """{"sub":"1","exp":9999999999}""");
    var encodedResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", encodedToken),
        ("mode", "crack"), ("secret", item.Candidate), ("secret-mode", item.Mode)));
    var expected = item.Mode == "UTF-8" ? item.Candidate : $"{item.Candidate} [{item.Mode}]";
    Check(encodedResult.Records.Any(record => record.Title == "HMAC 密钥" && record.Value == expected && record.Status == "success"),
        $"JWT {item.Mode} 密钥编码校验失败");
}
var allModeToken = LocalJwtBytes(modeSecretBytes, """{"sub":"1","exp":9999999999}""");
var allModeResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", allModeToken),
    ("mode", "crack"), ("secret", Convert.ToBase64String(modeSecretBytes)), ("secret-mode", "ALL")));
Check(allModeResult.Records.Any(record => record.Title == "HMAC 密钥" && record.Value.EndsWith("[Base64]", StringComparison.Ordinal)),
    "JWT ALL 密钥编码模式未命中 Base64");

const string expandedSecret = "notesApp#12345";
var expandedResult = await Execute(new JwtFeature(), Request("jwt", "",
    ("jwt", LocalJwt(expandedSecret, """{"sub":"1","exp":9999999999}""")), ("mode", "crack")));
Check(expandedResult.Records.Any(record => record.Title == "HMAC 密钥" && record.Value == expandedSecret && record.Status == "success"),
    "JWT 11.5 万行内置大字典未命中");
Check(NativeResources.ReadText("jwt/passwords.txt").Length > 1_000_000, "JWT 内置大字典资源不完整");

var fullResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", jwtToken), ("exploit", "a"),
    ("full-check", "true"), ("burp-export", "true")));
foreach (var variant in new[] { "none", "None", "NoNe", "NONE" })
    Check(fullResult.Records.Any(record => record.Title == $"攻击 Token · alg={variant}"), $"JWT alg={variant} 变体缺失");
Check(fullResult.Records.Any(record => record.Title == "攻击 Token · null 签名") &&
    fullResult.Records.Any(record => record.Title == "攻击 Token · 内联 JWKS 注入"), "JWT 一键全检测未覆盖全部生成器");
var intruderFile = fullResult.Files.FirstOrDefault(path => path.EndsWith("jwt-intruder.txt", StringComparison.OrdinalIgnoreCase));
var attackTokenCount = fullResult.Records.Count(record => record.Data.ContainsKey("token"));
Check(intruderFile is not null && File.Exists(intruderFile) &&
    File.ReadAllLines(intruderFile).Length == attackTokenCount &&
    File.ReadAllLines(intruderFile).All(line => line.Split('.').Length == 3), "JWT Burp Intruder 导出不是一行一个攻击 Token");

var expiredJwt = LocalJwt("secret", """{"sub":"1","exp":1}""");
var jkuResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", expiredJwt), ("exploit", "s"),
    ("jwks-url", "http://127.0.0.1:8000/jwks.json")));
var jkuAttack = jkuResult.Records.FirstOrDefault(record => record.Title == "攻击 Token · jku 远端密钥注入");
Check(jkuAttack is not null && jkuAttack.Detail.Contains("自动续期", StringComparison.Ordinal) &&
    JwtExp(jkuAttack.Value) > DateTimeOffset.UtcNow.ToUnixTimeSeconds(), "JWT 自签名攻击未自动续期 exp");
Check(jkuResult.Records.Any(record => record.Title == "jku 托管命令" &&
    record.Data["python"].Contains("http.server", StringComparison.Ordinal) &&
    record.Data["bash"].Contains("base64 -d", StringComparison.Ordinal)), "JWT jku 托管命令未生成");

using (var commonRsa = CreateExponentThreeRsa())
{
    var firstRsaToken = LocalRsaJwt(commonRsa, """{"sub":"1","exp":9999999999}""");
    var secondRsaToken = LocalRsaJwt(commonRsa, """{"sub":"2","exp":9999999999}""");
    var commonResult = await Execute(new JwtFeature(), Request("jwt", "", ("jwt", firstRsaToken),
        ("jwt2", secondRsaToken), ("exploit", "c")));
    Check(commonResult.Records.Any(record => record.Title.StartsWith("共模恢复 RSA 公钥", StringComparison.Ordinal) &&
        record.Status == "success" && record.Value.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal)), "JWT 共模攻击未恢复并验证 RSA 公钥");
    Check(commonResult.Records.Any(record => record.Title == "攻击 Token · 共模恢复 + RS/HS 混淆"),
        "JWT 共模攻击未生成 RS/HS 混淆 Token");
}

await using (var rsync = LocalTcpFixture.Start(async client =>
{
    var stream = client.GetStream();
    await LocalTcpFixture.Write(stream, "@RSYNCD: 31.0\n");
    if (await LocalTcpFixture.ReadLine(stream) != "@RSYNCD: 31.0") throw new IOException("Rsync 客户端握手错误");
    await LocalTcpFixture.Write(stream, "@RSYNCD: OK\n");
    if (await LocalTcpFixture.ReadLine(stream) != "") throw new IOException("Rsync 模块列表请求错误");
    await LocalTcpFixture.Write(stream, "public\tPublic share\nprivate\tPrivate share\n@RSYNCD: EXIT\n");
}))
{
    var result = await Execute(new VulnScanFeature(), Request("vulnscan", "127.0.0.1:" + rsync.Port,
        ("modules", "rsync"), ("timeout", "3")));
    Check(result.Records.Single().Data["confirmed"] == "True" && result.Records.Single().Detail.Contains("public")
        && result.Records.Single().Detail.Contains("private"), "Rsync 原生握手或模块列表解析失败");
    Check(result.Files.Count == 1 && File.Exists(result.Files[0]), "vulnscan CSV 未生成");
}

await using (var redis = LocalTcpFixture.Start(async client =>
{
    var stream = client.GetStream();
    var buffer = new byte[4096];
    var text = "";
    while (!text.Contains("INFO", StringComparison.Ordinal))
    {
        var read = await stream.ReadAsync(buffer);
        if (read == 0) break;
        text += Encoding.UTF8.GetString(buffer, 0, read);
    }
    var payload = "# Server\r\nredis_version:7.2.0\r\nredis_mode:standalone\r\n";
    await LocalTcpFixture.Write(stream, $"${Encoding.UTF8.GetByteCount(payload)}\r\n{payload}\r\n");
}))
{
    var result = await Execute(new VulnScanFeature(), Request("vulnscan", "127.0.0.1",
        ("modules", "redis"), ("custom-port", "true"), ("port", redis.Port.ToString()), ("timeout", "3")));
    Check(result.Records.Single().Data["confirmed"] == "True" && result.Records.Single().Detail.Contains("redis_version"),
        "Redis 自定义端口或 RESP INFO 原生检测失败");
}

await using (var ftp = LocalTcpFixture.Start(async client =>
{
    var stream = client.GetStream();
    await LocalTcpFixture.Write(stream, "220 Native FTP fixture\r\n");
    if (await LocalTcpFixture.ReadLine(stream) != "USER anonymous") throw new IOException("FTP 原用户名字典未生效");
    await LocalTcpFixture.Write(stream, "331 Password required\r\n");
    if (await LocalTcpFixture.ReadLine(stream) != "PASS 空") throw new IOException("FTP 原密码字典未生效");
    await LocalTcpFixture.Write(stream, "230 Login successful\r\n");
    if (await LocalTcpFixture.ReadLine(stream) == "QUIT") await LocalTcpFixture.Write(stream, "221 Bye\r\n");
}))
{
    var result = await Execute(new VulnScanFeature(), Request("vulnscan", "127.0.0.1:" + ftp.Port,
        ("vuln-type", "weakpass"), ("modules", "ftp"), ("confirm", "true"), ("timeout", "3")));
    Check(result.Records.Single().Data["confirmed"] == "True" && result.Records.Single().Data["credential"] == "anonymous/空",
        "FTP 原生弱密码协议或原字典验证失败");
}

await using (var ruoyi = RuoYiFixture.Start())
{
    var ruoyiOutput = Path.Combine(root, "exports", "ruoyi.csv");
    var ruoyiRequest = Request("ruoyi", ruoyi.BaseUrl,
        ("modules",
            "fingerprint,unauth,druid,fileread,sqli,blindtime,extended,upload,authz,rce,rceexec,leak,middleware,dirscan,jeecg,yudao,springrce"),
        ("confirm", "true"), ("timeout", "8"), ("cookie", "Admin-Token=test"), ("cmd", "id"));
    ruoyiRequest.Output = ruoyiOutput;
    var ruoyiResult = await Execute(new RuoYiScanFeature(), ruoyiRequest);
    Check(ruoyiResult.Records.Any(x => x.Title == "若依指纹" && x.Status == "success" && x.Detail.Contains("4.7.8")),
        "若依指纹或版本识别失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Actuator env 配置泄露"), "若依未授权端点检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "SQL 注入（部门列表）" && x.Detail.Contains("ruoyi_db")), "若依 SQL 注入检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "SQL 时间盲注（部门列表）"), "若依时间盲注检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "任意文件读取"), "若依任意文件读取检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Actuator heapdump 可下载"), "若依 heapdump 检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Jolokia MBean 暴露"), "若依 Jolokia 检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "文件上传接口可写"), "若依无害上传探测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "重置密码接口可达"), "若依越权接口探测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "代码生成器 SSTI（可用于 RCE）"), "若依代码生成 SSTI 验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "定时任务编辑接口未授权（可 RCE）"), "若依定时任务 RCE 验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Actuator env 可写（配置覆盖 RCE 前置）"), "若依 Actuator env 写入验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "代码生成器模板命令执行" && x.Status == "warning" && x.Data["command"] == "id"),
        "若依代码生成模板命令执行验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "定时任务命令执行（invokeTarget 被接受）" && x.Status == "success"),
        "若依定时任务命令执行验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == ".git 源码泄露"), "若依信息泄露检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "MinIO 未授权访问"), "若依中间件未授权检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "可达：login"), "若依目录扫描失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "JeecgBoot 报表 SQL 注入"), "JeecgBoot 检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "芋道租户列表未授权"), "芋道检测失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Gateway 路由可未授权写入（RCE 前置）"), "Spring RCE 前置验证失败");
    Check(ruoyiResult.Records.Any(x => x.Title == "Druid 监控弱口令" && x.Data["credential"] == "ruoyi/admin"),
        "若依 Druid 弱口令检测失败");
    Check(ruoyiResult.Files.Count == 1 && File.Exists(ruoyiOutput), "ruoyi CSV 未生成");
}

try
{
    await Execute(new RuoYiScanFeature(), Request("ruoyi", "127.0.0.1:1", ("modules", "druid")));
    Check(false, "若依口令模块未要求确认");
}
catch (InvalidOperationException error)
{
    Check(error.Message.Contains("确认"), "若依口令模块确认提示错误");
}

await using (var apidoc = ApidocFixture.Start())
{
    var apidocResult = await Execute(new ApidocFeature(), Request("apidoc", apidoc.BaseUrl,
        ("modules", "all,unauth"), ("confirm", "true"), ("timeout", "8")));
    Check(apidocResult.Records.Any(x => x.Title == "GraphQL introspection 已开启" && x.Detail.Contains("users")),
        "GraphQL introspection 检测失败");
    Check(apidocResult.Records.Any(x => x.Title == "GraphQL 匿名可访问" && x.Status == "warning"),
        "GraphQL 匿名访问检测失败");
    Check(apidocResult.Records.Any(x => x.Title == "SOAP WSDL 文档暴露" && x.Detail.Contains("getUser")),
        "WSDL 操作解析失败");
    Check(apidocResult.Records.Any(x => x.Title == "WADL 文档暴露" && x.Detail.Contains("/users")),
        "WADL 资源解析失败");
    Check(apidocResult.Records.Any(x => x.Title == "Spring Actuator 端点枚举" && x.Detail.Contains("health")),
        "Actuator 端点枚举失败");
    Check(apidocResult.Records.Any(x => x.Title == "未授权访问：env" && x.Status == "success"),
        "Actuator env 未授权检测失败");
    Check(!apidocResult.Records.Any(x => x.Title == "未授权访问：beans"), "Actuator beans 401 被误判为未授权");
    Check(apidocResult.Files.Count == 1 && apidocResult.Files[0].EndsWith(".csv", StringComparison.OrdinalIgnoreCase),
        "apidoc CSV 未生成");
}

try
{
    await Execute(new ApidocFeature(), Request("apidoc", "https://example.com", ("modules", "unauth")));
    Check(false, "apidoc 未授权测试未要求确认");
}
catch (InvalidOperationException error)
{
    Check(error.Message.Contains("确认"), "apidoc 确认提示错误");
}

await using (var batch = ApiBatchFixture.Start())
{
    var batchResult = await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", "/api/public\n/api/private\n/api/order/1\n/api/user/{id}\n/api/admin\n/api/boom"),
        ("base", batch.BaseUrl),
        ("cookie", "SESSION=ok"),
        ("cookie2", "SESSION=low"),
        ("confirm", "true"),
        ("concurrency", "4")));
    Check(batchResult.Records.Any(x => x.Title.StartsWith("未授权可访问", StringComparison.Ordinal) &&
                                        x.Value.Contains("/api/public")),
        "批量未授权检测失败");
    Check(batchResult.Records.Any(x => x.Title == "需鉴权" && x.Value.Contains("/api/private")),
        "批量鉴权判定失败");
    Check(batchResult.Records.Any(x => x.Title == "越权可疑" && x.Value.Contains("/api/order/1")),
        "批量越权检测失败");
    Check(batchResult.Records.Any(x => x.Title == "登录墙重定向" && x.Value.Contains("/api/admin")),
        "批量登录墙判定失败");
    Check(batchResult.Records.Any(x => x.Title == "服务端错误" && x.Value.Contains("/api/boom")),
        "批量 5xx 判定失败");
    Check(batchResult.Records.Any(x => x.Value.Contains("/api/user/1")), "占位符替换失败");
    Check(batchResult.Records.First(x => x.Value.Contains("/api/public")).Detail.Contains("手机号"),
        "批量敏感信息识别失败");
    Check(batchResult.Files.Count == 1 && batchResult.Files[0].EndsWith(".csv", StringComparison.OrdinalIgnoreCase),
        "apibatch CSV 未生成");

    // 完整响应包：匿名 200 响应应包含状态行、响应头与响应体
    var publicRecord = batchResult.Records.First(x => x.Value.Contains("/api/public"));
    Check(publicRecord.Data.TryGetValue("resp_anon", out var rawAnon) &&
          rawAnon.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) &&
          rawAnon.Contains("Content-Type", StringComparison.OrdinalIgnoreCase) &&
          rawAnon.Contains("13800138000", StringComparison.Ordinal),
        "apibatch 匿名完整响应包缺失或不完整");
    // 需鉴权接口：匿名 401 + 登录态 200 两份响应包都要带回
    var privateRecord = batchResult.Records.First(x => x.Value.Contains("/api/private"));
    Check(privateRecord.Data.TryGetValue("resp_anon", out var rawPrivate) &&
          rawPrivate.StartsWith("HTTP/1.1 401", StringComparison.Ordinal) &&
          privateRecord.Data.TryGetValue("resp_auth", out var rawAuth) &&
          rawAuth.StartsWith("HTTP/1.1 200", StringComparison.Ordinal),
        "apibatch 登录态响应包未随记录返回");

    var listFile = Path.Combine(root, "fixtures", "api-batch-urls.txt");
    Directory.CreateDirectory(Path.GetDirectoryName(listFile)!);
    await File.WriteAllTextAsync(listFile, batch.BaseUrl + "api/public\n" + batch.BaseUrl + "api/admin\n");
    var fileResult = await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", listFile), ("confirm", "true"), ("concurrency", "2")));
    Check(fileResult.Records.Count == 2, "批量测试清单文件读取失败");

    var putResult = await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", batch.BaseUrl + "api/put-only"), ("method", "PUT"), ("confirm", "true"),
        ("concurrency", "1")));
    Check(putResult.Records.Any(x => x.Title.StartsWith("未授权可访问", StringComparison.Ordinal) &&
                                     x.Value.Contains("/api/put-only")), "PUT 方法批量测试失败");

    var bodyResult = await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", batch.BaseUrl + "api/echo-body"), ("method", "POST"),
        ("body", "{\"token\":\"aa\",\"islogin\":1}"), ("headers", "X-Token: aa"),
        ("confirm", "true"), ("concurrency", "1")));
    Check(bodyResult.Records.Any(x => x.Title.StartsWith("未授权可访问", StringComparison.Ordinal) &&
                                      x.Value.Contains("/api/echo-body")),
        "POST 请求体与自定义请求头未正确发送");
}

try
{
    await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", "https://example.com/api"), ("confirm", "false")));
    Check(false, "apibatch 未要求确认");
}
catch (InvalidOperationException error)
{
    Check(error.Message.Contains("确认"), "apibatch 确认提示错误");
}

try
{
    await Execute(new ApiBatchFeature(), Request("apibatch", "",
        ("list", "/api/user/list"), ("confirm", "true")));
    Check(false, "apibatch 相对路径缺少 Base URL 未报错");
}
catch (InvalidOperationException error)
{
    Check(error.Message.Contains("Base URL"), "apibatch 缺少 Base URL 提示错误");
}

var apkPath = Path.Combine(root, "fixtures", "ruoyi-demo.apk");
Directory.CreateDirectory(Path.GetDirectoryName(apkPath)!);
using (var apkStream = File.Create(apkPath))
using (var apkZip = new ZipArchive(apkStream, ZipArchiveMode.Create))
{
    void AddEntry(string name, string content)
    {
        var entry = apkZip.CreateEntry(name);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(content);
    }
    AddEntry("AndroidManifest.xml",
        """
        <?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                  package="com.ruoyi.demo" android:versionName="1.0.0" android:versionCode="1">
          <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30" />
          <uses-permission android:name="android.permission.INTERNET" />
          <uses-permission android:name="android.permission.READ_SMS" />
          <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
            <activity android:name=".MainActivity" android:exported="true">
              <intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>
            </activity>
            <service android:name=".PushService" android:exported="false" />
          </application>
        </manifest>
        """);
    AddEntry("assets/config.txt",
        """
        api=https://api.ruoyi-demo.com/v1/user
        ak=LTAI1234567890ABCD
        aws=AKIAABCDEFGHIJKLMNOP
        password="SuperSecret123"
        cipher=AES/ECB/PKCS5Padding
        webview=addJavascriptInterface
        exec=Runtime.getRuntime().exec
        sdk=com.tencent.mm.opensdk.openapi.WXAPIFactory
        """);
}
var apkResult = await Execute(new ApkScanFeature(), Request("apkscan", apkPath));
Check(apkResult.Records.Any(x => x.Title == "基本信息" && x.Detail.Contains("com.ruoyi.demo")), "APK Manifest 解析失败");
Check(apkResult.Records.Any(x => x.Title == "应用可调试"), "APK 可调试检测失败");
Check(apkResult.Records.Any(x => x.Title == "允许明文流量"), "APK 明文流量检测失败");
Check(apkResult.Records.Any(x => x.Title == "导出组件"), "APK 导出组件检测失败");
Check(apkResult.Records.Any(x => x.Data["category"] == "敏感信息" && x.Title.Contains("AccessKey")), "APK 凭证提取失败");
Check(apkResult.Records.Any(x => x.Title == "弱加密算法或 ECB 模式"), "APK 弱加密审计失败");
Check(apkResult.Records.Any(x => x.Title == "WebView JavaScript 接口暴露"), "APK WebView 审计失败");
Check(apkResult.Files.Any(f => f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) && File.Exists(f)),
    "APK CSV 未生成");
Check(apkResult.Files.Any(f => f.EndsWith(".html", StringComparison.OrdinalIgnoreCase) && File.Exists(f)),
    "APK HTML 报告未生成");
Check(apkResult.Records.Any(x => x.Title == "微信开放 SDK"), "APK 第三方 SDK 识别失败");

var smaliDir = Path.Combine(root, "fixtures", "smali", "com", "ruoyi", "demo");
Directory.CreateDirectory(smaliDir);
File.WriteAllText(Path.Combine(root, "fixtures", "smali", "AndroidManifest.xml"),
    """
    <?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
              package="com.ruoyi.smali" android:versionName="2.0" android:versionCode="2">
      <application android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true" />
      </application>
    </manifest>
    """);
File.WriteAllText(Path.Combine(smaliDir, "Main.smali"),
    """
    .class public Lcom/ruoyi/demo/MainActivity;
    .super Landroid/app/Activity;
    .method public onCreate()V
        const-string v0, "https://smali.example.com/api"
        const-string v1, "LTAI1234567890ABCD"
        const-string v2, "AES/ECB/PKCS5Padding"
        const-string v3, "com.tencent.mm.opensdk.openapi.WXAPIFactory"
        return-void
    .end method
    """);
var smaliResult = await Execute(new ApkScanFeature(), Request("apkscan", Path.Combine(root, "fixtures", "smali"),
    ("input", "smali"), ("modules", "all")));
Check(smaliResult.Records.Any(x => x.Title == "基本信息" && x.Detail.Contains("com.ruoyi.smali")),
    "Smali 目录 Manifest 解析失败");
Check(smaliResult.Records.Any(x => x.Title == "输入类型" && x.Detail.Contains("Smali")), "Smali 输入类型识别失败");
Check(smaliResult.Records.Any(x => x.Title == "应用可调试"), "Smali 安全审计失败");
Check(smaliResult.Records.Any(x => x.Data["category"] == "敏感信息" && x.Title.Contains("AccessKey")),
    "Smali 敏感信息提取失败");
Check(smaliResult.Records.Any(x => x.Title == "微信开放 SDK"), "Smali 第三方 SDK 识别失败");
var deepApkResult = await Execute(new ApkScanFeature(),
    Request("apkscan", apkPath, ("deep", "true"), ("jadx", Path.Combine(root, "missing-jadx.bat"))));
Check(deepApkResult.Records.Any(x => x.Title == "深度模式跳过"), "APK 深度模式缺少 JADX 时未优雅跳过");

string? FindUp(string relative)
{
    for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
    {
        var candidate = Path.Combine(dir.FullName, relative);
        if (File.Exists(candidate)) return candidate;
    }
    return null;
}

var realApk = FindUp(Path.Combine("app", "com.thewalleyapp.apk"));
if (realApk is not null)
{
    var realResult = await Execute(new ApkScanFeature(), Request("apkscan", realApk, ("modules", "info")));
    Check(realResult.Records.Any(x => x.Title == "基本信息" && x.Data["target"] == realApk &&
                                      !x.Detail.Contains("包名 ；")),
        "真实 APK 的 AXML Manifest 解析失败");
}

var packedApk = FindUp(Path.Combine("app", "渡鸦科技社专属小红书全自动曝光炮机V10.0免检版.apk"));
if (packedApk is not null)
{
    var packedResult = await Execute(new ApkScanFeature(), Request("apkscan", packedApk, ("modules", "info")));
    Check(packedResult.Records.Any(x => x.Title == "基本信息" && !x.Detail.Contains("包名 ；") &&
                                        !x.Detail.Contains("权限 0 项")),
        "加固 APK 的 AXML Manifest 解析失败");
}

try
{
    await Execute(new RuoYiScanFeature(), Request("ruoyi", "127.0.0.1:1", ("modules", "unknown")));
    Check(false, "若依未知检测项未被拒绝");
}
catch (InvalidOperationException error)
{
    Check(error.Message.Contains("未知若依检测项"), "若依未知检测项提示错误");
}

await using (var fixture = new LocalFixture())
{
    var dirOutput = Path.Combine(root, "exports", "dir.csv");
    var dirRequest = Request("dir", fixture.BaseUrl, ("module", "springboot"), ("m", "get"), ("t", "16"));
    dirRequest.Output = dirOutput;
    var dir = await Execute(new DirScanFeature(), dirRequest);
    Check(dir.Records.Any(x => x.Value.Contains("/druid/login.html", StringComparison.OrdinalIgnoreCase)
        && x.Data["status"] == "200" && x.Data["bypass"] == "True"), "目录扫描未通过 X-Forwarded-For 重试受限路径");
    Check(File.Exists(dirOutput) && dir.Files.Contains(dirOutput), "目录扫描 CSV 未生成");
    Check((await File.ReadAllTextAsync(dirOutput)).Contains("druid/login.html", StringComparison.OrdinalIgnoreCase), "目录扫描 CSV 缺少命中记录");

    var cmsOutput = Path.Combine(root, "exports", "cms.csv");
    var cmsRequest = Request("cms", fixture.BaseUrl, ("cms-mode", "rapid"));
    cmsRequest.Output = cmsOutput;
    var cms = await Execute(new CmsFeature(), cmsRequest);
    Check(cms.Records.Any(x => x.Status == "success" && x.Value == "wordpress"), "CMS Rapid 模式未识别 WordPress");
    Check(File.Exists(cmsOutput) && (await File.ReadAllTextAsync(cmsOutput)).Contains("wordpress", StringComparison.OrdinalIgnoreCase), "CMS CSV 缺少识别结果");
    var holdsword = await Execute(new CmsFeature(), Request("cms", fixture.BaseUrl, ("cms-mode", "holdsword")));
    Check(holdsword.Records.Any(x => x.Status == "success" && x.Value == "WordPress"), "CMS HoldSword 模式未使用子目录指纹识别 WordPress");

    var webOutput = Path.Combine(root, "exports", "webscan.csv");
    var webRequest = Request("webscan", fixture.BaseUrl, ("webscan-mode", "jsfinder"), ("scan-mode", "simple"));
    webRequest.Output = webOutput;
    var web = await Execute(new WebScanFeature(), webRequest);
    Check(web.Records.Any(x => x.Value.EndsWith("/api/token.json", StringComparison.OrdinalIgnoreCase)), "JSFinder 未提取 JS 中的 API 地址");
    Check(web.Records.Any(x => x.Value.EndsWith("/api/health.json", StringComparison.OrdinalIgnoreCase)), "JSFinder 未提取页面链接");
    Check(File.Exists(webOutput), "WebScan CSV 未生成");
    var apiWeb = await Execute(new WebScanFeature(), Request("webscan", fixture.BaseUrl,
        ("webscan-mode", "apifinder"), ("scan-mode", "simple")));
    Check(apiWeb.Records.Any(x => x.Value.EndsWith("/api/token.json", StringComparison.OrdinalIgnoreCase)),
        "APIFinder simple 模式未抓取 JS 中的接口地址");
    Check(WebScanFeature.DetectSensitiveInfo(fixture.BaseUrl + "api/config", "password = 'abcdefghijklmnop'")
        .Intersect(["config", "secret"]).Count() == 2, "APIFinder 敏感信息规则不完整");

    var infoOutput = Path.Combine(root, "exports", "infoleak.csv");
    var infoRequest = Request("infoleak", fixture.BaseUrl, ("info-mode", "basic"), ("t", "4"));
    infoRequest.Output = infoOutput;
    var info = await Execute(new InfoLeakFeature(), infoRequest);
    Check(info.Records.Any(x => x.Value.EndsWith("/fckeditor/_samples/default.html", StringComparison.OrdinalIgnoreCase)
        && x.Title == "编辑器信息泄漏"), "信息泄露 basic 模式未命中敏感内容");
    Check(File.Exists(infoOutput), "信息泄露 CSV 未生成");

    var paths = Bypass403Feature.CreatePaths("/private");
    Check(paths.Contains("/private/..;/") && paths.Contains("/%2e/private"), "403 路径变体规则不完整");
    var bypass = await Execute(new Bypass403Feature(), Request("bypass403", fixture.BaseUrl + "private", ("path", "/private")));
    Check(bypass.Records.Any(x => x.Data["kind"] == "伪造Header" && x.Status == "success"), "403 伪造 Header 变体未验证成功");
    Check(bypass.Records.Any(x => x.Data["kind"] == "路径重写" && x.Status == "success"), "403 路径重写变体未验证成功");
    Check(bypass.Files.Count == 1 && File.Exists(bypass.Files[0]), "403 文本报告未生成");

    var upload = await Execute(new UploadFeature(), Request("upload", fixture.BaseUrl + "upload-form",
        ("upload-mode", "auto"), ("true-regex", "successfully uploaded"), ("skip-recon", "true"),
        ("legit-extensions", "jpg"), ("upload-template", "basicjsp"), ("uploads-path", "/uploads/"),
        ("detect-all", "false"), ("threads", "4")));
    Check(upload.Records.Any(x => x.Title == "发现代码执行入口" && x.Value.Contains("/uploads/", StringComparison.OrdinalIgnoreCase)),
        "上传扫描未识别表单、上传文件并验证代码执行入口");
    Check(upload.Files.Count == 1 && File.Exists(upload.Files[0]), "上传扫描 CSV 未生成");

    var lfi = await Execute(new LfiFeature(), Request("lfi", fixture.BaseUrl + "lfi?file=index",
        ("lfi-depth", "1"), ("lfi-payload", "/etc/passwd"), ("lfi-keyword", "root:x:")));
    Check(lfi.Records.Any(x => x.Title == "可能存在文件包含/目录遍历" && x.Value == "file"), "LFI 未命中本地文件包含样本");
    var shell = await Execute(new LfiFeature(), Request("lfi", fixture.BaseUrl + "lfi?file=index",
        ("lfi-shell", "simple"), ("command", "/etc/passwd"), ("lfi-param", "file")));
    Check(shell.Records.Any(x => x.Data.TryGetValue("output", out var output) && output.Contains("root:x:", StringComparison.Ordinal)),
        "LFI 页内伪 Shell 未返回结构化文件内容");

    var svn = await Execute(new LeakAttackFeature(), Request("leakattack", fixture.BaseUrl + "svn-site",
        ("mode", "svn"), ("t", "2")));
    Check(Restored(svn, "recovered.txt", "svn recovered\n"), "SVN wc.db/pristine 未恢复并校验源码文件");

    var git = await Execute(new LeakAttackFeature(), Request("leakattack", fixture.BaseUrl + "git-site",
        ("mode", "git"), ("t", "2")));
    Check(Restored(git, "git.txt", "git recovered\n"), "Git DIRC/loose object 未恢复并校验源码文件");

    var dsStore = await Execute(new LeakAttackFeature(), Request("leakattack", fixture.BaseUrl + "ds-site",
        ("mode", "ds_store"), ("t", "2")));
    Check(Restored(dsStore, "readme.txt", "ds root\n"), "DS_Store Buddy/B 树未恢复根目录文件");
    Check(Restored(dsStore, "docs/inside.txt", "ds nested\n"), "DS_Store 未递归恢复子目录文件");

    var webIp = await Execute(new IpFeature(), Request("ip", "127.0.0.1", ("mode", "web_discovery"),
        ("web_ports", fixture.Port.ToString()), ("timeout", "2")));
    Check(webIp.Records.Any(x => x.Title == "Web 服务" && x.Status == "success" &&
        x.Data.GetValueOrDefault("port") == fixture.Port.ToString() && x.Data.GetValueOrDefault("status_code") == "200"),
        "IP Web 发现未通过本机 HTTP 服务生成结构化结果");
    Check(webIp.Files.Count == 1 && File.Exists(webIp.Files[0]), "IP Web 发现 CSV 未生成");

    var portIp = await Execute(new IpFeature(), Request("ip", "127.0.0.1", ("mode", "port_scan"),
        ("ports", fixture.Port.ToString()), ("t", "2")));
    Check(portIp.Records.Any(x => x.Title == "开放端口" && x.Data.GetValueOrDefault("port") == fixture.Port.ToString() &&
        x.Data.TryGetValue("service", out var service) && service.StartsWith("http", StringComparison.OrdinalIgnoreCase)),
        "IP Socket 端口扫描未识别本机 HTTP 横幅");

    var waf = await Execute(new WafFeature(), Request("waf", fixture.BaseUrl + "waf", ("waf-mode", "identify"), ("timeout", "2")));
    Check(waf.Records.Any(x => x.Data.GetValueOrDefault("plugin") == "cloudflare"), "WAF identify 未通过正常响应 Server 头识别 Cloudflare");
    Check(waf.Records.Any(x => x.Title == "请求统计" && x.Data.GetValueOrDefault("signatures") == "216"), "WAF identify 未完整执行签名库");
    var wafBypass = await Execute(new WafFeature(), Request("waf", fixture.BaseUrl + "waf", ("waf-mode", "bypass"),
        ("attack-type", "sqli"), ("tampers", "space2comment"), ("timeout", "2")));
    Check(wafBypass.Records.Any(x => x.Data.GetValueOrDefault("tamper") == "space2comment" && x.Data.GetValueOrDefault("bypass") == "true"),
        "WAF bypass 未对本机拦截基线验证 tamper 绕过结果");

    var h2 = await Execute(new PocFeature(), Request("poc", fixture.BaseUrl, ("rule", "h2console_unauth"), ("timeout", "2")));
    Check(h2.Records.Single().Data["matched"] == "True" && h2.Records.Single().Status == "success", "POC H2 verify 未命中本机响应指纹");
    Check(h2.Files.Count == 1 && File.Exists(h2.Files[0]), "POC verify CSV 未生成");

    var requestsBeforeRejectedAttack = fixture.RequestCount;
    try
    {
        _ = await Execute(new PocFeature(), Request("poc", fixture.BaseUrl, ("rule", "CVE_2022_1388"), ("action", "attack")));
        Check(false, "POC attack 缺少 confirm 时未拒绝");
    }
    catch (InvalidOperationException error)
    {
        Check(error.Message.Contains("confirm", StringComparison.OrdinalIgnoreCase), "POC attack 拒绝原因不是 confirm 授权");
    }
    Check(fixture.RequestCount == requestsBeforeRejectedAttack, "POC attack 在授权确认前发起了网络请求");
    var f5 = await Execute(new PocFeature(), Request("poc", fixture.BaseUrl, ("rule", "CVE_2022_1388"),
        ("action", "attack"), ("confirm", "true"), ("command", "id"), ("timeout", "2")));
    Check(f5.Records.Single().Data["matched"] == "True" && f5.Records.Single().Data["action"] == "attack"
        && f5.Records.Single().Data["command_output"] == "uid=0(root)", "POC F5 attack 委托或响应解析失败");
    Check(f5.Files.Count == 1 && File.Exists(f5.Files[0]), "POC attack CSV 未生成");
}

await using (var dns = new LocalDnsFixture())
{
    var direct = await NativeDns.QueryAsync("example.com", DnsRecordType.A, dns.Server, 2, CancellationToken.None);
    Check(direct.Records.Any(x => x.Type == DnsRecordType.A && x.Value == "192.0.2.10" && x.Ttl == 60),
        "原生 DNS Wire 未解析本机 UDP A 记录");
    var domain = await Execute(new DomainFeature(), Request("domain", "example.com", ("mode", "dns"),
        ("dns_server", dns.Server), ("timeout", "2")));
    Check(domain.Records.Any(x => x.Title == "A 记录" && x.Value == "192.0.2.10" && x.Data["type"] == "A"),
        "域名 DNS 模块未返回结构化 A 记录");
    Check(domain.Records.Any(x => x.Title == "TXT 记录" && x.Value == "v=spf1 -all"),
        "域名 DNS 模块未返回 TXT 记录");
    Check(domain.Files.Count == 1 && File.Exists(domain.Files[0]), "域名 DNS CSV 未生成");
}

await using (var whois = new LocalWhoisFixture())
{
    var domain = await Execute(new DomainFeature(), Request("domain", "example.com", ("mode", "whois"),
        ("whois_server", "127.0.0.1"), ("whois_port", whois.Port.ToString()), ("rdap", "false"), ("timeout", "2")));
    Check(domain.Records.Any(x => x.Title == "Domain Name" && x.Value == "EXAMPLE.COM" && x.Data["server"] == "127.0.0.1"),
        "域名 WHOIS 模块未解析本机 TCP 43 响应");
    Check(domain.Records.Any(x => x.Title == "Registrar" && x.Value == "Fixture Registrar"),
        "域名 WHOIS 模块未返回注册商字段");
    Check(whois.Queries.Count == 2 && whois.Queries.All(x => x == "example.com"), "WHOIS 查询报文或 referral 重试次数错误");
}

// wxapkg 解包与解密：现场构造明文与加密包，验证文件写出、API 提取与敏感信息检测。
{
    var wxRoot = Path.Combine(root, "wxapkg");
    Directory.CreateDirectory(wxRoot);
    var script = "const baseURL = \"https://api.example.com\";\n"
        + "const appId = \"wx1234567890abcdef\";\n"
        + "axios.get(\"/api/v1/user/list\");\n"
        + "wx.request({ url: \"/api/v1/login\", method: \"POST\", data: { username: \"u\", password: \"p\" } });\n"
        + "const contact = \"13800138000\";\n"
        + new string('/', 1200);
    var files = new List<(string Name, byte[] Data)>
    {
        ("app.js", Encoding.UTF8.GetBytes(script)),
        ("app.json", Encoding.UTF8.GetBytes("""{"pages":["pages/index/index"]}""")),
    };
    var plainPath = Path.Combine(wxRoot, "plain.wxapkg");
    File.WriteAllBytes(plainPath, BuildPlainWxapkg(files));
    var plainResult = await Execute(new WxapkgFeature(), Request("wxapkg", plainPath,
        ("out", Path.Combine(wxRoot, "out")), ("online", "false")));
    Check(plainResult.Records.Any(record => record.Title == "解包成功"), "wxapkg 明文包未解包成功");
    Check(File.Exists(Path.Combine(wxRoot, "out", "plain", "app.js")), "wxapkg 未写出解包文件");
    Check(plainResult.Records.Any(record => record.Title == "API" && record.Value.Contains("/api/v1/user/list")), "wxapkg 未提取 axios 接口");
    Check(plainResult.Records.Any(record => record.Title == "API" && record.Value.Contains("/api/v1/login")), "wxapkg 未提取 wx.request 接口");
    Check(plainResult.Records.Any(record => record.Title == "敏感信息" && record.Value == "13800138000"), "wxapkg 未检出手机号");

    var encryptedPath = Path.Combine(wxRoot, "wx1234567890abcdef.wxapkg");
    File.WriteAllBytes(encryptedPath, EncryptWxapkg(File.ReadAllBytes(plainPath), "wx1234567890abcdef"));
    var encryptedResult = await Execute(new WxapkgFeature(), Request("wxapkg", encryptedPath,
        ("out", Path.Combine(wxRoot, "out2")), ("online", "false")));
    Check(encryptedResult.Records.Any(record => record.Title == "解包成功" && record.Detail.Contains("已解密")), "wxapkg 加密包未解密成功");
    Check(encryptedResult.Records.Any(record => record.Title == "敏感信息" && record.Value == "13800138000"), "wxapkg 解密后未检出手机号");
}

// 社工字典：pydictor 核心规则的黄金输出、过滤顺序、限额与取消清理。
Check(SocialDictRules.FieldNames.Length == 15 && SocialDictRules.FieldNames.Distinct().Count() == 15,
    "socialdict 应支持 15 类不重复的 SEDB 信息字段");
Check(NativeResources.ReadLines("socialdict/weakpass/ChineseWeakPass1000.txt").Count > 900 &&
    NativeResources.ReadLines("socialdict/weakpass/UserCommonPass.txt").Count > 0, "socialdict 内置 SEDB 弱密码资源不完整");

var socialBase = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "base"),
    ("base-type", "d"), ("min-length", "1"), ("max-length", "2")));
var socialBaseItems = SocialDictRules.Generate(socialBase).ToArray();
Check(SocialDictRules.Estimate(socialBase) == 110 && socialBaseItems.Length == 110 &&
    socialBaseItems[0] == "0" && socialBaseItems[^1] == "99", "socialdict base 数字黄金输出错误");
var socialChar = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "char"),
    ("chars", "ab"), ("min-length", "1"), ("max-length", "2")));
Check(SocialDictRules.Generate(socialChar).SequenceEqual(new[] { "a", "b", "aa", "ab", "ba", "bb" }),
    "socialdict char 自定义字符顺序错误");
var socialChunk = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "chunk"), ("chunks", "a\nb\nc")));
Check(SocialDictRules.Estimate(socialChunk) == 6 && SocialDictRules.Generate(socialChunk).OrderBy(x => x)
    .SequenceEqual(new[] { "abc", "acb", "bac", "bca", "cab", "cba" }), "socialdict chunk 全排列错误");
var socialConf = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "conf"),
    ("conf", "[a,b]{1,1}<none>_[0-1]{1,1}<none>")));
Check(SocialDictRules.Estimate(socialConf) == 4 && SocialDictRules.Generate(socialConf)
    .SequenceEqual(new[] { "a_0", "a_1", "b_0", "b_1" }), "socialdict conf 模板分段或笛卡尔积错误");
var socialConfEncode = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "conf"),
    ("conf", "[a]{1,1}<b64>")));
Check(SocialDictRules.Generate(socialConfEncode).Single() == "YQ==", "socialdict conf 段内编码错误");
var socialExtend = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "extend"),
    ("seeds", "Admin"), ("level", "5"), ("extend-prefix", "^"), ("extend-middle", "-"), ("extend-suffix", "$")));
var socialExtendItems = SocialDictRules.Generate(socialExtend).ToArray();
Check(socialExtendItems.Contains("Admin") && socialExtendItems.Contains("^Admin") &&
    socialExtendItems.Contains("Admin$") && socialExtendItems.Contains("Admin-Admin"), "socialdict extend 自定义前中后缀或原词变形错误");
Check(SocialDictRules.Leet("aabb", 0) == "4466" && SocialDictRules.Leet("aabb", 11) == "4abb" &&
    SocialDictRules.Leet("aabb", 21) == "aab6", "socialdict leet 0/11/21 兼容语义错误");

var socialPid4 = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "pid4"), ("sex", "m")));
Check(SocialDictRules.Estimate(socialPid4) == 99 * 55 && SocialDictRules.Generate(socialPid4).First() == "0110" &&
    SocialDictRules.Generate(socialPid4).Last() == "999X", "socialdict pid4 顺序码或性别规则错误");
var socialPid6 = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "pid6"), ("sex", "f")));
Check(SocialDictRules.Estimate(socialPid6) == 31 * 99 * 55 && SocialDictRules.Generate(socialPid6).First() == "010100",
    "socialdict pid6 日期与顺序码组合错误");
var socialPid8 = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "pid8")));
Check(SocialDictRules.Estimate(socialPid8) == 12 * 31 * 99 * 110 && SocialDictRules.Generate(socialPid8).First() == "01010100",
    "socialdict pid8 数量估算或黄金输出错误");
var socialBirthday = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "birthday"),
    ("start-date", "19900101"), ("end-date", "19900102")));
Check(SocialDictRules.Estimate(socialBirthday) == 20 && SocialDictRules.Generate(socialBirthday).Contains("900102"),
    "socialdict birthday 日期范围或派生格式错误");

NativeScanRequest SocialRuleRequest(string rule) => Request("socialdict", "", ("mode", "sedb"), ("rules", rule), ("level", "5"),
    ("social", """[{"key":"cname","value":"zq"},{"key":"ename","value":"alice"},{"key":"sname","value":"zs"},{"key":"birth","value":"19900101"},{"key":"usedpwd","value":"oldpass"},{"key":"phone","value":"13800138000"},{"key":"uphone","value":"13900139000"},{"key":"hphone","value":"01012345678"},{"key":"email","value":"alice@example.com"},{"key":"postcode","value":"100000"},{"key":"nickname","value":"neo"},{"key":"idcard","value":"110105199001011234"},{"key":"jobnum","value":"A100"},{"key":"otherdate","value":"20200202"},{"key":"usedchar","value":"xyz"}]"""));
foreach (var item in new Dictionary<string, string>
{
    ["single"] = "110105", ["sd"] = "zq19900101", ["eb"] = "alice19900101",
    ["mail"] = "alice@example.comzq", ["nb"] = "neo19900101", ["sb"] = "zs19900101ZS",
    ["nn"] = "1990010113800138000", ["sn"] = "oldpass19900101", ["ss"] = "zqalice",
})
{
    var parsed = SocialDictFeature.ParseOptions(SocialRuleRequest(item.Key));
    Check(SocialDictRules.Generate(parsed).Contains(item.Value), $"socialdict SEDB {item.Key} 规则缺少预期组合 {item.Value}");
}

var socialFilter = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "char"), ("chars", "ab"),
    ("head", "A"), ("tail", "1"), ("filter-length", "true"), ("filter-min", "4"), ("filter-max", "4"),
    ("occur-letter", "=3"), ("occur-digital", "=1"), ("occur-special", "=0"),
    ("types-letter", "=3"), ("types-digital", "=1"), ("regex", "A.*"), ("encode", "b64")));
Check(SocialDictPipeline.TryTransform("bc", socialFilter, out var socialEncoded) &&
    socialEncoded == Convert.ToBase64String(Encoding.UTF8.GetBytes("Abc1")), "socialdict 前后缀→长度→occur→types→正则→编码管线顺序错误");
Check(!SocialDictPipeline.TryTransform("12", socialFilter, out _), "socialdict 字符条件过滤未生效");
var socialRegex = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "char"), ("chars", "ab"), ("regex", "b")));
Check(!SocialDictPipeline.TryTransform("ab", socialRegex, out _) && SocialDictPipeline.TryTransform("ba", socialRegex, out _),
    "socialdict 正则应模拟 Python re.match 从开头匹配");
var socialUrl = SocialDictFeature.ParseOptions(Request("socialdict", "", ("mode", "char"), ("chars", "ab"), ("encode", "url")));
Check(SocialDictPipeline.TryTransform("a/b c", socialUrl, out var socialUrlValue) && socialUrlValue == "a/b%20c",
    "socialdict URL 编码未兼容保留斜杠");

var socialLimitPath = Path.Combine(root, "socialdict", "limited.txt");
var socialLimitRequest = Request("socialdict", "", ("mode", "base"), ("base-type", "d"),
    ("min-length", "1"), ("max-length", "2"), ("max-lines", "12"));
socialLimitRequest.Output = socialLimitPath;
var socialLimitResult = await Execute(new SocialDictFeature(), socialLimitRequest);
Check(File.ReadAllLines(socialLimitPath).Length == 12 && socialLimitResult.Summary.Contains("输出限额") &&
    socialLimitResult.Records.Any(record => record.Data.TryGetValue("truncated", out var value) && value == "True") &&
    socialLimitResult.Records.Single(record => record.Title.StartsWith("样例预览")).Value.Split(Environment.NewLine).Length == 5,
    "socialdict 最大行数、截断摘要或五条样例预览错误");

async Task<bool> RejectedSocial(NativeScanRequest request, string message)
{
    try { _ = await Execute(new SocialDictFeature(), request); return false; }
    catch (InvalidOperationException error) { return error.Message.Contains(message, StringComparison.OrdinalIgnoreCase); }
}
var socialOverflowPath = Path.Combine(root, "socialdict", "overflow.txt");
var socialOverflowRequest = Request("socialdict", "", ("mode", "base"), ("base-type", "d"),
    ("min-length", "1"), ("max-length", "7"), ("max-candidates", "100"));
socialOverflowRequest.Output = socialOverflowPath;
Check(await RejectedSocial(socialOverflowRequest, "最大候选数"), "socialdict 估算超限未被拒绝");
Check(!File.Exists(socialOverflowPath) && !File.Exists(socialOverflowPath + ".partial"), "socialdict 估算拒绝前不应创建输出文件");
Check(await RejectedSocial(Request("socialdict", "", ("mode", "char"), ("chars", "a"), ("regex", "[")), "正则"),
    "socialdict 非法正则未校验");

var socialCancelPath = Path.Combine(root, "socialdict", "cancelled.txt");
using (var socialCancellation = new CancellationTokenSource())
{
    IEnumerable<string> CancelAfterFirst()
    {
        yield return "first";
        socialCancellation.Cancel();
        yield return "second";
    }
    var cancelled = false;
    var cancelContext = new NativeExecutionContext("social-cancel", Path.Combine(root, "socialdict"), (_, _) => { }, (_, _) => { });
    try
    {
        _ = await SocialDictPipeline.WriteAsync(CancelAfterFirst(), socialBase, socialCancelPath, cancelContext, 2, socialCancellation.Token);
    }
    catch (OperationCanceledException) { cancelled = true; }
    Check(cancelled && !File.Exists(socialCancelPath) && !File.Exists(socialCancelPath + ".partial"),
        "socialdict 取消后未清理 .partial 临时文件");
}

var events = new List<string>();
using (var manager = new NativeJobManager(root, (channel, _) => { lock (events) events.Add(channel); }))
{
    var expected = new[] { "shellgen", "msmap", "dir", "cms", "webscan", "wxapkg", "water", "swagger", "jwt", "waf", "bypass403", "infoleak", "leakattack", "upload", "lfi", "ip", "domain", "track", "poc", "vulnscan", "ruoyi", "apidoc", "apibatch", "oss", "cloud", "mapkey", "socialdict", "apkscan" };
    Check(expected.All(manager.NativeFeatures.Contains) && manager.NativeFeatures.Count() == expected.Length, "28 个原生功能注册不完整");

    var catalog = NativeFeatureCatalog.Describe(manager.NativeFeatures);
    Check(catalog.Count == expected.Length, "MCP 内置功能目录数量不匹配");
    var batchEntry = catalog.OfType<JsonObject>()
        .FirstOrDefault(item => item["id"]?.ToString() == "apibatch");
    Check(batchEntry is not null && batchEntry["name"]?.ToString() == "API 批量测试",
        "MCP 内置功能目录缺少 apibatch 名称");
    var batchParams = batchEntry?["params"] as JsonArray;
    Check(batchParams is not null && batchParams.OfType<JsonObject>().Any(item => item["key"]?.ToString() == "list"),
        "MCP 内置功能目录未解析出 apibatch 的 list 参数");
    Check(batchParams!.OfType<JsonObject>().Any(item => item["key"]?.ToString() == "base"),
        "MCP 内置功能目录未解析出 apibatch 的 base 参数");
    var apidocEntry = catalog.OfType<JsonObject>()
        .FirstOrDefault(item => item["id"]?.ToString() == "apidoc");
    Check(apidocEntry?["target"]?.ToString() == "url", "MCP 内置功能目录 target 类型解析错误");

    var job = manager.Start(Request("shellgen", options: ("language", "asp")));
    var id = job["jobId"]!.GetValue<string>();
    var snapshot = await WaitForJob(manager, id);
    Check(snapshot["status"]!.GetValue<string>() == "completed", "生成作业未正常完成");
    Check(snapshot["files"]!.AsArray().Count == 1, "生成文件数量错误");
    Check(snapshot["records"]!.AsArray().Count == 2, "生成结果记录数量错误");

    manager.Register(new BlockingFeature());
    var blocking = manager.Start(Request("blocking"));
    var blockingId = blocking["jobId"]!.GetValue<string>();
    manager.Cancel(blockingId);
    var cancelled = await WaitForJob(manager, blockingId);
    Check(cancelled["status"]!.GetValue<string>() == "cancelled", "原生作业未响应取消");
    lock (events)
    {
        Check(events.Contains("native-scan-progress"), "缺少进度事件");
        Check(events.Contains("native-scan-finished"), "缺少完成事件");
    }
}

try { Directory.Delete(root, true); } catch (IOException) { }

if (failures.Count > 0)
{
    foreach (var failure in failures) Console.Error.WriteLine("FAIL: " + failure);
    return 1;
}
static string LocalJwt(string secret, string payloadJson) => LocalJwtBytes(Encoding.UTF8.GetBytes(secret), payloadJson);

static string LocalJwtBytes(byte[] secret, string payloadJson)
{
    static string Encode(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    var header = Encode("""{"alg":"HS256","typ":"JWT"}""");
    var payload = Encode(payloadJson);
    var input = header + "." + payload;
    var signature = Convert.ToBase64String(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(input)))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    return input + "." + signature;
}

static RSA CreateExponentThreeRsa()
{
    while (true)
    {
        using var source = RSA.Create(512);
        var parameters = source.ExportParameters(true);
        var p = new BigInteger(parameters.P!, isUnsigned: true, isBigEndian: true);
        var q = new BigInteger(parameters.Q!, isUnsigned: true, isBigEndian: true);
        var phi = (p - BigInteger.One) * (q - BigInteger.One);
        if (phi % 3 == BigInteger.Zero) continue;
        var privateExponent = (2 * phi + BigInteger.One) / 3;
        parameters.Exponent = [3];
        parameters.D = Padded(privateExponent, parameters.Modulus!.Length);
        parameters.DP = Padded(privateExponent % (p - BigInteger.One), parameters.DP!.Length);
        parameters.DQ = Padded(privateExponent % (q - BigInteger.One), parameters.DQ!.Length);
        var rsa = RSA.Create();
        rsa.ImportParameters(parameters);
        return rsa;
    }
}

static byte[] Padded(BigInteger value, int size)
{
    var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
    if (bytes.Length == size) return bytes;
    var padded = new byte[size];
    bytes.CopyTo(padded, size - bytes.Length);
    return padded;
}

static string LocalRsaJwt(RSA rsa, string payloadJson)
{
    static string Encode(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    var input = Encode("""{"alg":"RS256","typ":"JWT"}""") + "." + Encode(payloadJson);
    var signature = Convert.ToBase64String(rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    return input + "." + signature;
}

static long JwtExp(string token)
{
    var segment = token.Split('.')[1].Replace('-', '+').Replace('_', '/');
    segment += (segment.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
    return JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(segment)))!["exp"]!.GetValue<long>();
}

/// <summary>构造符合 wxapkg 规范的明文包：文件头 + 索引表 + 数据区，全部使用大端序。</summary>
static byte[] BuildPlainWxapkg(IReadOnlyList<(string Name, byte[] Data)> files)
{
    var names = files.Select(file => Encoding.UTF8.GetBytes(file.Name)).ToArray();
    var indexLength = 0;
    for (var i = 0; i < files.Count; i++) indexLength += 4 + names[i].Length + 4 + 4;
    var dataStart = 14 + 4 + indexLength;

    using var stream = new MemoryStream();
    stream.WriteByte(0xBE);
    WriteUInt32BigEndian(stream, 0);
    WriteUInt32BigEndian(stream, (uint)indexLength);
    WriteUInt32BigEndian(stream, (uint)files.Sum(file => file.Data.Length));
    stream.WriteByte(0xED);
    WriteUInt32BigEndian(stream, (uint)files.Count);

    var offset = (uint)dataStart;
    for (var i = 0; i < files.Count; i++)
    {
        WriteUInt32BigEndian(stream, (uint)names[i].Length);
        stream.Write(names[i]);
        WriteUInt32BigEndian(stream, offset);
        WriteUInt32BigEndian(stream, (uint)files[i].Data.Length);
        offset += (uint)files[i].Data.Length;
    }
    foreach (var file in files) stream.Write(file.Data);
    return stream.ToArray();
}

static void WriteUInt32BigEndian(Stream stream, uint value)
{
    stream.WriteByte((byte)(value >> 24));
    stream.WriteByte((byte)(value >> 16));
    stream.WriteByte((byte)(value >> 8));
    stream.WriteByte((byte)value);
}

/// <summary>按 V1MMWX + AES(前 1023 字节) + XOR(其余字节) 构造加密包。</summary>
static byte[] EncryptWxapkg(byte[] plain, string appId)
{
    const int headLength = 1023;
    var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(appId),
        Encoding.ASCII.GetBytes("saltiest"), 1000, HashAlgorithmName.SHA1, 32);
    using var aes = Aes.Create();
    aes.Mode = CipherMode.CBC;
    aes.Padding = PaddingMode.PKCS7;
    aes.Key = key;
    aes.IV = Encoding.ASCII.GetBytes("the iv: 16 bytes");
    using var encryptor = aes.CreateEncryptor();
    var encryptedHead = encryptor.TransformFinalBlock(plain, 0, headLength);
    var xorKey = (byte)appId[^2];
    using var stream = new MemoryStream();
    stream.Write(Encoding.ASCII.GetBytes("V1MMWX"));
    stream.Write(encryptedHead);
    for (var i = headLength; i < plain.Length; i++) stream.WriteByte((byte)(plain[i] ^ xorKey));
    return stream.ToArray();
}

Console.WriteLine("PASS: 28 个原生功能、社工字典 10 模式/15 字段/9 规则/过滤/编码/限额/取消、若依专项检测、API 文档发现、API 批量测试、wxapkg、JWT、Swagger、MSMAP、WAF、POC、VulnScan、本机协议、资源、CSV、授权与事件测试全部通过");
return 0;

/// <summary>MSMAP 组合矩阵、CLASS 结构、封装格式、路径、取消及非法输入回归。</summary>
internal static class MsmapRegression
{
    private static readonly MsmapFeature Feature = new();
    private static Action<bool, string> _check = (_, _) => { };
    private static string _root = "";

    internal static async Task RunAsync(string root, Action<bool, string> check)
    {
        _root = root;
        _check = check;
        Directory.CreateDirectory(_root);
        Check(Feature.Id == "msmap", "功能标识错误");

        var combinations = MsmapCatalog.EnumerateCombinations().ToArray();
        Check(combinations.Length == 132, "合法组合应为 132 个");
        Check(combinations.Select(item => item.Combination).Distinct().Count() == 132, "合法组合应全部唯一");
        var expectedCounts = new Dictionary<string, int>
        {
            ["tomcat/valve"] = 18, ["tomcat/listener"] = 18, ["tomcat/wsfilter"] = 10,
            ["tomcat/servlet"] = 18, ["resin/listener"] = 18, ["weblogic/listener"] = 5,
            ["spring/interceptor"] = 18, ["spring/handler"] = 11, ["jdk/javax"] = 16,
        };
        foreach (var pair in expectedCounts)
            Check(combinations.Count(item => $"{item.Container}/{item.Model}" == pair.Key) == pair.Value,
                $"组合数量错误：{pair.Key} 应为 {pair.Value}");

        for (var index = 0; index < combinations.Length; index++)
            await RunAndVerify(combinations[index] with { Format = "class" },
                Path.Combine(_root, "matrix", index.ToString("D3")));

        var ordinary = combinations.First(item => item.Combination == "java/tomcat/valve/raw/cmd");
        var handler = combinations.First(item => item.Combination == "java/spring/handler/raw/cmd");
        var jdk = combinations.First(item => item.Combination == "java/jdk/javax/raw/cmd");
        foreach (var item in new[] { ordinary, handler, jdk })
        foreach (var format in MsmapCatalog.Formats)
        {
            if (item.Model == "handler" && format is "jsp" or "jspx") continue;
            await RunAndVerify(item with { Format = format }, Path.Combine(_root, "formats", item.Container, format));
        }

        await RunAndVerify(ordinary with { Format = "java" }, Path.Combine(_root, "auto-java"), autoBuild: true);
        await RunAndVerify(ordinary with { Format = "source" }, Path.Combine(_root, "auto-source"), autoBuild: true);

        const string specialPassword = "  p\"\\\n\r\t\b\f\0é😀  ";
        await RunAndVerify(ordinary with { Password = specialPassword, Format = "all" },
            Path.Combine(_root, "aliases"), aliases: true);
        Check(MsmapTemplates.JavaEscape("a\"\\\n\r\t\b\f\0é😀") ==
            "a\\\"\\\\\\n\\r\\t\\b\\f\\u0000\\u00e9\\ud83d\\ude00", "Java 字符串转义错误");

        VerifyInvalidMatrix(combinations);
        await VerifyCustomSourcePath(ordinary);
        await VerifyCancellation(ordinary);
        await VerifyInvalidInputs(ordinary, handler, jdk);
    }

    private static NativeScanRequest CreateRequest(MsmapOptions item, string output, bool aliases = false,
        bool? autoBuild = null, string autoBuildKey = "auto-build")
    {
        var request = new NativeScanRequest { Feature = "msmap", Output = output };
        var prefix = aliases ? "mem-" : "";
        request.Options[prefix + "language"] = item.Language;
        request.Options[prefix + "container"] = item.Container;
        request.Options[prefix + "model"] = item.Model;
        request.Options[prefix + "decoder"] = item.Decoder;
        request.Options[prefix + "stub"] = item.Stub;
        request.Options[prefix + "password"] = item.Password;
        request.Options[prefix + "format"] = item.Format;
        if (autoBuild.HasValue) request.Options[autoBuildKey] = autoBuild.Value;
        return request;
    }

    private static async Task RunAndVerify(MsmapOptions item, string output, bool aliases = false,
        bool? autoBuild = null)
    {
        var request = CreateRequest(item, output, aliases, autoBuild);
        var effective = MsmapCatalog.Parse(request);
        Check(effective.Language == item.Language && effective.Container == item.Container &&
            effective.Model == item.Model && effective.Decoder == item.Decoder && effective.Stub == item.Stub &&
            effective.Password == item.Password && effective.Format == item.Format, $"参数解析错误：{item.Combination}");
        if (autoBuild.HasValue) Check(effective.AutoBuild == autoBuild.Value, $"auto-build 解析错误：{item.Format}");
        var progress = new List<int>();
        var logs = new List<string>();
        var context = new NativeExecutionContext("verify", _root, (value, _) => progress.Add(value),
            (_, message) => logs.Add(message));
        var result = await Feature.ExecuteAsync(request, context, CancellationToken.None);
        Check(progress.LastOrDefault() == 100 && progress.SequenceEqual(progress.OrderBy(value => value)), "进度未完成或发生倒退");
        Check(logs.Count == 1, "完成日志数量错误");
        await VerifyArtifacts(effective, output, result);
        if (Directory.Exists(output)) Directory.Delete(output, true);
    }

    private static async Task VerifyArtifacts(MsmapOptions item, string output, NativeScanResult result)
    {
        var root = Path.GetFullPath(output);
        var sourcePath = Path.Combine(root, RelativeSourcePath(item));
        var classPath = Path.Combine(root, RelativeClassPath(item));
        var expected = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { sourcePath };
        var source = MsmapTemplates.JavaSource(item);
        Check(await File.ReadAllTextAsync(sourcePath) == source, $"源码内容错误：{item.Combination}");
        Check(!(await File.ReadAllBytesAsync(sourcePath)).AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }),
            "源码不应带 UTF-8 BOM");

        byte[]? classBytes = null;
        byte[]? agentBytes = null;
        if (item.AutoBuild)
        {
            expected.Add(classPath);
            classBytes = await File.ReadAllBytesAsync(classPath);
            VerifyClass(item, source, classBytes, MsmapClassWriter.Build(item, source), "目标");
            if (item.Model == "javax")
            {
                var agentSourcePath = Path.Combine(root, "AgentFileless.java");
                var agentPath = Path.Combine(root, "AgentFileless.class");
                var agentBase64Path = agentPath + ".b64";
                expected.Add(agentSourcePath);
                expected.Add(agentPath);
                expected.Add(agentBase64Path);
                var agentSource = MsmapTemplates.AgentSource(item.InternalClassName, classBytes);
                Check(await File.ReadAllTextAsync(agentSourcePath) == agentSource, "Agent 源码错误");
                agentBytes = await File.ReadAllBytesAsync(agentPath);
                VerifyClass(item, agentSource, agentBytes,
                    MsmapClassWriter.Build(item, agentSource, "AgentFileless", true, classBytes), "Agent");
                Check(Convert.FromBase64String(await File.ReadAllTextAsync(agentBase64Path)).SequenceEqual(agentBytes),
                    "Agent Base64 不能还原当前 CLASS");
                Check(agentSource.Contains(Convert.ToBase64String(classBytes), StringComparison.Ordinal),
                    "Agent 未内嵌当前目标 CLASS");
            }
            if (item.Container == "spring" && item.Model == "handler")
            {
                var spelPath = Path.Combine(root, "SpringHandler.spel");
                expected.Add(spelPath);
                Check(await File.ReadAllTextAsync(spelPath) == MsmapTemplates.SpringSpel(Convert.ToBase64String(classBytes)),
                    "Spring Handler SPEL 错误");
            }
        }

        if (item.Format is "base64" or "all")
        {
            var base64Path = classPath + ".b64";
            expected.Add(base64Path);
            Check(classBytes != null && Convert.FromBase64String(await File.ReadAllTextAsync(base64Path)).SequenceEqual(classBytes),
                "Base64 不能还原当前 CLASS");
        }
        var allowJsp = !(item.Container == "spring" && item.Model == "handler");
        if ((item.Format is "jsp" or "all") && allowJsp)
        {
            var path = Path.Combine(root, "shell.jsp");
            expected.Add(path);
            var payload = Convert.ToBase64String(agentBytes ?? classBytes ?? throw new Exception("缺少 CLASS"));
            Check(await File.ReadAllTextAsync(path) == MsmapTemplates.Jsp(payload, false), "JSP 未使用当前 CLASS");
        }
        if ((item.Format is "jspx" or "all") && allowJsp)
        {
            var path = Path.Combine(root, "shell.jspx");
            expected.Add(path);
            var payload = Convert.ToBase64String(agentBytes ?? classBytes ?? throw new Exception("缺少 CLASS"));
            Check(await File.ReadAllTextAsync(path) == MsmapTemplates.Jsp(payload, true), "JSPX 未使用当前 CLASS");
        }

        var actual = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Check(actual.SetEquals(expected), $"产物集合错误：{item.Combination}/{item.Format}");
        Check(result.Files.Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(expected),
            "结果文件清单错误");
        Check(result.Records.Count == 2 && result.Records[0].Data["class"] == item.InternalClassName,
            "结果元数据错误");
    }

    private static void VerifyClass(MsmapOptions item, string source, byte[] actual, byte[] expected, string kind)
    {
        Check(actual.Length > 8 && actual[0] == 0xca && actual[1] == 0xfe && actual[2] == 0xba && actual[3] == 0xbe &&
            actual[6] == 0 && actual[7] == 52, $"{kind} CLASS 魔数或 Java 8 版本错误：{item.Combination}");
        Check(actual.SequenceEqual(expected), $"{kind} CLASS 字节不确定：{item.Combination}");
        var sourceBytes = Encoding.UTF8.GetBytes(source);
        Check(actual.AsSpan().IndexOf(sourceBytes) >= 0, $"{kind} CLASS 缺少当前源码属性");
        Check(actual.AsSpan().IndexOf("MsmapSourceSHA256"u8) >= 0 &&
            actual.AsSpan().EndsWith(SHA256.HashData(sourceBytes)), $"{kind} CLASS 源码摘要属性错误");
        Check(actual.AsSpan().IndexOf(ModifiedUtf8(item.Password)) >= 0, $"{kind} CLASS 密码 Modified UTF-8 编码错误");
    }

    private static byte[] ModifiedUtf8(string value)
    {
        using var stream = new MemoryStream();
        foreach (var ch in value)
        {
            if (ch is >= '\u0001' and <= '\u007f') stream.WriteByte((byte)ch);
            else if (ch <= '\u07ff')
            {
                stream.WriteByte((byte)(0xc0 | (ch >> 6) & 0x1f));
                stream.WriteByte((byte)(0x80 | ch & 0x3f));
            }
            else
            {
                stream.WriteByte((byte)(0xe0 | (ch >> 12) & 0x0f));
                stream.WriteByte((byte)(0x80 | (ch >> 6) & 0x3f));
                stream.WriteByte((byte)(0x80 | ch & 0x3f));
            }
        }
        return stream.ToArray();
    }

    private static void VerifyInvalidMatrix(MsmapOptions[] valid)
    {
        var validKeys = valid.Select(item => $"{item.Container}/{item.Model}/{item.Decoder}/{item.Stub}")
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var models = new[] { "valve", "listener", "wsfilter", "servlet", "interceptor", "handler", "javax" };
        var stubs = new[] { "cmd", "antsword", "jspjs", "behinder", "godzilla" };
        foreach (var container in MsmapCatalog.Containers)
        foreach (var model in models)
        foreach (var decoder in MsmapCatalog.Decoders)
        foreach (var stub in stubs)
        {
            var key = $"{container}/{model}/{decoder}/{stub}";
            if (validKeys.Contains(key)) continue;
            var rejected = false;
            try { _ = MsmapCatalog.Parse(CreateRequest(valid[0] with
                { Container = container, Model = model, Decoder = decoder, Stub = stub }, Path.Combine(_root, "invalid"))); }
            catch (InvalidOperationException) { rejected = true; }
            Check(rejected, $"非法组合未被拒绝：{key}");
        }
    }

    private static async Task VerifyCustomSourcePath(MsmapOptions item)
    {
        var directory = Path.Combine(_root, "file path with spaces '#[测试]");
        var path = Path.Combine(directory, "custom shell #'😀.JAVA");
        var request = CreateRequest(item with { Format = "source" }, path);
        var context = new NativeExecutionContext("verify", _root, (_, _) => { }, (_, _) => { });
        var result = await Feature.ExecuteAsync(request, context, CancellationToken.None);
        Check(File.Exists(path) && result.Files.SequenceEqual(new[] { path }), "自定义源码路径错误");
        Check(await File.ReadAllTextAsync(path) == MsmapTemplates.JavaSource(item with { Format = "source" }),
            "自定义源码内容错误");
        Check(!File.Exists(Path.ChangeExtension(path, ".class")), "source-only 不应生成 CLASS");
        Directory.Delete(directory, true);
    }

    private static async Task VerifyCancellation(MsmapOptions item)
    {
        var output = Path.Combine(_root, "cancelled");
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        var request = CreateRequest(item with { Format = "all" }, output);
        var context = new NativeExecutionContext("verify", _root, (_, _) => { }, (_, _) => { });
        var cancelled = false;
        try { await Feature.ExecuteAsync(request, context, cancellation.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        Check(cancelled && !Directory.Exists(output), "预取消执行仍产生输出");
    }

    private static async Task VerifyInvalidInputs(MsmapOptions ordinary, MsmapOptions handler, MsmapOptions jdk)
    {
        await Reject(ordinary with { Language = "python" }, "language");
        await Reject(ordinary with { Container = "unknown" }, "container");
        await Reject(ordinary with { Model = "unknown" }, "model");
        await Reject(ordinary with { Decoder = "unknown" }, "decoder");
        await Reject(ordinary with { Stub = "unknown" }, "stub");
        await Reject(ordinary with { Password = "" }, "password");
        await Reject(ordinary with { Format = "unknown" }, "format");
        await Reject(ordinary with { Container = "tomcat", Model = "wsfilter", Stub = "antsword" }, "wsfilter");
        await Reject(ordinary with { Container = "weblogic", Model = "listener", Stub = "antsword" }, "weblogic");
        await Reject(jdk with { Stub = "behinder" }, "JDK behinder");
        await Reject(handler with { Decoder = "xor", Stub = "godzilla" }, "Handler godzilla dependency");
        await Reject(handler with { Format = "jsp" }, "Handler JSP rejection");
        await Reject(handler with { Format = "jspx" }, "Handler JSPX rejection");
        await Reject(ordinary with { Format = "class" }, "auto-build false", false);
        await Reject(ordinary with { Format = "all" }, "autoBuild false", false, "autoBuild");

        var mixed = CreateRequest(ordinary with { Format = "class" }, Path.Combine(_root, "mixed"), true);
        mixed.Options["language"] = " JAVA ";
        mixed.Options["container"] = " TOMCAT ";
        mixed.Options["model"] = " VALVE ";
        mixed.Options["decoder"] = " RAW ";
        mixed.Options["stub"] = " CMD ";
        mixed.Options["password"] = "  exact password  ";
        mixed.Options["mem-language"] = "python";
        mixed.Options["mem-container"] = "resin";
        var parsed = MsmapCatalog.Parse(mixed);
        Check(parsed.Container == "tomcat" && parsed.Password == "  exact password  " && parsed.AutoBuild,
            "普通参数优先级、 trimming 或密码原样保留错误");
    }

    private static async Task Reject(MsmapOptions item, string name, bool? autoBuild = null,
        string autoBuildKey = "auto-build")
    {
        var output = Path.Combine(_root, "reject", name.Replace(' ', '_'));
        var request = CreateRequest(item, output, autoBuild: autoBuild, autoBuildKey: autoBuildKey);
        var context = new NativeExecutionContext("verify", _root, (_, _) => { }, (_, _) => { });
        var rejected = false;
        try { await Feature.ExecuteAsync(request, context, CancellationToken.None); }
        catch (InvalidOperationException) { rejected = true; }
        Check(rejected && !Directory.Exists(output), $"非法输入未被拒绝：{name}");
    }

    private static string RelativeSourcePath(MsmapOptions item) => item.Model == "javax"
        ? Path.Combine("javax", "servlet", "http", "HttpServlet.java") : item.ClassName + ".java";

    private static string RelativeClassPath(MsmapOptions item) => item.Model == "javax"
        ? Path.Combine("javax", "servlet", "http", "HttpServlet.class") : item.ClassName + ".class";

    private static void Check(bool condition, string name) => _check(condition, "MSMAP：" + name);
}

/// <summary>用于验证管理器取消语的进程内阻塞功能。</summary>
internal sealed class BlockingFeature : INativeFeature
{
    public string Id => "blocking";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        context.Progress(1, "等待取消");
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        return new NativeScanResult();
    }
}

/// <summary>单连接的本机 TCP 协议测试目标。</summary>
internal sealed class LocalTcpFixture : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _task;

    private LocalTcpFixture(TcpListener listener, int port, Func<TcpClient, Task> handler)
    {
        _listener = listener;
        Port = port;
        _task = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(_stop.Token);
            await handler(client);
        });
    }

    public int Port { get; }

    public static LocalTcpFixture Start(Func<TcpClient, Task> handler)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new LocalTcpFixture(listener, ((IPEndPoint)listener.LocalEndpoint).Port, handler);
    }

    public static Task Write(Stream stream, string text) => stream.WriteAsync(Encoding.UTF8.GetBytes(text)).AsTask();

    public static async Task<string> ReadLine(Stream stream)
    {
        var bytes = new List<byte>();
        var buffer = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(buffer);
            if (read == 0) throw new EndOfStreamException("协议测试目标提前收到 EOF");
            if (buffer[0] == (byte)'\n') return Encoding.UTF8.GetString(bytes.ToArray()).TrimEnd('\r');
            bytes.Add(buffer[0]);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        try { await _task.WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (Exception) { }
        _stop.Dispose();
    }
}

/// <summary>按请求返回不同 XML 的本机 HTTP 测试目标，用于验证分页解析。</summary>
internal sealed class PagedXmlFixture : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private readonly Func<string, (int Status, string Body)> _handler;

    private PagedXmlFixture(Func<string, (int Status, string Body)> handler, int port)
    {
        _handler = handler;
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _loop = Task.Run(LoopAsync);
    }

    public string BaseUrl { get; }

    public static PagedXmlFixture Start(Func<string, (int Status, string Body)> handler)
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return new PagedXmlFixture(handler, port);
    }

    private async Task LoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch { break; }
            var (status, body) = _handler(context.Request.Url?.PathAndQuery ?? "");
            var bytes = Encoding.UTF8.GetBytes(body);
            try
            {
                context.Response.StatusCode = status;
                context.Response.ContentType = "application/xml";
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
            }
            catch { }
            finally { context.Response.Close(); }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        _listener.Stop();
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (Exception) { }
        _stop.Dispose();
    }
}

/// <summary>模拟若依站点：指纹、未授权端点、Druid 弱口令、SQL 注入回显与任意文件读取。</summary>
internal sealed class RuoYiFixture : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Task _loop;

    private RuoYiFixture(int port)
    {
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _loop = Task.Run(LoopAsync);
    }

    public string BaseUrl { get; }

    public static RuoYiFixture Start()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return new RuoYiFixture(port);
    }

    private async Task LoopAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch { break; }
            try
            {
                var path = context.Request.Url?.AbsolutePath ?? "/";
                string body;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8))
                    body = await reader.ReadToEndAsync();
                var (status, contentType, text) = await Respond(context.Request.HttpMethod, path,
                    context.Request.Url?.Query ?? "", body);
                var bytes = Encoding.UTF8.GetBytes(text);
                context.Response.StatusCode = status;
                context.Response.ContentType = contentType;
                if (context.Request.HttpMethod == "HEAD")
                {
                    if (path.EndsWith("/actuator/heapdump", StringComparison.OrdinalIgnoreCase))
                        context.Response.ContentLength64 = 2097152;
                    context.Response.Close();
                    continue;
                }
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
            }
            catch { }
            finally { context.Response.Close(); }
        }
    }

    private static async Task<(int Status, string ContentType, string Body)> Respond(string method, string path,
        string query, string body)
    {
        if (method == "POST" && path.EndsWith("/druid/submitLogin", StringComparison.OrdinalIgnoreCase))
            return (200, "text/plain", "success");
        if (method == "POST" && path.EndsWith("/actuator/env", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"ruoyi.scan.env_probe\":\"true\"}");
        if (method == "POST" && path.EndsWith("/monitor/job/edit", StringComparison.OrdinalIgnoreCase))
        {
            if (body.Contains("getRuntime", StringComparison.OrdinalIgnoreCase) ||
                body.Contains("ProcessBuilder", StringComparison.OrdinalIgnoreCase))
                return (200, "application/json", "{\"code\":200,\"msg\":\"操作成功\"}");
            return (200, "application/json", "{\"code\":500,\"msg\":\"定时任务不存在\"}");
        }
        if (method == "POST" && path.EndsWith("/monitor/job/run", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"code\":200,\"msg\":\"操作成功\"}");
        if (method == "POST" && path.EndsWith("/tool/gen/edit", StringComparison.OrdinalIgnoreCase))
        {
            if (body.Contains("Runtime", StringComparison.OrdinalIgnoreCase))
                return (500, "application/json", "{\"code\":500,\"msg\":\"模板渲染异常：49\"}");
            return (200, "application/json", "{\"code\":200,\"msg\":\"操作成功\"}");
        }
        if (path.StartsWith("/actuator/gateway/routes/", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"code\":200}");
        if (method == "POST" && (path == "/" || path.Length == 0) &&
            body.Contains("class.module.classLoader", StringComparison.OrdinalIgnoreCase))
            return (400, "text/plain", "Bad Request");
        if (method == "POST" && path.EndsWith("/jeecg-boot/sys/login", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"success\":true,\"result\":{\"token\":\"jeecg-test-token\"}}");
        if (method == "POST" && path.EndsWith("/jmreport/queryFieldBySql", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"msg\":\"XPATH syntax error: '~jeecg_db~'\",\"code\":500}");
        if (method == "POST" && path.EndsWith("/jmreport/upload", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"success\":true,\"url\":\"/upload/ruoyi_scan_probe.txt\"}");
        if (method == "POST" && path.EndsWith("/jmreport/testConnection", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"success\":true,\"msg\":\"49\"}");
        if (method == "POST" && path.EndsWith("/common/upload", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"url\":\"/profile/upload/ruoyi_scan_probe.txt\",\"fileName\":\"ruoyi_scan_probe.txt\"}");
        if (method == "POST" && path.EndsWith("/system/user/deptTree", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"code\":200,\"data\":[{\"id\":100}]}");
        if (method == "POST" && path.EndsWith("/system/dept/list", StringComparison.OrdinalIgnoreCase))
        {
            var decoded = Uri.UnescapeDataString(body.Replace("+", " "));
            if (decoded.Contains("if(1=1", StringComparison.OrdinalIgnoreCase))
                await Task.Delay(2600);
            if (decoded.Contains("extractvalue", StringComparison.OrdinalIgnoreCase))
                return (200, "application/json", "{\"msg\":\"XPATH syntax error: '~ruoyi_db~'\",\"code\":500}");
            return (200, "application/json", "{\"code\":200,\"rows\":[],\"total\":0}");
        }
        if (method == "POST" && path.EndsWith("/system/role/list", StringComparison.OrdinalIgnoreCase))
            return (200, "application/json", "{\"code\":200,\"rows\":[],\"total\":0}");
        return path switch
        {
            "/tool/gen/preview/1" => query.Contains("7*7", StringComparison.Ordinal)
                ? (200, "text/html", "49")
                : (200, "text/html", "template: sys_user"),
            "/.git/HEAD" => (200, "text/plain", "ref: refs/heads/main"),
            "/.env" => (200, "text/plain", "DB_HOST=127.0.0.1\nAPP_KEY=ruoyi\n"),
            "/.svn/entries" => (200, "text/plain", "12\ndir\n"),
            "/package-lock.json" => (200, "application/json", "{\"lockfileVersion\":3}"),
            "/uploads/" => (200, "text/html", "<html><title>Index of /uploads/</title></html>"),
            "/minio/health/live" => (200, "text/plain", "ok"),
            "/minio/" => (200, "application/xml",
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>test</Name></Bucket></Buckets></ListAllMyBucketsResult>"),
            "/rocketmq/" => (200, "text/html", "<html><title>rocketmq dashboard</title></html>"),
            "/applications" => (200, "application/json", "[{\"name\":\"ruoyi\",\"status\":\"UP\"}]"),
            "/application/default" => (200, "application/json", "{\"propertySources\":[{\"name\":\"sys\"}]}"),
            "/api" => (200, "application/json", "{\"_links\":{\"self\":{}},\"profile\":{}}"),
            "/actuator/trace" => (200, "application/json", "{\"traces\":[{\"timestamp\":1,\"headers\":{}}]}"),
            "/sys/dict/list" => (200, "application/json", "{\"success\":true,\"code\":200,\"records\":[{\"id\":1}],\"total\":1}"),
            "/jmreport/list" => (200, "application/json", "{\"success\":true,\"result\":[{\"id\":\"1\"}]}"),
            "/sys/user/queryUserByDepId" => (200, "application/json", "{\"msg\":\"XPATH syntax error: '~jeecg~'\",\"code\":500}"),
            "/common/download" => (200, "text/plain", "root:x:0:0:root:/root:/bin/bash\n"),
            "/druid/datasource.json" => (200, "application/json", "{\"ResultCode\":1,\"Content\":{\"url\":\"jdbc\"}}"),
            "/admin-api/system/tenant/simple-list" => (200, "application/json", "{\"code\":0,\"data\":[{\"id\":1,\"name\":\"租户A\"}]}"),
            "/" or "/login" => (200, "text/html",
                "<html><head><title>若依管理系统</title></head><body>RuoYi v4.7.8</body></html>"),
            "/prod-api/" => (200, "application/json", "{\"code\":200,\"msg\":\"ok\"}"),
            "/captcha/image" => (200, "image/png", "89504e470d0a1a0a"),
            "/ruoyi/css/ry-ui.css" => (200, "text/css", "body{color:#000}.ry{display:none}"),
            "/actuator/env" => (200, "application/json", "{\"propertySources\":[{\"name\":\"systemProperties\"}]}"),
            "/actuator/jolokia/list" => (200, "application/json", "{\"value\":{\"java.lang\":{\"type\":\"java.lang.Object\"}}}"),
            "/actuator/heapdump" => (200, "application/octet-stream", "heap"),
            "/druid/index.html" => (200, "text/html", "<html><title>Druid Stat Index</title></html>"),
            "/h2-console/" => (200, "text/html", "<html><title>H2 Console</title></html>"),
            "/v2/api-docs" => (200, "application/json", "{\"swagger\":\"2.0\",\"paths\":{\"/login\":{}}}"),
            "/system/user/list" => (200, "application/json", "{\"code\":200,\"rows\":[{\"userId\":1}],\"total\":1}"),
            "/system/user/resetPwd" => (200, "text/html", "<html><title>重置密码</title></html>"),
            "/system/dept/list" => (200, "application/json", "{\"code\":200,\"rows\":[{\"deptId\":100}],\"total\":1}"),
            "/common/download/resource" => (200, "text/plain", "root:x:0:0:root:/root:/bin/bash\n"),
            _ => (404, "text/html", "<html><body>Not Found</body></html>"),
        };
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Stop();
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
    }
}

/// <summary>模拟 GraphQL / WSDL / WADL / Actuator 端点的 API 文档测试目标。</summary>
internal sealed class ApidocFixture : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Task _loop;

    private ApidocFixture(int port)
    {
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _loop = Task.Run(LoopAsync);
    }

    public string BaseUrl { get; }

    public static ApidocFixture Start()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return new ApidocFixture(port);
    }

    private async Task LoopAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch { break; }
            try
            {
                var path = context.Request.Url?.AbsolutePath ?? "/";
                string body;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8))
                    body = await reader.ReadToEndAsync();
                var (status, contentType, text) = await Respond(context.Request.HttpMethod, path, body);
                var bytes = Encoding.UTF8.GetBytes(text);
                context.Response.StatusCode = status;
                context.Response.ContentType = contentType;
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
            }
            catch { }
            finally { context.Response.Close(); }
        }
    }

    private Task<(int Status, string ContentType, string Body)> Respond(string method, string path, string body)
    {
        if (method == "POST" && path == "/graphql")
        {
            if (body.Contains("__schema", StringComparison.Ordinal))
                return Task.FromResult((200, "application/json",
                    "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"mutationType\":{\"name\":\"Mutation\"}," +
                    "\"types\":[{\"kind\":\"OBJECT\",\"name\":\"Query\",\"fields\":[{\"name\":\"users\"},{\"name\":\"user\"}]}," +
                    "{\"kind\":\"OBJECT\",\"name\":\"Mutation\",\"fields\":[{\"name\":\"createUser\"}]}," +
                    "{\"kind\":\"OBJECT\",\"name\":\"User\",\"fields\":[{\"name\":\"id\"}]}," +
                    "{\"kind\":\"SCALAR\",\"name\":\"String\"}]}}}"));
            return Task.FromResult((200, "application/json", "{\"data\":{\"__typename\":\"Query\"}}"));
        }
        return Task.FromResult(path switch
        {
            "/wsdl" => (200, "application/xml",
                "<?xml version=\"1.0\"?><definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\"" +
                " targetNamespace=\"http://demo\"><portType name=\"DemoPortType\">" +
                "<operation name=\"getUser\"/><operation name=\"createUser\"/>" +
                "</portType><binding name=\"DemoBinding\" type=\"DemoPortType\"/></definitions>"),
            "/application.wadl" => (200, "application/xml",
                "<?xml version=\"1.0\"?><application xmlns=\"http://wadl.dev.java.net/2009/02\">" +
                "<resources base=\"http://demo/\"><resource path=\"/users\"><method name=\"GET\"/></resource>" +
                "<resource path=\"/users/{id}\"><method name=\"GET\"/><method name=\"DELETE\"/></resource>" +
                "</resources></application>"),
            "/actuator" => (200, "application/json",
                "{\"_links\":{\"self\":{\"href\":\"" + BaseUrl + "actuator\"}," +
                "\"health\":{\"href\":\"" + BaseUrl + "actuator/health\"}," +
                "\"env\":{\"href\":\"" + BaseUrl + "actuator/env\"}," +
                "\"beans\":{\"href\":\"" + BaseUrl + "actuator/beans\"}}}"),
            "/actuator/health" => (200, "application/json", "{\"status\":\"UP\"}"),
            "/actuator/env" => (200, "application/json", "{\"propertySources\":[{\"name\":\"test\"}]}"),
            "/actuator/beans" => (401, "application/json", "{\"error\":\"Unauthorized\"}"),
            _ => (404, "text/html", "<html><body>Not Found</body></html>"),
        });
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Stop();
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
    }
}

/// <summary>模拟需要 Cookie 的接口，用于 API 批量测试的未授权 / 越权判定。</summary>
internal sealed class ApiBatchFixture : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Task _loop;

    private ApiBatchFixture(int port)
    {
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _loop = Task.Run(LoopAsync);
    }

    public string BaseUrl { get; }

    public static ApiBatchFixture Start()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return new ApiBatchFixture(port);
    }

    private async Task LoopAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch { break; }
            try
            {
                var path = context.Request.Url?.AbsolutePath ?? "/";
                var cookie = context.Request.Headers["Cookie"] ?? "";
                var token = context.Request.Headers["X-Token"] ?? "";
                string body;
                using (var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8))
                    body = await reader.ReadToEndAsync();
                var (status, contentType, text, location) = Respond(context.Request.HttpMethod, path, cookie, body, token);
                var bytes = Encoding.UTF8.GetBytes(text);
                context.Response.StatusCode = status;
                context.Response.ContentType = contentType;
                if (location.Length > 0) context.Response.AddHeader("Location", location);
                context.Response.ContentLength64 = bytes.Length;
                await context.Response.OutputStream.WriteAsync(bytes);
            }
            catch { }
            finally { context.Response.Close(); }
        }
    }

    private (int Status, string ContentType, string Body, string Location) Respond(string method, string path,
        string cookie, string body, string token)
    {
        var authenticated = cookie.Contains("SESSION=ok", StringComparison.Ordinal);
        var hasAnyCookie = cookie.Length > 0;
        return path switch
        {
            "/api/public" => (200, "application/json",
                "{\"code\":200,\"data\":[{\"id\":1,\"phone\":\"13800138000\"}]}", ""),
            "/api/private" => authenticated
                ? (200, "application/json", "{\"code\":200,\"data\":{\"profile\":\"ok\"}}", "")
                : (401, "application/json", "{\"code\":401,\"msg\":\"unauthorized\"}", ""),
            "/api/order/1" => hasAnyCookie
                ? (200, "application/json", "{\"code\":200,\"data\":{\"orderId\":1,\"amount\":99.00}}", "")
                : (401, "application/json", "{\"code\":401,\"msg\":\"unauthorized\"}", ""),
            "/api/user/1" => (200, "application/json", "{\"code\":200,\"data\":{\"id\":1}}", ""),
            "/api/admin" => (302, "text/html", "", "/login"),
            "/api/boom" => (500, "application/json", "{\"code\":500,\"msg\":\"internal error\"}", ""),
            "/api/put-only" => string.Equals(method, "PUT", StringComparison.OrdinalIgnoreCase)
                ? (200, "application/json", "{\"code\":200,\"data\":{\"updated\":true}}", "")
                : (405, "application/json", "{\"code\":405,\"msg\":\"method not allowed\"}", ""),
            "/api/echo-body" => string.Equals(method, "POST", StringComparison.OrdinalIgnoreCase) &&
                                body.Contains("\"islogin\":1", StringComparison.Ordinal) && token == "aa"
                ? (200, "application/json", "{\"code\":200,\"data\":{\"echo\":true}}", "")
                : (400, "application/json", "{\"code\":400,\"msg\":\"bad request\"}", ""),
            _ => (404, "text/html", "<html><body>Not Found</body></html>", ""),
        };
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Stop();
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
    }
}

/// <summary>仅监听本机回环地址的异步 HTTP 测试目标，不访问外部站点。</summary>
internal sealed class LocalFixture : IAsyncDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Task _loop;
    private readonly ConcurrentBag<string> _requests = [];
    private readonly byte[] _svnDatabase;
    private readonly byte[] _svnContent = "svn recovered\n"u8.ToArray();
    private readonly string _svnSha1;
    private readonly byte[] _gitIndex;
    private readonly byte[] _gitObject;
    private readonly string _gitSha1;
    private readonly byte[] _dsRoot = CreateDsStore("readme.txt", "docs");
    private readonly byte[] _dsNested = CreateDsStore("inside.txt");

    public LocalFixture()
    {
        _svnSha1 = Convert.ToHexString(SHA1.HashData(_svnContent)).ToLowerInvariant();
        _svnDatabase = CreateSvnDatabase(_svnSha1);
        (_gitIndex, _gitObject, _gitSha1) = CreateGitFixture();
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        tcp.Stop();
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _loop = Task.Run(AcceptLoop);
    }

    public string BaseUrl { get; }
    public int Port => new Uri(BaseUrl).Port;
    public int RequestCount => _requests.Count;

    private static byte[] CreateSvnDatabase(string sha1)
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var connection = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = "CREATE TABLE NODES (local_relpath TEXT, kind TEXT, checksum TEXT, op_depth INTEGER);" +
                    $"INSERT INTO NODES VALUES ('recovered.txt', 'file', '$sha1${sha1}', 0);";
                command.ExecuteNonQuery();
            }
            return File.ReadAllBytes(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static (byte[] Index, byte[] Object, string Sha1) CreateGitFixture()
    {
        var content = "git recovered\n"u8.ToArray();
        var objectBytes = Encoding.ASCII.GetBytes($"blob {content.Length}\0").Concat(content).ToArray();
        var hash = SHA1.HashData(objectBytes);
        var sha1 = Convert.ToHexString(hash).ToLowerInvariant();
        using var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.SmallestSize, true))
        {
            zlib.Write(objectBytes);
        }

        var name = "git.txt"u8.ToArray();
        var entry = new byte[62];
        BinaryPrimitives.WriteUInt32BigEndian(entry.AsSpan(24, 4), 0x000081A4);
        hash.AsSpan().CopyTo(entry.AsSpan(40, 20));
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(60, 2), (ushort)name.Length);
        using var index = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        "DIRC"u8.CopyTo(header);
        WriteUInt32(header, 4, 2);
        WriteUInt32(header, 8, 1);
        index.Write(header);
        index.Write(entry);
        index.Write(name);
        index.Write(new byte[8 - (entry.Length + name.Length) % 8]);
        var payload = index.ToArray();
        return (payload.Concat(SHA1.HashData(payload)).ToArray(), compressed.ToArray(), sha1);
    }

    private static byte[] CreateDsStore(params string[] names)
    {
        const uint blockSize = 0x800;
        var content = new byte[0x2004];
        WriteUInt32(content, 0, 1);
        "Bud1"u8.CopyTo(content.AsSpan(4));
        WriteUInt32(content, 8, 0x800);
        WriteUInt32(content, 12, blockSize);
        WriteUInt32(content, 16, 0x800);

        var root = content.AsSpan(0x804, (int)blockSize);
        WriteUInt32(root, 0, 3);
        WriteUInt32(root, 8, 0x800 | 11);
        WriteUInt32(root, 12, 0x1000 | 11);
        WriteUInt32(root, 16, 0x1800 | 11);
        const int toc = 8 + 256 * 4;
        WriteUInt32(root, toc, 1);
        root[toc + 4] = 4;
        "DSDB"u8.CopyTo(root.Slice(toc + 5, 4));
        WriteUInt32(root, toc + 9, 1);

        var super = content.AsSpan(0x1004, (int)blockSize);
        WriteUInt32(super, 0, 2);
        WriteUInt32(super, 4, 0);
        WriteUInt32(super, 8, (uint)names.Length);
        WriteUInt32(super, 12, 1);
        WriteUInt32(super, 16, blockSize);

        var node = content.AsSpan(0x1804, (int)blockSize);
        WriteUInt32(node, 0, 0);
        WriteUInt32(node, 4, (uint)names.Length);
        var position = 8;
        foreach (var name in names)
        {
            var encoded = Encoding.BigEndianUnicode.GetBytes(name);
            WriteUInt32(node, position, (uint)name.Length);
            encoded.AsSpan().CopyTo(node.Slice(position + 4, encoded.Length));
            "Iloc"u8.CopyTo(node.Slice(position + 4 + encoded.Length, 4));
            "long"u8.CopyTo(node.Slice(position + 8 + encoded.Length, 4));
            WriteUInt32(node, position + 12 + encoded.Length, 0);
            position += 16 + encoded.Length;
        }
        return content;
    }

    private static void WriteUInt32(Span<byte> destination, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset, 4), value);

    private async Task AcceptLoop()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch (Exception error) when (error is HttpListenerException or ObjectDisposedException or InvalidOperationException) { break; }
            _ = Task.Run(() => Handle(context));
        }
    }

    private async Task Handle(HttpListenerContext context)
    {
        try
        {
            var request = context.Request;
            _requests.Add(request.HttpMethod + " " + request.RawUrl);
            var path = request.Url?.AbsolutePath ?? "/";
            var status = 404;
            var body = "not found"u8.ToArray();

            if (path.Equals("/druid/login.html", StringComparison.OrdinalIgnoreCase))
            {
                if (request.Headers["X-Forwarded-For"] == "127.0.0.1")
                {
                    status = 200;
                    body = "druid"u8.ToArray();
                }
                else status = 403;
            }
            else if (path.Equals("/wp-admin/images/wp-logo-2x.png", StringComparison.OrdinalIgnoreCase))
            {
                status = 200;
                body = "wordpress fixture"u8.ToArray();
            }
            else if (path.Equals("/fckeditor/_samples/default.html", StringComparison.OrdinalIgnoreCase))
            {
                status = 200;
                body = "root: fixture password"u8.ToArray();
            }
            else if (path == "/waf")
            {
                var malicious = request.QueryString.AllKeys.Any(key =>
                {
                    var value = request.QueryString[key] ?? "";
                    return value.Contains("<script>", StringComparison.OrdinalIgnoreCase) ||
                        value.Contains("UNION SELECT", StringComparison.OrdinalIgnoreCase);
                });
                status = malicious ? 403 : 200;
                body = malicious ? "cloudflare blocked"u8.ToArray() : "ok"u8.ToArray();
                context.Response.Headers["Server"] = "cloudflare";
            }
            else if (path == "/h2-console/login.jsp")
            {
                status = 200;
                body = "<title>H2 Console</title><h1>Welcome to H2</h1>"u8.ToArray();
            }
            else if (path == "/mgmt/tm/util/bash" && request.HttpMethod == "POST")
            {
                using var reader = new StreamReader(request.InputStream, request.ContentEncoding);
                var payload = await reader.ReadToEndAsync();
                status = payload.Contains("utilCmdArgs", StringComparison.Ordinal) && payload.Contains("id", StringComparison.Ordinal) ? 200 : 400;
                body = "{\"commandResult\":\"uid=0(root)\",\"kind\":\"tm:util:bash:runstate\"}"u8.ToArray();
            }
            else if (path == "/")
            {
                status = 200;
                body = "<html><head><script src=\"/static/app.js\"></script></head><body><a href=\"/api/health.json\">health</a></body></html>"u8.ToArray();
            }
            else if (path == "/robots.txt")
            {
                status = 200;
                body = "WordPress fixture"u8.ToArray();
            }
            else if (path == "/static/app.js")
            {
                status = 200;
                body = "var endpoint = \"/api/token.json\";"u8.ToArray();
            }
            else if (path == "/api/health.json" || path == "/api/token.json")
            {
                status = 200;
                body = "{\"ok\":true}"u8.ToArray();
            }
            else if (path == "/upload-form")
            {
                status = 200;
                body = "<form method=\"post\" action=\"/upload\" enctype=\"multipart/form-data\"><input type=\"file\" name=\"image\"></form>"u8.ToArray();
            }
            else if (path == "/upload" && request.HttpMethod == "POST")
            {
                using var reader = new StreamReader(request.InputStream, request.ContentEncoding);
                _ = await reader.ReadToEndAsync();
                status = 200;
                body = "successfully uploaded"u8.ToArray();
            }
            else if (path.StartsWith("/uploads/", StringComparison.OrdinalIgnoreCase))
            {
                status = 200;
                body = "12"u8.ToArray();
            }
            else if (path == "/lfi")
            {
                var file = request.QueryString["file"] ?? "";
                if (file.Contains("passwd", StringComparison.OrdinalIgnoreCase) || file.Contains("../", StringComparison.Ordinal))
                {
                    status = 200;
                    body = "root:x:0:0:root:/root:/bin/bash"u8.ToArray();
                }
                else
                {
                    status = 200;
                    body = "home"u8.ToArray();
                }
            }
            else if (path == "/svn-site/.svn/entries")
            {
                status = 200;
                body = "12\n"u8.ToArray();
            }
            else if (path == "/svn-site/.svn/wc.db")
            {
                status = 200;
                body = _svnDatabase;
            }
            else if (path == $"/svn-site/.svn/pristine/{_svnSha1[..2]}/{_svnSha1}.svn-base")
            {
                status = 200;
                body = _svnContent;
            }
            else if (path == "/git-site/.git/index")
            {
                status = 200;
                body = _gitIndex;
            }
            else if (path == $"/git-site/.git/objects/{_gitSha1[..2]}/{_gitSha1[2..]}")
            {
                status = 200;
                body = _gitObject;
            }
            else if (path == "/ds-site/.DS_Store")
            {
                status = 200;
                body = _dsRoot;
            }
            else if (path == "/ds-site/readme.txt")
            {
                status = 200;
                body = "ds root\n"u8.ToArray();
            }
            else if (path == "/ds-site/docs/.DS_Store")
            {
                status = 200;
                body = _dsNested;
            }
            else if (path == "/ds-site/docs/inside.txt")
            {
                status = 200;
                body = "ds nested\n"u8.ToArray();
            }

            if (request.Headers["X-Original-URL"] == "/private" || request.Headers["X-Rewrite-URL"] == "/private")
            {
                status = 200;
                body = "rewrite allowed"u8.ToArray();
            }
            else if (path.Equals("/private", StringComparison.OrdinalIgnoreCase) && request.Headers["X-Forwarded-For"] == "127.0.0.1")
            {
                status = 200;
                body = "header allowed"u8.ToArray();
            }

            context.Response.StatusCode = status;
            context.Response.ContentType = "text/plain; charset=utf-8";
            if (request.HttpMethod.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
            {
                context.Response.ContentLength64 = 0;
            }
            else
            {
                context.Response.ContentLength64 = body.Length;
                await context.Response.OutputStream.WriteAsync(body);
            }
            context.Response.Close();
        }
        catch (Exception error) when (error is HttpListenerException or ObjectDisposedException or IOException)
        {
            try { context.Response.Abort(); } catch (ObjectDisposedException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { _listener.Stop(); } catch (ObjectDisposedException) { }
        _listener.Close();
        try { await _loop; } catch (HttpListenerException) { }
    }
}

/// <summary>仅监听回环地址的 UDP DNS 服务，返回固定测试记录。</summary>
internal sealed class LocalDnsFixture : IAsyncDisposable
{
    private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
    private readonly CancellationTokenSource _cancellation = new();
    private readonly Task _loop;

    public LocalDnsFixture()
    {
        Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        Server = $"udp://127.0.0.1:{Port}";
        _loop = Task.Run(AcceptLoop);
    }

    public int Port { get; }
    public string Server { get; }

    private async Task AcceptLoop()
    {
        while (true)
        {
            UdpReceiveResult datagram;
            try { datagram = await _udp.ReceiveAsync(_cancellation.Token); }
            catch (Exception error) when (error is OperationCanceledException or ObjectDisposedException or SocketException) { break; }
            try
            {
                var response = CreateResponse(datagram.Buffer);
                if (response.Length > 0) await _udp.SendAsync(response, response.Length, datagram.RemoteEndPoint);
            }
            catch (Exception error) when (error is InvalidDataException or SocketException or ObjectDisposedException) { }
        }
    }

    private static byte[] CreateResponse(byte[] query)
    {
        if (query.Length < 12) throw new InvalidDataException();
        var offset = 12;
        while (true)
        {
            if (offset >= query.Length) throw new InvalidDataException();
            var length = query[offset++];
            if (length == 0) break;
            if (length > 63 || offset + length > query.Length) throw new InvalidDataException();
            offset += length;
        }
        if (offset + 4 > query.Length) throw new InvalidDataException();
        var type = (DnsRecordType)((query[offset] << 8) | query[offset + 1]);
        var questionLength = offset + 4;
        var data = type switch
        {
            DnsRecordType.A => new byte[] { 192, 0, 2, 10 },
            DnsRecordType.AAAA => IPAddress.Parse("2001:db8::10").GetAddressBytes(),
            DnsRecordType.MX => MxData("mail.example.com"),
            DnsRecordType.TXT => TxtData("v=spf1 -all"),
            _ => [],
        };
        using var output = new MemoryStream();
        output.Write(query, 0, 2);
        WriteUInt16(output, 0x8180);
        WriteUInt16(output, 1);
        WriteUInt16(output, (ushort)(data.Length > 0 ? 1 : 0));
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        output.Write(query, 12, questionLength - 12);
        if (data.Length > 0)
        {
            WriteUInt16(output, 0xc00c);
            WriteUInt16(output, (ushort)type);
            WriteUInt16(output, 1);
            WriteUInt32(output, 60);
            WriteUInt16(output, (ushort)data.Length);
            output.Write(data);
        }
        return output.ToArray();
    }

    private static byte[] MxData(string host)
    {
        var name = EncodeName(host);
        var data = new byte[name.Length + 2];
        data[1] = 10;
        name.CopyTo(data, 2);
        return data;
    }

    private static byte[] TxtData(string value)
    {
        var text = Encoding.ASCII.GetBytes(value);
        var data = new byte[text.Length + 1];
        data[0] = (byte)text.Length;
        text.CopyTo(data, 1);
        return data;
    }

    private static byte[] EncodeName(string host)
    {
        using var output = new MemoryStream();
        foreach (var label in host.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            output.WriteByte((byte)bytes.Length);
            output.Write(bytes);
        }
        output.WriteByte(0);
        return output.ToArray();
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        stream.WriteByte((byte)(value >> 24));
        stream.WriteByte((byte)(value >> 16));
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    public async ValueTask DisposeAsync()
    {
        _cancellation.Cancel();
        _udp.Close();
        try { await _loop; } catch (OperationCanceledException) { }
        _cancellation.Dispose();
        _udp.Dispose();
    }
}

/// <summary>本机 WHOIS TCP 服务，验证查询报文、字段解析与二次 referral 请求。</summary>
internal sealed class LocalWhoisFixture : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _cancellation = new();
    private readonly ConcurrentBag<string> _queries = [];
    private readonly Task _loop;

    public LocalWhoisFixture()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(AcceptLoop);
    }

    public int Port { get; }
    public IReadOnlyCollection<string> Queries => _queries;

    private async Task AcceptLoop()
    {
        while (true)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cancellation.Token); }
            catch (Exception error) when (error is OperationCanceledException or ObjectDisposedException or SocketException) { break; }
            using (client)
            {
                var stream = client.GetStream();
                using var input = new MemoryStream();
                var buffer = new byte[256];
                while (input.Length < 4096)
                {
                    var read = await stream.ReadAsync(buffer, _cancellation.Token);
                    if (read == 0) break;
                    input.Write(buffer, 0, read);
                    if (input.ToArray().Contains((byte)'\n')) break;
                }
                _queries.Add(Encoding.ASCII.GetString(input.ToArray()).Trim());
                var response = Encoding.ASCII.GetBytes("Domain Name: EXAMPLE.COM\r\nRegistrar: Fixture Registrar\r\nName Server: NS1.EXAMPLE.COM\r\nName Server: NS2.EXAMPLE.COM\r\n");
                await stream.WriteAsync(response, _cancellation.Token);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cancellation.Cancel();
        _listener.Stop();
        try { await _loop; } catch (OperationCanceledException) { }
        _cancellation.Dispose();
    }
}

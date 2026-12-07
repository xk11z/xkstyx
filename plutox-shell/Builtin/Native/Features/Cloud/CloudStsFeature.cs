using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Cloud;

/// <summary>阿里云 STS AssumeRole 验证：校验 AccessKey 能否扮演指定 RAM 角色，凭证只在内存使用且输出脱敏。</summary>
public sealed class CloudStsFeature : INativeFeature
{
    public string Id => "cloud";

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken)
    {
        if (!request.OptionBool("confirm"))
            throw new InvalidOperationException("云凭证验证会用你提供的 AccessKey 调用云端接口，必须显式设置 options.confirm=true 表示已获得授权");

        var accessKey = request.Option("access-key", "").Trim();
        var accessSecret = request.Option("access-secret", "").Trim();
        var roleArn = request.Option("role-arn", "").Trim();
        var session = request.Option("session-name", "plutox").Trim();
        var duration = request.OptionInt("duration", 3600, 900, 43200);
        var timeout = request.OptionInt("timeout", 15, 1, 120);
        if (accessKey.Length == 0 || accessSecret.Length == 0)
            throw new InvalidOperationException("缺少 access-key 或 access-secret");
        if (roleArn.Length == 0)
            throw new InvalidOperationException("缺少 role-arn（要验证的 RAM 角色）");

        context.Log($"校验 AccessKey {Mask(accessKey)} 对角色 {roleArn} 的扮演权限", "info");
        var parameters = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["AccessKeyId"] = accessKey,
            ["Action"] = "AssumeRole",
            ["DurationSeconds"] = duration.ToString(CultureInfo.InvariantCulture),
            ["Format"] = "JSON",
            ["RoleArn"] = roleArn,
            ["RoleSessionName"] = session,
            ["SignatureMethod"] = "HMAC-SHA1",
            ["SignatureNonce"] = Guid.NewGuid().ToString("N"),
            ["SignatureVersion"] = "1.0",
            ["Timestamp"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ["Version"] = "2015-04-01",
        };
        var canonical = string.Join("&", parameters.Select(pair => PercentEncode(pair.Key) + "=" + PercentEncode(pair.Value)));
        var stringToSign = "GET&%2F&" + PercentEncode(canonical);
        using var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(accessSecret + "&"));
        var signature = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(stringToSign)));
        var url = "https://sts.aliyuncs.com/?" + canonical + "&Signature=" + PercentEncode(signature);

        NativeHttpResponse response;
        try
        {
            response = await NativeHttp.GetAsync(url, followRedirects: false, timeoutSeconds: timeout,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or OperationCanceledException)
        {
            throw new InvalidOperationException("STS 接口请求失败：" + error.Message, error);
        }

        var result = new NativeScanResult();
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(response.Text);
        }
        catch (Exception error)
        {
            throw new InvalidOperationException($"STS 返回非 JSON 响应（HTTP {response.StatusCode}）：{error.Message}", error);
        }

        using (document)
        {
            var root = document.RootElement;
            if (response.StatusCode == 200 && root.TryGetProperty("Credentials", out var credentials))
            {
                var temporaryKey = Text(credentials, "AccessKeyId");
                var expiration = Text(credentials, "Expiration");
                result.Records.Add(Make("凭证验证", "可扮演该角色", "success",
                    $"临时凭证 {Mask(temporaryKey)}，有效期至 {expiration}（凭证不写入任何文件）", accessKey, roleArn));
                var arn = root.TryGetProperty("AssumedRoleUser", out var user) ? Text(user, "Arn") : "";
                if (arn.Length > 0) result.Records.Add(Make("扮演身份", arn, "info", "AssumeRole 返回的身份标识", accessKey, roleArn));
                result.Summary = $"AccessKey {Mask(accessKey)} 可扮演角色 {roleArn}，临时凭证有效期至 {expiration}";
                context.Log("AssumeRole 成功，已获取临时凭证（仅内存使用）", "success");
            }
            else
            {
                var code = Text(root, "Code");
                var message = Text(root, "Message");
                result.Records.Add(Make("凭证验证", "不可扮演该角色", "warning",
                    $"HTTP {response.StatusCode} · {code} · {message}", accessKey, roleArn));
                result.Summary = $"验证失败（{code}）：{Explain(code, message)}";
                context.Log($"AssumeRole 失败：{code} {message}", "warning");
            }
        }
        return result;
    }

    private static string Explain(string code, string message) => code switch
    {
        "InvalidAccessKeyId" or "SignatureDoesNotMatch" or "InvalidAccessKeyId.NotFound" => "AccessKey 无效或 Secret 不匹配",
        "NoPermission" or "Forbidden.RAM" or "Forbidden" => "凭证有效，但没有扮演该角色的权限",
        "EntityNotExist.Role" or "EntityNotExist" => "角色不存在，或当前账号下没有该角色",
        "InvalidParameter.RoleSessionName" => "会话名称不合法",
        _ => message.Length > 0 ? message : "未知错误",
    };

    private static string Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) ? value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.ToString() : "";

    private static string Mask(string value) => value.Length <= 8 ? value[..Math.Min(4, value.Length)] + "****" : value[..6] + "****" + value[^4..];

    private static string PercentEncode(string value) => Uri.EscapeDataString(value);

    private static NativeScanRecord Make(string title, string value, string status, string detail, string accessKey, string roleArn) => new()
    {
        Title = title, Value = value, Status = status, Detail = detail,
        Data =
        {
            ["module"] = "cloud",
            ["accessKey"] = Mask(accessKey),
            ["roleArn"] = roleArn,
        },
    };
}

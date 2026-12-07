using System.Text;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Poc;

internal static class PocRules
{
    internal static PocRule Rule(string source, string mode, string title, string about,
        Func<PocExecution, Task<PocOutcome>> verify, Func<PocExecution, Task<PocOutcome>>? attack = null) => new()
    {
        Source = source, Mode = mode, Title = title,
        About = about.Length > 0 ? about : "xkinfoscan-main/config/sword/" + source,
        VerifyAsync = verify, AttackAsync = attack,
    };

    internal static PocRule Get(string source, string mode, string title, string about, string path,
        string pattern, bool regex = false, int status = 0, IReadOnlyDictionary<string, string>? headers = null,
        Func<PocExecution, Task<PocOutcome>>? attack = null)
    {
        return Rule(source, mode, title, about, async execution =>
        {
            var response = await execution.GetAsync(path, headers).ConfigureAwait(false);
            var contentMatched = regex ? execution.Match(pattern, response.Text) : response.Text.Contains(pattern, StringComparison.Ordinal);
            var matched = contentMatched && (status == 0 || response.StatusCode == status);
            var outcome = PocOutcome.From(matched, matched ? "请求路径及响应成功条件均匹配" : "未同时满足状态码与响应内容条件", response);
            outcome.Data["payload"] = response.Uri.ToString();
            return outcome;
        }, attack).Document("verify", "GET", path, (status == 0 ? "" : $"HTTP {status} 且 ") + (regex ? $"匹配正则 {pattern}" : $"包含 {pattern}"), headers);
    }

    internal static PocRule Send(string source, string mode, string title, string about, string method, string path,
        string body, string pattern, bool regex = false, int status = 0,
        IReadOnlyDictionary<string, string>? headers = null, string contentType = "application/x-www-form-urlencoded",
        Func<PocExecution, Task<PocOutcome>>? attack = null)
    {
        return Rule(source, mode, title, about, async execution =>
        {
            var response = await execution.SendAsync(method, path, body, headers, contentType).ConfigureAwait(false);
            var contentMatched = regex ? execution.Match(pattern, response.Text) : response.Text.Contains(pattern, StringComparison.Ordinal);
            var matched = contentMatched && (status == 0 || response.StatusCode == status);
            var outcome = PocOutcome.From(matched, matched ? "请求方法、Body 与响应成功条件均匹配" : "未同时满足状态码与响应内容条件", response);
            outcome.Data["payload"] = body;
            return outcome;
        }, attack).Document("verify", method, path, (status == 0 ? "" : $"HTTP {status} 且 ") + (regex ? $"匹配正则 {pattern}" : $"包含 {pattern}"), headers, body);
    }

    internal static PocRule FirstGet(string source, string mode, string title, string about, IEnumerable<string> paths,
        string pattern, bool regex = false, IReadOnlyDictionary<string, string>? headers = null,
        Func<PocExecution, Task<PocOutcome>>? attack = null)
    {
        var candidates = paths.ToArray();
        return Rule(source, mode, title, about, async execution =>
        {
            NativeHttpResponse? last = null;
            foreach (var path in candidates)
            {
                last = await execution.GetAsync(path, headers).ConfigureAwait(false);
                var matched = regex ? execution.Match(pattern, last.Text) : last.Text.Contains(pattern, StringComparison.Ordinal);
                if (matched)
                {
                    var yes = PocOutcome.Yes("候选路径中存在符合响应条件的地址", last);
                    yes.Data["payload"] = last.Uri.ToString();
                    return yes;
                }
            }
            return PocOutcome.No("所有候选路径均未满足成功条件", last);
        }, attack).Document("verify", "GET", string.Join(" | ", candidates), regex ? $"匹配正则 {pattern}" : $"包含 {pattern}", headers);
    }

    internal static Func<PocExecution, Task<PocOutcome>> CommandGet(string pathTemplate, bool encodeCommand = true,
        IReadOnlyDictionary<string, string>? headers = null) => async execution =>
    {
        var command = execution.Command();
        var value = encodeCommand ? PocText.UrlEncode(command) : command;
        var path = pathTemplate.Replace("{command}", value, StringComparison.Ordinal);
        var response = await execution.GetAsync(path, headers).ConfigureAwait(false);
        var outcome = PocOutcome.From(response.IsSuccess, response.IsSuccess
            ? "已使用 options.command 发起一次非交互命令请求" : "命令请求未获得成功 HTTP 响应", response);
        outcome.Data["command"] = command;
        outcome.Data["payload"] = response.Uri.ToString();
        return outcome;
    };

    internal static Func<PocExecution, Task<PocOutcome>> CommandSend(string method, string path, string bodyTemplate,
        IReadOnlyDictionary<string, string>? headers = null, string contentType = "application/x-www-form-urlencoded",
        bool encodeCommand = false) => async execution =>
    {
        var command = execution.Command();
        var value = encodeCommand ? PocText.UrlEncode(command) : command;
        var body = bodyTemplate.Replace("{command}", value, StringComparison.Ordinal);
        var response = await execution.SendAsync(method, path, body, headers, contentType).ConfigureAwait(false);
        var outcome = PocOutcome.From(response.IsSuccess, response.IsSuccess
            ? "已使用 options.command 发起一次非交互命令请求" : "命令请求未获得成功 HTTP 响应", response);
        outcome.Data["command"] = command;
        outcome.Data["payload"] = body;
        return outcome;
    };

    internal static async Task<PocOutcome> ReadFilesAsync(PocExecution execution, IEnumerable<string> files,
        Func<string, string> path)
    {
        var evidence = new StringBuilder();
        var read = 0;
        foreach (var file in files)
        {
            execution.CancellationToken.ThrowIfCancellationRequested();
            try
            {
                var response = await execution.GetAsync(path(file)).ConfigureAwait(false);
                evidence.AppendLine("===== " + file + " =====").AppendLine(PocText.Excerpt(response.Text, 4000));
                if (response.IsSuccess && response.Text.Length > 0) read++;
            }
            catch (Exception error) when (error is HttpRequestException or IOException or TaskCanceledException
                && !execution.CancellationToken.IsCancellationRequested)
            {
                evidence.AppendLine($"===== {file}: {error.Message} =====");
            }
        }
        var outcome = PocOutcome.From(read > 0, $"文件读取请求完成，{read} 个路径返回非空成功响应");
        outcome.Url = execution.Target.ToString();
        outcome.Response = PocText.Excerpt(evidence.ToString());
        outcome.Data["files_read"] = read.ToString();
        return outcome;
    }

    internal static async Task<PocOutcome> OobAsync(PocExecution execution, Func<string, Task> trigger)
    {
        var oob = new PocOobSession(execution);
        var domain = oob.Domain;
        await trigger(domain).ConfigureAwait(false);
        var check = await oob.CheckAsync().ConfigureAwait(false);
        var outcome = PocOutcome.From(check.Observed, check.Observed ? "带外平台观察到本次唯一令牌" : "未观察到带外回连，请检查域名、平台与目标出网");
        outcome.Url = execution.Target.ToString();
        outcome.Response = PocText.Excerpt(check.Evidence);
        outcome.Data["token"] = oob.Token;
        outcome.Data["dnslog_domain"] = domain;
        return outcome;
    }

    internal static IReadOnlyDictionary<string, string> Headers(params string[] pairs)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index + 1 < pairs.Length; index += 2) result[pairs[index]] = pairs[index + 1];
        return result;
    }

    internal static string RegexReplace(string input, string pattern, string replacement) =>
        Regex.Replace(input, pattern, replacement, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
}

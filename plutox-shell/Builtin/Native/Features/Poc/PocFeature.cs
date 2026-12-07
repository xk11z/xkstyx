using System.Collections.Concurrent;
using System.Diagnostics;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Poc;

/// <summary>xkinfoscan sword 的纯 .NET 规则执行入口。</summary>
public sealed class PocFeature : INativeFeature
{
    public string Id => "poc";
    public static IReadOnlyList<PocRule> Rules => PocCatalog.All;

    public async Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context,
        CancellationToken cancellationToken)
    {
        var started = Stopwatch.StartNew();
        _ = NativeHttp.Url(request.Target);
        var mode = request.Option("poc-mode", request.Option("mode", "web")).Trim().ToLowerInvariant();
        if (mode == "ports") mode = "port";
        if (mode is not ("web" or "framework" or "middleware" or "port" or "redteam"))
            throw new InvalidOperationException("poc-mode 仅支持 web、framework、middleware、port、redteam");
        var action = request.Option("action", "verify").Trim().ToLowerInvariant();
        if (action is not ("verify" or "attack")) throw new InvalidOperationException("action 仅支持 verify 或 attack");
        var selector = request.Option("rule", request.Option("rules", request.Option("poc"))).Trim();
        var explicitRules = selector.Length > 0;
        var selected = PocCatalog.All.Where(rule => rule.Mode == mode).ToList();
        if (explicitRules)
        {
            var names = selector.Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            selected = names.SelectMany(name => selected.Where(rule => Matches(rule, name))).Distinct().ToList();
            var missing = names.Where(name => !selected.Any(rule => Matches(rule, name))).ToArray();
            if (missing.Length > 0) throw new InvalidOperationException("未找到规则：" + string.Join("、", missing));
        }
        if (action == "attack")
        {
            if (!request.OptionBool("confirm")) throw new InvalidOperationException("attack 具有目标副作用，必须显式设置 options.confirm=true");
            if (!explicitRules) selected = selected.Where(rule => rule.CanAttack).ToList();
            var incapable = selected.Where(rule => !rule.CanAttack).Select(rule => rule.Name).ToArray();
            if (incapable.Length > 0) throw new InvalidOperationException("以下规则没有 attack 能力：" + string.Join("、", incapable));
        }
        if (selected.Count == 0) throw new InvalidOperationException($"模式 {mode} 下没有可执行的 {action} 规则");
        var threads = request.OptionInt("threads", request.OptionInt("t", 8, 1, 128), 1, 128);
        if (mode is not "port")
        {
            try
            {
                var probe = await NativeHttp.GetAsync(NativeHttp.Url(request.Target).ToString(), followRedirects: false,
                    timeoutSeconds: 5, cancellationToken: cancellationToken).ConfigureAwait(false);
                context.Log($"目标可达：HTTP {probe.StatusCode} · {probe.Length} 字节", "info");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException or OperationCanceledException)
            {
                throw new InvalidOperationException("目标不可达，已跳过全部规则：" + error.Message, error);
            }
        }
        context.Log($"POC 模式 {mode}，动作 {action}，规则 {selected.Count} 条，并发 {threads}");
        context.Progress(1, "开始执行 POC 规则");

        var outcomes = new ConcurrentBag<KeyValuePair<PocRule, PocOutcome>>();
        var completed = 0;
        await Parallel.ForEachAsync(selected, new ParallelOptions
        {
            MaxDegreeOfParallelism = threads, CancellationToken = cancellationToken,
        }, async (rule, token) =>
        {
            PocOutcome outcome;
            try
            {
                var execution = new PocExecution(rule, request, context, token);
                outcome = action == "verify"
                    ? await rule.VerifyAsync(execution).ConfigureAwait(false)
                    : await rule.AttackAsync!(execution).ConfigureAwait(false);
                outcome.Data["action"] = action;
                outcome.Data["rule"] = rule.Name;
                outcome.Data["source"] = rule.Source;
                outcome.Data["mode"] = rule.Mode;
                outcome.Data["about"] = rule.About;
                if (action == "verify" && outcome.Matched)
                {
                    try
                    {
                        var confirmExecution = new PocExecution(rule, request, context, token);
                        var confirm = await rule.VerifyAsync(confirmExecution).ConfigureAwait(false);
                        outcome.Data["reverify"] = confirm.Matched ? "confirmed" : "unstable";
                        if (!confirm.Matched)
                            context.Log($"{rule.Name}：首次命中但复验未复现，标记为不稳定", "warning");
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                    catch (Exception error)
                    {
                        outcome.Data["reverify"] = "error";
                        outcome.Data["reverify_error"] = error.Message;
                    }
                }
                outcomes.Add(new(rule, outcome));
                context.Log($"{rule.Name}：{outcome.Detail}", outcome.Matched ? "success" : "info");
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception error)
            {
                outcome = PocOutcome.No("执行错误：" + error.Message);
                outcome.Data["action"] = action;
                outcome.Data["rule"] = rule.Name;
                outcome.Data["source"] = rule.Source;
                outcome.Data["mode"] = rule.Mode;
                outcome.Data["about"] = rule.About;
                outcome.Data["error"] = error.GetType().Name;
                outcomes.Add(new(rule, outcome));
                context.Log($"{rule.Name}：{error.Message}", request.Debug ? "debug" : "warning");
            }
            finally
            {
                var done = Interlocked.Increment(ref completed);
                context.Progress(1 + done * 95 / selected.Count, $"POC {action} {done}/{selected.Count}");
            }
        }).ConfigureAwait(false);

        var ordered = outcomes.OrderBy(pair => pair.Key.Source, StringComparer.OrdinalIgnoreCase).ToArray();
        var result = new NativeScanResult();
        foreach (var pair in ordered)
        {
            var rule = pair.Key;
            var outcome = pair.Value;
            var isError = outcome.Data.ContainsKey("error");
            var record = new NativeScanRecord
            {
                Title = rule.Title,
                Value = outcome.Url.Length > 0 ? outcome.Url : rule.Name,
                Status = isError ? "error" : outcome.Matched ? action == "attack" ? "danger" : "success" : "info",
                Detail = outcome.Detail,
            };
            foreach (var data in outcome.Data) record.Data[data.Key] = data.Value;
            record.Data["matched"] = outcome.Matched.ToString();
            record.Data["http_status"] = outcome.StatusCode.ToString();
            if (outcome.Response.Length > 0) record.Data["response"] = outcome.Response;
            if (rule.Requests.Count > 0)
                record.Data["requests"] = string.Join(" | ", rule.Requests.Select(metadata =>
                    $"{metadata.Action}:{metadata.Method} {metadata.Path} => {metadata.Success}"));
            result.Records.Add(record);
        }

        context.Progress(97, "正在写入 POC CSV");
        var csv = await NativeOutput.WriteCsvAsync(request, context, $"poc-{mode}-{action}",
            ["模式", "动作", "规则", "源路径", "名称", "命中", "URL", "HTTP状态", "详情", "证据", "About"],
            ordered.Select(pair => (IEnumerable<object?>)[pair.Key.Mode, action, pair.Key.Name, pair.Key.Source,
                pair.Key.Title, pair.Value.Matched, pair.Value.Url, pair.Value.StatusCode, pair.Value.Detail,
                pair.Value.Response, pair.Key.About]), cancellationToken).ConfigureAwait(false);
        result.Files.Add(csv);
        started.Stop();
        var matched = ordered.Count(pair => pair.Value.Matched);
        var errors = ordered.Count(pair => pair.Value.Data.ContainsKey("error"));
        var unstable = ordered.Count(pair => pair.Value.Data.TryGetValue("reverify", out var value) && value?.ToString() == "unstable");
        result.Summary = $"{mode}/{action} 执行 {ordered.Length} 条，命中 {matched} 条，复验不稳定 {unstable} 条，错误 {errors} 条，耗时 {started.Elapsed.TotalSeconds:F1} 秒";
        context.Progress(100, result.Summary);
        return result;
    }

    private static bool Matches(PocRule rule, string selector)
    {
        selector = selector.Trim().Replace('\\', '/');
        if (selector.EndsWith(".py", StringComparison.OrdinalIgnoreCase)) selector = selector[..^3];
        return rule.Name.Equals(selector, StringComparison.OrdinalIgnoreCase)
            || rule.Source.Equals(selector + ".py", StringComparison.OrdinalIgnoreCase)
            || rule.Source.EndsWith("/" + selector + ".py", StringComparison.OrdinalIgnoreCase);
    }
}

public static class PocCatalog
{
    public static readonly IReadOnlyList<PocRule> All = new PocRule[0]
        .Concat(PortsCatalog.Rules)
        .Concat(FrameworkCatalog.Rules)
        .Concat(MiddlewareCatalog.Rules)
        .Concat(WebCatalog.Rules)
        .Concat(RedteamCatalog.Rules)
        .ToArray();
}

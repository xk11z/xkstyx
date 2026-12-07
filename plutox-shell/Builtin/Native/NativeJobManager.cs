using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using PlutoxShell.Builtin.Native.Features.Cloud;
using PlutoxShell.Builtin.Native.Features.Generators;
using PlutoxShell.Builtin.Native.Features.Intelligence;
using PlutoxShell.Builtin.Native.Features.Poc;
using PlutoxShell.Builtin.Native.Features.Recon;
using PlutoxShell.Builtin.Native.Features.Vulnerability;
using PlutoxShell.Builtin.Native.Features.Waf;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native;

/// <summary>管理原生后台作业、取消与线程安全快照，不创建任何外部进程。</summary>
public sealed class NativeJobManager : IDisposable
{
    private sealed class Job
    {
        public required string Id { get; init; }
        public required NativeScanRequest Request { get; init; }
        public required CancellationTokenSource Cancellation { get; init; }
        public object Sync { get; } = new();
        public string Status { get; set; } = "queued";
        public int Progress { get; set; }
        public string Message { get; set; } = "等待执行";
        public string Summary { get; set; } = "";
        public string Error { get; set; } = "";
        public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.Now;
        public DateTimeOffset? FinishedAt { get; set; }
        public List<NativeScanRecord> Records { get; set; } = [];
        public List<string> Files { get; set; } = [];
    }

    private readonly ConcurrentDictionary<string, Job> _jobs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, INativeFeature> _features;
    private readonly string _outputRoot;
    private readonly Action<string, JsonObject> _emit;
    private readonly CancellationTokenSource _shutdown = new();
    private bool _disposed;

    public NativeJobManager(string outputRoot, Action<string, JsonObject> emit)
    {
        _outputRoot = outputRoot;
        _emit = emit;
        _features = new Dictionary<string, INativeFeature>(StringComparer.OrdinalIgnoreCase);
        Register(new ShellGenFeature());
        Register(new MsmapFeature());
        Register(new DirScanFeature());
        Register(new CmsFeature());
        Register(new WebScanFeature());
        Register(new WxapkgFeature());
        Register(new ApkScanFeature());
        Register(new Bypass403Feature());
        Register(new InfoLeakFeature());
        Register(new LeakAttackFeature());
        Register(new UploadFeature());
        Register(new LfiFeature());
        Register(new IpFeature());
        Register(new DomainFeature());
        Register(new TrackFeature());
        Register(new WafFeature());
        Register(new PocFeature());
        Register(new VulnScanFeature());
        Register(new RuoYiScanFeature());
        Register(new ApidocFeature());
        Register(new ApiBatchFeature());
        Register(new OssFeature());
        Register(new CloudStsFeature());
        Register(new MapKeyFeature());
        Register(new WaterExpFeature());
        Register(new SwaggerFeature());
        Register(new JwtFeature());
        Register(new SocialDictFeature());
    }

    public IEnumerable<string> NativeFeatures => _features.Keys.OrderBy(x => x);

    public void Register(INativeFeature feature) => _features[feature.Id] = feature;

    public JsonObject Start(NativeScanRequest request)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (string.IsNullOrWhiteSpace(request.Feature)) throw new InvalidOperationException("功能标识不能为空");
        if (!_features.TryGetValue(request.Feature, out var feature))
            throw new InvalidOperationException($"功能 {request.Feature} 尚未迁移到原生引擎");

        var id = Guid.NewGuid().ToString("N");
        var linked = CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token);
        var job = new Job { Id = id, Request = request, Cancellation = linked };
        if (!_jobs.TryAdd(id, job)) throw new InvalidOperationException("作业创建失败，请重试");
        _ = Task.Run(() => RunAsync(job, feature));
        return Snapshot(job);
    }

    public JsonObject Get(string jobId)
    {
        if (!_jobs.TryGetValue(jobId, out var job)) throw new InvalidOperationException("原生作业不存在");
        return Snapshot(job);
    }

    public JsonObject Cancel(string jobId)
    {
        if (!_jobs.TryGetValue(jobId, out var job)) throw new InvalidOperationException("原生作业不存在");
        lock (job.Sync)
        {
            if (job.Status is "completed" or "failed" or "cancelled")
                throw new InvalidOperationException("作业已结束，无法取消");
            job.Message = "正在取消";
        }
        try { job.Cancellation.Cancel(); }
        catch (ObjectDisposedException) { return Snapshot(job); }
        Emit("native-scan-log", job, "warning", "用户请求取消作业");
        return Snapshot(job);
    }

    private async Task RunAsync(Job job, INativeFeature feature)
    {
        var outputDirectory = Path.Combine(_outputRoot, job.Id);
        try
        {
            // 目录创建也在保护范围内，避免作业永远停留在 queued 状态。
            Directory.CreateDirectory(outputDirectory);
            NativeProxy.Configure(job.Request.Proxy);
            var context = new NativeExecutionContext(job.Id, outputDirectory,
                (percent, message) => UpdateProgress(job, percent, message),
                (level, message) => Emit("native-scan-log", job, level, message));
            lock (job.Sync)
            {
                job.Status = "running";
                job.StartedAt = DateTimeOffset.Now;
            }
            Emit("native-scan-log", job, "info", $"原生引擎开始执行 {feature.Id}");
            var result = await feature.ExecuteAsync(job.Request, context, job.Cancellation.Token).ConfigureAwait(false);
            job.Cancellation.Token.ThrowIfCancellationRequested();
            lock (job.Sync)
            {
                job.Status = "completed";
                job.Progress = 100;
                job.Message = "执行完成";
                job.Summary = result.Summary;
                job.Records = result.Records;
                job.Files = result.Files;
                job.FinishedAt = DateTimeOffset.Now;
            }
        }
        catch (OperationCanceledException)
        {
            lock (job.Sync)
            {
                job.Status = "cancelled";
                job.Message = "已取消";
                job.FinishedAt = DateTimeOffset.Now;
            }
        }
        catch (Exception error)
        {
            lock (job.Sync)
            {
                job.Status = "failed";
                job.Message = "执行失败";
                job.Error = job.Request.Debug ? error.ToString() : error.Message;
                job.FinishedAt = DateTimeOffset.Now;
            }
            Emit("native-scan-log", job, "error", error.Message);
        }
        finally
        {
            Emit("native-scan-finished", job, "", "");
            job.Cancellation.Dispose();
            try { if (Directory.Exists(outputDirectory) && !Directory.EnumerateFileSystemEntries(outputDirectory).Any()) Directory.Delete(outputDirectory); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private void UpdateProgress(Job job, int percent, string message)
    {
        lock (job.Sync)
        {
            job.Progress = percent;
            job.Message = message;
        }
        Emit("native-scan-progress", job, "", "");
    }

    private void Emit(string channel, Job job, string level, string message)
    {
        var payload = Snapshot(job);
        if (channel == "native-scan-log")
        {
            payload["level"] = level;
            payload["log"] = message;
        }
        _emit(channel, payload);
    }

    private static JsonObject Snapshot(Job job)
    {
        lock (job.Sync)
        {
            return new JsonObject
            {
                ["jobId"] = job.Id,
                ["feature"] = job.Request.Feature,
                ["target"] = job.Request.Target,
                ["status"] = job.Status,
                ["progress"] = job.Progress,
                ["message"] = job.Message,
                ["summary"] = job.Summary,
                ["error"] = job.Error,
                ["canCancel"] = job.Status is "queued" or "running",
                ["startedAt"] = job.StartedAt.ToString("O"),
                ["finishedAt"] = job.FinishedAt?.ToString("O"),
                ["records"] = new JsonArray(job.Records.Select(record => (JsonNode)record.ToJson()).ToArray()),
                ["files"] = new JsonArray(job.Files.Where(file => !string.IsNullOrWhiteSpace(file))
                    .Select(file => (JsonNode)JsonValue.Create(file)).ToArray()),
            };
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _shutdown.Cancel();
        foreach (var job in _jobs.Values)
        {
            try { job.Cancellation.Cancel(); }
            catch (ObjectDisposedException) { }
        }
        _shutdown.Dispose();
    }
}

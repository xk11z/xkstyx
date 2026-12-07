namespace PlutoxShell.Builtin.Native;

/// <summary>所有内置扫描与生成器实现的统一进程内契约。</summary>
public interface INativeFeature
{
    string Id { get; }
    Task<NativeScanResult> ExecuteAsync(NativeScanRequest request, NativeExecutionContext context, CancellationToken cancellationToken);
}

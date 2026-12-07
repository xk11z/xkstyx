using System.Text.Json.Nodes;
using PlutoxShell.Builtin.Native;

namespace PlutoxShell.Core;

public sealed partial class Api
{
    private NativeJobManager? _nativeJobs;
    private readonly object _nativeLock = new();

    private NativeJobManager NativeJobs
    {
        get
        {
            lock (_nativeLock)
            {
                return _nativeJobs ??= new NativeJobManager(
                    Path.Combine(PortablePaths.DataDir, "output", "native"), Emit);
            }
        }
    }

    private JsonObject StartNativeScan(JsonObject request) => NativeJobs.Start(NativeScanRequest.FromJson(request));

    private JsonObject GetNativeScan(string jobId) => NativeJobs.Get(jobId);

    private JsonObject CancelNativeScan(string jobId) => NativeJobs.Cancel(jobId);

    public IReadOnlyCollection<string> NativeFeatureIds => NativeJobs.NativeFeatures.ToArray();
}

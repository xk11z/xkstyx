using System.Globalization;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>统一处理 CSV、文本和报告文件，所有路径限制由调用方明确指定。</summary>
public static class NativeOutput
{
    public static string Resolve(NativeScanRequest request, NativeExecutionContext context, string defaultName, string extension)
    {
        var path = string.IsNullOrWhiteSpace(request.Output)
            ? Path.Combine(context.OutputDirectory, defaultName + extension)
            : request.Output.Trim();
        if (!path.EndsWith(extension, StringComparison.OrdinalIgnoreCase)) path += extension;
        path = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? context.OutputDirectory);
        return path;
    }

    public static async Task<string> WriteCsvAsync(NativeScanRequest request, NativeExecutionContext context,
        string defaultName, IEnumerable<string> headers, IEnumerable<IEnumerable<object?>> rows,
        CancellationToken cancellationToken)
    {
        if (!request.SaveResults)
        {
            // 关闭保存时仍要消费行数据，避免流式生产者阻塞。
            foreach (var _ in rows) cancellationToken.ThrowIfCancellationRequested();
            return "";
        }
        var path = Resolve(request, context, defaultName, ".csv");
        await using var writer = new StreamWriter(path, false, new UTF8Encoding(true));
        await writer.WriteLineAsync(string.Join(',', headers.Select(Escape))).ConfigureAwait(false);
        foreach (var row in rows)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await writer.WriteLineAsync(string.Join(',', row.Select(value => Escape(Convert.ToString(value, CultureInfo.InvariantCulture) ?? "")))).ConfigureAwait(false);
        }
        return path;
    }

    public static async Task<string> WriteTextAsync(NativeScanRequest request, NativeExecutionContext context,
        string defaultName, string extension, IEnumerable<string> lines, CancellationToken cancellationToken)
    {
        if (!request.SaveResults)
        {
            foreach (var _ in lines) cancellationToken.ThrowIfCancellationRequested();
            return "";
        }
        var path = Resolve(request, context, defaultName, extension);
        await File.WriteAllLinesAsync(path, lines, new UTF8Encoding(true), cancellationToken).ConfigureAwait(false);
        return path;
    }

    private static string Escape(string value)
    {
        if (value.IndexOfAny([',', '"', '\r', '\n']) < 0) return value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}

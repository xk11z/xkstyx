using System.Reflection;
using System.Text;

namespace PlutoxShell.Builtin.Native.Infrastructure;

/// <summary>读取嵌入程序集的纯数据资源，不加载或执行任何脚本。</summary>
public static class NativeResources
{
    private static readonly Assembly Assembly = typeof(NativeResources).Assembly;
    private static readonly IReadOnlyDictionary<string, string> ResourceMap = Assembly.GetManifestResourceNames()
        .ToDictionary(name => name.Replace('\\', '/'), name => name, StringComparer.OrdinalIgnoreCase);

    public static string ReadText(string name)
    {
        var resourceName = "native/" + name.Replace('\\', '/').TrimStart('/');
        if (!ResourceMap.TryGetValue(resourceName, out var actualName))
            throw new InvalidOperationException($"缺少原生数据资源：{name}");
        using var stream = Assembly.GetManifestResourceStream(actualName)
            ?? throw new InvalidOperationException($"无法读取原生数据资源：{name}");
        using var reader = new StreamReader(stream, new UTF8Encoding(false), true);
        return reader.ReadToEnd();
    }

    public static IReadOnlyList<string> ReadLines(string name) => ReadText(name)
        .Split(new[] { "\r\n", "\n" }, StringSplitOptions.None)
        .Select(line => line.Trim())
        .Where(line => line.Length > 0 && !line.StartsWith('#'))
        .ToArray();

    public static IReadOnlyList<string> Names(string prefix)
    {
        prefix = "native/" + prefix.Replace('\\', '/').TrimStart('/');
        return ResourceMap.Keys
            .Where(name => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .Select(name => name["native/".Length..])
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }
}

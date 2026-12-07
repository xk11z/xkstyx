using System.Text.Json.Nodes;
using PlutoxShell.Builtin.Native.Features.Waf;

namespace PlutoxShell.Core;

/// <summary>内置武器目录元数据；所有功能均由 .NET 原生作业执行。</summary>
public static class BuiltinTools
{
    public static JsonArray ListMetadata(IEnumerable<string>? nativeFeatures = null)
    {
        var native = nativeFeatures?.ToArray() ?? [];
        return
        [
            new JsonObject
            {
                ["key"] = "xkinfoscan",
                ["available"] = native.Length > 0,
                ["nativeFeatures"] = new JsonArray(native.Select(id => (JsonNode)JsonValue.Create(id)).ToArray()),
                ["wafTampers"] = new JsonArray(WafTampers.Names.Select(name => (JsonNode)JsonValue.Create(name)).ToArray()),
            },
        ];
    }
}

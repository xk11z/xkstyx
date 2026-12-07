using System.IO.Compression;
using System.Text;

namespace PlutoxShell.Builtin.Native.Features.Poc;

internal static class PocPayloads
{
    internal static string Utf8(string base64) => Encoding.UTF8.GetString(Convert.FromBase64String(base64));

    internal static string Gunzip(string base64)
    {
        using var input = new MemoryStream(Convert.FromBase64String(base64));
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        gzip.CopyTo(output);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    internal static string XmlBytes(string prefixBase64, string arrayBase64, string suffixBase64, bool lines = false)
    {
        var bytes = Convert.FromBase64String(arrayBase64);
        var body = new StringBuilder(Utf8(prefixBase64), bytes.Length * 45 + 1024);
        for (var index = 0; index < bytes.Length; index++)
        {
            if (lines) body.Append('\n');
            body.Append("<void index=\"").Append(index).Append("\"><byte>")
                .Append(unchecked((sbyte)bytes[index])).Append("</byte></void>");
        }
        if (lines) body.Append("\n\n");
        return body.Append(Utf8(suffixBase64)).ToString();
    }

    internal static byte[] Hex(string value) => Convert.FromHexString(value);
}

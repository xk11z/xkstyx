using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Waf;

public static partial class WafTampers
{
    private static string ApostropheMask(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace("'", "%EF%BC%87", StringComparison.Ordinal);
    private static string ApostropheNullify(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace("'", "%00%27", StringComparison.Ordinal);
    private static string AppendNull(string payload, IReadOnlyDictionary<string, string> options) => payload + "%00";
    private static string Base64Encode(string payload, IReadOnlyDictionary<string, string> options) => Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));

    private static string BooleanMask(string payload, IReadOnlyDictionary<string, string> options) =>
        RxReplace(RxReplace(payload, "or", "%7C%7C"), "and", "%26%26");

    private static string BufferOverflow(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        char[] padding = ['A', ' ', '\t', '\0', '\x01'];
        var output = new StringBuilder(payload);
        var amount = Random.Shared.Next(128, 1025);
        for (var index = 0; index < amount; index++) output.Append(padding[Random.Shared.Next(padding.Length)]);
        return output.ToString();
    }

    private static string EncodeSqlLiterals(string payload, Func<string, string> encoder)
    {
        if (payload.Length == 0) return payload;
        var head = payload[0] == '\'' ? "'" : "";
        var rest = head.Length == 1 ? payload[1..] : payload;
        return head + RxReplace(rest, "'((?:[^']|'')*)'", match =>
        {
            var content = match.Groups[1].Value.Replace("''", "'", StringComparison.Ordinal);
            return content.Length == 0 ? match.Value : encoder(content);
        }, false);
    }

    private static string CharConcat(string payload, IReadOnlyDictionary<string, string> options) => EncodeSqlLiterals(payload, content =>
        "CHAR(" + string.Join(",", content.EnumerateRunes().Select(rune => rune.Value.ToString(CultureInfo.InvariantCulture))) + ")");

    private static string ChunkedTransfer(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var size = Math.Max(1, OptionInt(options, "chunk-size", OptionInt(options, "chunk_size", 4)));
        var output = new StringBuilder();
        for (var index = 0; index < payload.Length; index += size)
        {
            var chunk = payload.Substring(index, Math.Min(size, payload.Length - index));
            output.Append(chunk.Length.ToString("x", CultureInfo.InvariantCulture)).Append("\r\n").Append(chunk).Append("\r\n");
        }
        return output.Append("0\r\n\r\n").ToString();
    }

    private static string CmdObfuscation(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var strategy = OptionInt(options, "strategy", -1);
        if (strategy == -1) strategy = Random.Shared.Next(4);
        if (strategy == 0) return payload.Replace(" ", "${IFS}", StringComparison.Ordinal);
        const string wordPattern = @"\b([a-zA-Z][a-zA-Z0-9_]*)\b";
        string[] keywords = ["if", "then", "else", "elif", "fi", "for", "while", "do", "done", "case", "in", "esac", "function", "select", "time", "and", "or", "not", "local", "exit", "return", "set", "unset", "export"];
        if (strategy == 1) return RxReplace(payload, wordPattern, match =>
        {
            var word = match.Groups[1].Value;
            if (keywords.Contains(word.ToLowerInvariant()) || word.Length < 3) return word;
            var quote = Random.Shared.Next(2) == 0 ? "\"" : "'";
            return string.Join(quote, word.ToCharArray());
        }, false);
        if (strategy == 2) return RxReplace(payload, wordPattern, match =>
        {
            var word = match.Groups[1].Value;
            return keywords.Contains(word.ToLowerInvariant()) ? word : "\\" + string.Join("\\", word.ToCharArray());
        }, false);
        return RxReplace(payload, wordPattern, match => SwapCase(match.Groups[1].Value), false);
    }

    private static string ContentTypeBypass(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return Random.Shared.Next(3) switch
        {
            0 => payload + "&content-type=application/json",
            1 => payload + "&format=json",
            _ => payload + "&_format=xml",
        };
    }

    private static string CrlfInjection(string payload, IReadOnlyDictionary<string, string> options) =>
        payload.Replace(" ", "\r\nHost: evil.com\r\nX-Injected: true", StringComparison.Ordinal);

    private static string DecimalEntities(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var map = new Dictionary<char, string> { ['<'] = "&#60;", ['>'] = "&#62;", ['"'] = "&#34;", ['\''] = "&#39;", ['('] = "&#40;", [')'] = "&#41;", ['/'] = "&#47;", ['='] = "&#61;" };
        return string.Concat(payload.Select(character => map.TryGetValue(character, out var value) ? value : character.ToString()));
    }

    private static string DoubleSqlComment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return payload.Replace(" ", "/**/", StringComparison.Ordinal)
            .Replace("SELECT", "/**//*!50000SELECT*/", StringComparison.Ordinal)
            .Replace("UNION", "/**//*!50000UNION*/", StringComparison.Ordinal)
            .Replace("AND", "/**//*!50000AND*/", StringComparison.Ordinal)
            .Replace("OR", "/**//*!50000OR*/", StringComparison.Ordinal);
    }

    private static string DoubleUrlEncode(string payload, IReadOnlyDictionary<string, string> options)
    {
        var output = new StringBuilder(payload.Length);
        foreach (var character in payload)
        {
            if (!AsciiPunctuation(character) && character != ' ' || character == '*') output.Append(character);
            else if (character == '_') output.Append(Quote("%5F", plus: true));
            else if (character == '.') output.Append(Quote("%2E", plus: true));
            else output.Append(Quote(Quote(character.ToString(), plus: true), plus: true));
        }
        return output.ToString();
    }

    private static string EbcdicCharsetEncode(string payload, IReadOnlyDictionary<string, string> options)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var charset = Option(options, "charset", "IBM037");
        if (charset is not ("IBM037" or "IBM500" or "IBM875" or "cp1026")) charset = "IBM037";
        var parts = new List<string>();
        foreach (var pair in payload.Split('&'))
        {
            try
            {
                var encoding = Encoding.GetEncoding(charset);
                if (pair.Contains('=', StringComparison.Ordinal))
                {
                    var separator = pair.IndexOf('=');
                    var key = UrlDecodePlus(pair[..separator]);
                    var value = UrlDecodePlus(pair[(separator + 1)..]);
                    parts.Add(QuoteBytes(encoding.GetBytes(key), plus: true) + "=" + QuoteBytes(encoding.GetBytes(value), plus: true));
                }
                else parts.Add(QuoteBytes(encoding.GetBytes(pair), plus: true));
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or EncoderFallbackException)
            {
                parts.Add(pair);
            }
        }
        return string.Join("&", parts);
    }

    private static string EncloseBrackets(string payload, IReadOnlyDictionary<string, string> options) =>
        string.Concat(payload.Select(character => char.IsAsciiDigit(character) ? $"[{character}]" : character.ToString()));

    private static string EncodingChain(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var chunks = Chunks(payload, Random.Shared.Next(2, 5));
        var output = new StringBuilder();
        for (var index = 0; index < chunks.Count; index++)
        {
            output.Append((index % 4) switch
            {
                0 => string.Concat(chunks[index].EnumerateRunes().Select(rune => "%" + rune.Value.ToString("x2", CultureInfo.InvariantCulture))),
                1 => Quote(chunks[index], "/"),
                2 => string.Concat(chunks[index].EnumerateRunes().Select(rune => "&#" + rune.Value.ToString(CultureInfo.InvariantCulture) + ";")),
                _ => string.Concat(chunks[index].EnumerateRunes().Select(rune => "\\u" + rune.Value.ToString("x4", CultureInfo.InvariantCulture))),
            });
        }
        return output.ToString();
    }

    private static string EscapeQuotes(string payload, IReadOnlyDictionary<string, string> options)
    {
        var output = new StringBuilder(payload.Length);
        foreach (var character in payload) output.Append(character is '\'' or '"' ? "\\\\" + character : character.ToString());
        return output.ToString();
    }

    private static string HexEncoding(string payload, IReadOnlyDictionary<string, string> options) => payload
        .Replace("SELECT", "0x53454c454354", StringComparison.Ordinal)
        .Replace("UNION", "0x554e494f4e", StringComparison.Ordinal)
        .Replace("NULL", "0x4e554c4c", StringComparison.Ordinal)
        .Replace("AND", "0x414e44", StringComparison.Ordinal)
        .Replace("OR", "0x4f52", StringComparison.Ordinal);

    private static string HexStringLiteral(string payload, IReadOnlyDictionary<string, string> options) => EncodeSqlLiterals(payload, content => "0x" + HexBytes(content));

    private static string Hpp(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return Random.Shared.Next(5) switch
        {
            0 => $"{payload}&id={payload}&id={payload}",
            1 => payload + "&x=1",
            2 => $"{payload}&id[]={payload.Replace(" ", "/**/", StringComparison.Ordinal)}",
            3 => payload.Contains(',', StringComparison.Ordinal) ? payload + ",1" : $"{payload}&id={payload.ToLowerInvariant()}",
            _ => $"{payload}&ID={SwapCase(payload)}",
        };
    }

    private static string HppSplit(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] keywords = ["UNION", "SELECT", "FROM", "WHERE", "AND", "OR", "NULL", "ORDER", "GROUP", "BY", "HAVING", "INSERT", "UPDATE", "DELETE", "EXEC", "TABLE", "INFORMATION_SCHEMA", "SLEEP", "WAITFOR"];
        var tokens = Regex.Split(payload, @"(\s+|--|#|/\*|\*/|;)");
        var parts = new List<string>();
        var current = new StringBuilder();
        var keywordCount = 0;
        var midpoint = tokens.Length / Random.Shared.Next(2, 5);
        for (var index = 0; index < tokens.Length; index++)
        {
            current.Append(tokens[index]);
            var upper = tokens[index].Trim().ToUpperInvariant();
            var isKeyword = keywords.Any(keyword => upper == keyword || upper.StartsWith(keyword, StringComparison.Ordinal));
            if (isKeyword) keywordCount++;
            if (isKeyword && keywordCount >= 2 || index >= midpoint)
            {
                parts.Add(current.ToString());
                current.Clear();
                keywordCount = 0;
                midpoint = index + tokens.Length / Random.Shared.Next(2, 5);
            }
        }
        if (current.Length > 0) parts.Add(current.ToString());
        if (parts.Count < 2) return payload;
        string[] names = ["q", "id", "s", "search", "query", "p", "keyword", "term", "page", "cat", "sort", "filter"];
        var chosen = Sample(names, Math.Min(parts.Count, names.Length));
        var output = new StringBuilder(parts[0]);
        for (var index = 1; index < parts.Count; index++) output.Append('&').Append(chosen[index % chosen.Count]).Append('=').Append(parts[index].Trim());
        return output.ToString();
    }

    private static string HtmlHexEntities(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var map = new Dictionary<char, string> { ['<'] = "&#x3c;", ['>'] = "&#x3e;", ['"'] = "&#x22;", ['\''] = "&#x27;", ['('] = "&#x28;", [')'] = "&#x29;", ['/'] = "&#x2f;", ['='] = "&#x3d;" };
        return string.Concat(payload.Select(character => map.TryGetValue(character, out var value) ? value : character.ToString()));
    }

    private static string IisUnicodeUrlEncode(string payload, IReadOnlyDictionary<string, string> options)
    {
        var specials = new Dictionary<char, string>
        {
            [' '] = "%u0020", ['/'] = "%u2215", ['\\'] = "%u2215", ['\''] = "%u02b9", ['"'] = "%u0022", ['>'] = "%u003e", ['<'] = "%u003c", ['#'] = "%uff03", ['!'] = "%uff01", ['$'] = "%uff04", ['*'] = "%uff0a", ['@'] = "%u0040", ['.'] = "%uff0e", ['_'] = "%uff3f", ['('] = "%uff08", [')'] = "%uff09", [','] = "%uff0c", ['%'] = "%u0025", ['-'] = "%uff0d", [';'] = "%uff1b", [':'] = "%uff1a", ['|'] = "%uff5c", ['&'] = "%uff06", ['+'] = "%uff0b", ['='] = "%uff1d",
        };
        return string.Concat(payload.Select(character =>
        {
            if (specials.TryGetValue(character, out var special)) return special;
            if (character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9') return "%uff" + (character + 0xFEE0).ToString("x2", CultureInfo.InvariantCulture);
            return character.ToString();
        }));
    }

    private static string SplitKeywords(string payload, string[] keywords, Func<string, string> transform, int minimumLength)
    {
        foreach (var keyword in keywords.Where(keyword => keyword.Length > minimumLength))
            payload = RxReplace(payload, Regex.Escape(keyword), match => transform(match.Value));
        return payload;
    }

    private static string InlineKeywordSplit(string payload, IReadOnlyDictionary<string, string> options) => SplitKeywords(payload,
        ["UNION", "SELECT", "FROM", "WHERE", "ORDER", "INSERT", "UPDATE", "DELETE", "CONCAT", "GROUP", "HAVING", "LIMIT", "SCHEMA", "DATABASE"],
        word => word[..(word.Length / 2)] + "/**/" + word[(word.Length / 2)..], 3);

    private static string JsonEncoding(string payload, IReadOnlyDictionary<string, string> options) => "{\"q\": " + PythonJsonString(payload) + "}";

    private static string KeywordAvoidance(string payload, IReadOnlyDictionary<string, string> options)
    {
        string[] keywords = ["SELECT", "UNION", "NULL", "FROM", "WHERE", "AND", "OR", "DROP", "INSERT", "DELETE"];
        foreach (var keyword in keywords.Where(keyword => payload.Contains(keyword, StringComparison.OrdinalIgnoreCase)))
        {
            var injected = keyword[..(keyword.Length / 2)] + "/**/" + keyword[(keyword.Length / 2)..];
            payload = payload.Replace(keyword, injected, StringComparison.Ordinal).Replace(keyword.ToLowerInvariant(), injected.ToLowerInvariant(), StringComparison.Ordinal);
        }
        return payload;
    }

    private static string Lowercase(string payload, IReadOnlyDictionary<string, string> options) => payload.ToLowerInvariant();
    private static string MaskEncloseBrackets(string payload, IReadOnlyDictionary<string, string> options) => string.Concat(payload.Select(character => char.IsAsciiDigit(character) ? $"[%EF%BC%87{character}%EF%BC%87]" : character.ToString()));

    private static string MethodTamper(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return Random.Shared.Next(3) switch { 0 => payload + "&_method=POST", 1 => payload + "&X-HTTP-Method-Override=GET", _ => payload + "&http_method=HEAD" };
    }

    private static string ModSec(string payload, IReadOnlyDictionary<string, string> options) => "/*!00000" + payload + "*/";
    private static string ModSecSpace2Comment(string payload, IReadOnlyDictionary<string, string> options) => "/*!00000" + payload.Replace(" ", "/**/", StringComparison.Ordinal) + "*/";

    private static string MultipartFragment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        var boundary = "----WebKitFormBoundary" + RandomText(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        string[] names = ["q", "id", "search", "query"];
        var output = new StringBuilder();
        foreach (var chunk in Chunks(payload, Random.Shared.Next(2, 5)))
            output.Append("--").Append(boundary).Append("\r\nContent-Disposition: form-data; name=\"").Append(names[Random.Shared.Next(names.Length)]).Append("\"\r\n\r\n").Append(chunk).Append("\r\n");
        return output.Append("--").Append(boundary).Append("--\r\n").ToString();
    }

    private static string MySqlVersionComment(string payload, IReadOnlyDictionary<string, string> options) => SplitKeywords(payload,
        ["UNION", "SELECT", "FROM", "WHERE", "ORDER", "BY", "INSERT", "UPDATE", "DELETE", "CONCAT", "GROUP", "HAVING", "LIMIT", "SCHEMA", "DATABASE"],
        word => "/*!50000" + word + "*/", 2);

    private static string NestedCommentFragment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        const string keyword = "SELECT|UNION|FROM|WHERE|AND|OR|INSERT|UPDATE|DELETE|NULL|ORDER|GROUP|HAVING|JOIN|ON|AS|LIMIT|LIKE|INTO|VALUES|SET|NOT|EXISTS|CASE|WHEN|THEN|ELSE|END";
        string[] fragments = ["/*/**/**/", "/*/**//**/", "/**/*/**/", "/*!/**/"];
        return RxReplace(payload, $@"\b({keyword})\s+(?=(?:{keyword})\b)", match => match.Groups[1].Value + " " + fragments[Random.Shared.Next(fragments.Length)]);
    }

    private static string NestedEncoding(string payload, IReadOnlyDictionary<string, string> options)
    {
        for (var round = 0; round < 3; round++)
            payload = string.Concat(payload.EnumerateRunes().Select(rune => rune.Value is ' ' or '=' or '&' ? rune.ToString() : "%" + rune.Value.ToString("x", CultureInfo.InvariantCulture)));
        return payload;
    }

    private static string NullByteFragment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return Random.Shared.Next(4) switch
        {
            0 => string.Join('\0', payload.ToCharArray()),
            1 => payload.Replace(" ", "\0 \0", StringComparison.Ordinal),
            2 => payload.Replace("SELECT", "SEL\0ECT", StringComparison.Ordinal).Replace("UNION", "UN\0ION", StringComparison.Ordinal).Replace("NULL", "NU\0LL", StringComparison.Ordinal),
            _ => payload.Replace(" ", "%00 %00", StringComparison.Ordinal),
        };
    }
}

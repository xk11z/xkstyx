using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Waf;

public static partial class WafTampers
{
    private static string ObfuscateByHtmlComment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (!payload.Contains('<', StringComparison.Ordinal) && !payload.Contains("/>", StringComparison.Ordinal) && !payload.Contains('>', StringComparison.Ordinal) && !payload.Contains("t>script", StringComparison.Ordinal)) return payload;
        var output = new StringBuilder(payload.Length);
        foreach (var character in payload)
        {
            if (character == '>') output.Append("<!--%-->>");
            else if (character == '<') output.Append("<<!--%-->");
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string ObfuscateByHtmlEntity(string payload, IReadOnlyDictionary<string, string> options)
    {
        var map = new Dictionary<char, string> { [' '] = "&nbsp;", ['<'] = "&lt;", ['>'] = "&gt;", ['&'] = "&amp;", ['"'] = "&quot;", ['\''] = "&apos;" };
        return string.Concat(payload.Select(character => map.TryGetValue(character, out var value) ? value : character.ToString()));
    }

    private static string ObfuscateByOrdinal(string payload, IReadOnlyDictionary<string, string> options)
    {
        const string danger = "%&<>/\\;'\"";
        return string.Concat(payload.Select(character => danger.Contains(character, StringComparison.Ordinal) ? "%" + ((int)character).ToString(CultureInfo.InvariantCulture) : character.ToString()));
    }

    private static string OperatorSwap(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        const string numeric = @"^-?\d+(?:\.\d+)?$";
        const string equals = @"(?<left>[^<>=!\s]+)\s*=\s*(?<right>[^<>=!\s]+)";
        const string greater = @"(?<left>[^<>=!\s]+)\s*>\s*(?<right>[^<>=!\s]+)";
        const string less = @"(?<left>[^<>=!\s]+)\s*<\s*(?<right>[^<>=!\s]+)";
        string Boolean(string value) => RxReplace(RxReplace(value, @"\bAND\b", "&&"), @"\bOR\b", "||");
        string Equality(string value) => RxReplace(value, equals, match =>
        {
            var left = match.Groups["left"].Value.Trim();
            var right = match.Groups["right"].Value.Trim();
            return Regex.IsMatch(left, numeric, RegexOptions.CultureInvariant, RegexTimeout) && Regex.IsMatch(right, numeric, RegexOptions.CultureInvariant, RegexTimeout)
                ? $"{left} BETWEEN {right} AND {right}"
                : $"{left} LIKE {right}";
        }, false);
        var strategy = OptionInt(options, "strategy", -1);
        if (strategy == -1) strategy = Random.Shared.Next(4);
        if (strategy == 0) return Equality(payload);
        if (strategy == 1) return Boolean(payload);
        if (strategy == 2)
        {
            var result = RxReplace(payload, greater, match => $"NOT ({match.Groups["left"].Value.Trim()} <= {match.Groups["right"].Value.Trim()})", false);
            return RxReplace(result, less, match => $"NOT ({match.Groups["left"].Value.Trim()} >= {match.Groups["right"].Value.Trim()})", false);
        }
        return Equality(Boolean(payload));
    }

    private static string OverlongUtf8(string payload, IReadOnlyDictionary<string, string> options)
    {
        var output = new StringBuilder(payload.Length * 2);
        foreach (var character in payload)
        {
            if (character < 128 && character is not (' ' or '\t' or '\n' or '\r'))
                output.Append((char)(0xC0 | (character >> 6))).Append((char)(0x80 | (character & 0x3F)));
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string ParamFragment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] names = ["q", "id", "s", "search", "query", "p", "keyword", "term", "val", "data"];
        string Name(bool array = false) => names[Random.Shared.Next(names.Length)] + (array ? "[]" : "");
        List<string> Fragments(int parts) => Chunks(payload, parts);
        var strategy = Random.Shared.Next(5);
        if (strategy == 0)
        {
            var chunks = Fragments(Random.Shared.Next(2, 5));
            var prefix = Name(true);
            return chunks.Count < 2 ? payload : string.Join("&", chunks.Select(chunk => prefix + "=" + chunk));
        }
        if (strategy == 1)
        {
            var chunks = Fragments(Random.Shared.Next(2, 4));
            if (chunks.Count < 2) return payload;
            var name = Name();
            return string.Join("&", chunks.Select((chunk, index) => $"{name}({index + 1})={chunk}"));
        }
        if (strategy == 2)
        {
            var chunks = Fragments(Random.Shared.Next(2, 4));
            return chunks.Count < 2 ? payload : string.Join("&", chunks.Select((chunk, index) => $"q{index + 1}={chunk}"));
        }
        if (strategy == 3)
        {
            var chunks = Fragments(Random.Shared.Next(2, 4));
            if (chunks.Count < 2) return payload;
            var chosen = Sample(["q", "id", "s", "p", "search", "x", "y", "z", "t", "w"], chunks.Count);
            return string.Join("&", chunks.Select((chunk, index) => chosen[index] + "=" + chunk));
        }
        var parts = Regex.Split(payload, @"(UNION|SELECT|FROM|WHERE|AND|OR|ORDER\s+BY|GROUP\s+BY|NULL|SLEEP|WAITFOR)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout)
            .Where(part => !string.IsNullOrWhiteSpace(part)).ToList();
        if (parts.Count < 2) return payload;
        var parameters = Sample(["q", "p", "s", "x", "y", "z"], Math.Min(parts.Count, 6));
        var output = new StringBuilder(parts[0]);
        for (var index = 1; index < parts.Count; index++) output.Append('&').Append(parameters[index % parameters.Count]).Append('=').Append(parts[index].Trim());
        return output.ToString();
    }

    private static string PathTraversalObfuscation(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] variants = ["%2e%2e%2f", "%252e%252e%252f", "....//", "..%2f", "%2e%2e/", "..//", "%2e%2e%5c", "%2E%2E%2F"];
        return RxReplace(payload, @"\.\./", _ => variants[Random.Shared.Next(variants.Length)], false);
    }

    private static string PercentNewlineSplit(string payload, IReadOnlyDictionary<string, string> options) => SplitKeywords(payload,
        ["UNION", "SELECT", "FROM", "WHERE", "ORDER", "INSERT", "UPDATE", "DELETE", "CONCAT", "HAVING", "LIMIT"],
        word => word[..(word.Length / 2)] + "%0a" + word[(word.Length / 2)..], 3);

    private static string PipelineFragment(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] prefixes = ["GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", "HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "OPTIONS / HTTP/1.1\r\nHost: example.com\r\n\r\n"];
        return prefixes[Random.Shared.Next(prefixes.Length)] + payload;
    }

    private static string PrependNull(string payload, IReadOnlyDictionary<string, string> options) => "%00" + payload;
    private static string RandomCase(string payload, IReadOnlyDictionary<string, string> options) => string.Concat(payload.Select(character => Random.Shared.Next(2) == 0 ? char.ToUpperInvariant(character) : char.ToLowerInvariant(character)));

    private static string RandomComments(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        const string letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        for (var attempt = 0; attempt < 64; attempt++)
        {
            var output = new StringBuilder(payload.Length);
            foreach (var character in payload)
            {
                if (RandomText(10, letters).Contains(character, StringComparison.Ordinal)) output.Append("/**/");
                output.Append(character);
            }
            if (output.ToString().Contains("/**/", StringComparison.Ordinal)) return output.ToString();
        }
        var index = payload.IndexOfAny((letters).ToCharArray());
        return index < 0 ? payload : payload[..index] + "/**/" + payload[index..];
    }

    private static string RandomDecoys(string payload, IReadOnlyDictionary<string, string> options)
    {
        const string searcher = @"<\s*?script[\s\S]*?(?:(?:src=[\'""](.*?)[\'""])(?:[\S\s]*?))?>([\s\S]*?)</script>";
        if (!RxIsMatch(payload, searcher)) return payload;
        string[] decoys = ["<decoy>", "<lillypopper>", "<whatwaf>", "<xanxss>", "<teapot.txt>", "<svg>"];
        var output = new StringBuilder(decoys[Random.Shared.Next(decoys.Length)]);
        foreach (var character in payload)
        {
            var modify = Random.Shared.Next(1, 6) < 3;
            if (character == '<' && modify) output.Append(decoys[Random.Shared.Next(decoys.Length)]).Append(character);
            else if (character == '>' && modify) output.Append(character).Append(decoys[Random.Shared.Next(decoys.Length)]);
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string RandomHexCase(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        return RxReplace(payload, @"%[0-9A-Fa-f]{2}|\\x[0-9A-Fa-f]{2}|0x[0-9A-Fa-f]+", match => string.Concat(match.Value.Select(character => Random.Shared.Next(2) == 0 ? char.ToUpperInvariant(character) : char.ToLowerInvariant(character))), false);
    }

    private static string RandomJunkCharacters(string payload, IReadOnlyDictionary<string, string> options)
    {
        const string junk = "!#$%&()*~+-_.,:;?@[/|\\]^`";
        var output = new StringBuilder();
        foreach (var character in payload)
        {
            var amount = Random.Shared.Next(10, 16);
            if (character is '<' or '>') output.Append(character).Append(RandomText(amount, junk));
            else if (character == ' ') output.Append(RandomText(amount, junk));
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string RandomTabify(string payload, IReadOnlyDictionary<string, string> options)
    {
        var output = new StringBuilder();
        foreach (var character in payload)
        {
            var edit = Random.Shared.Next(10);
            if (edit >= 5 && char.IsWhiteSpace(character)) output.Append("        ");
            else if (edit <= 6 && char.IsWhiteSpace(character)) output.Append("\\t");
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string RandomUnicode(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        for (var attempt = 0; attempt < 64; attempt++)
        {
            var output = new StringBuilder(payload.Length);
            foreach (var character in payload)
            {
                if (Random.Shared.Next(10) == 3) output.Append("%u").Append(Random.Shared.Next(0xD7FF).ToString("x4", CultureInfo.InvariantCulture));
                output.Append(character);
            }
            if (!string.Equals(output.ToString(), payload, StringComparison.Ordinal)) return output.ToString();
        }
        return "%u" + Random.Shared.Next(0xD7FF).ToString("x4", CultureInfo.InvariantCulture) + payload;
    }

    private static string RandomWildcard(string payload, IReadOnlyDictionary<string, string> options)
    {
        var output = new StringBuilder(payload.Length);
        foreach (var character in payload)
        {
            if (!AsciiPunctuation(character) && character != ' ' && Random.Shared.Next(1, 11) <= 3) output.Append(Random.Shared.Next(2) == 0 ? '*' : '?');
            else output.Append(character);
        }
        return output.ToString();
    }

    private static string ReverseEncoding(string payload, IReadOnlyDictionary<string, string> options) => string.Concat(payload.EnumerateRunes().Reverse().Select(rune => rune.ToString()));
    private static string ScientificNotation(string payload, IReadOnlyDictionary<string, string> options) => payload.Length == 0 ? payload : RxReplace(payload, @"(?<![\w.])0*([1-9]\d*|0)(?![\w.])", match => match.Groups[1].Value + "e0", false);
    private static string SelectiveUrlEncode(string payload, IReadOnlyDictionary<string, string> options) => payload.Length == 0 ? payload : Quote(payload, "=&");
    private static string Space2Comment(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace(" ", "/**/", StringComparison.Ordinal);
    private static string Space2DoubleDash(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace(" ", "--", StringComparison.Ordinal);
    private static string Space2Hash(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace(" ", "%%23" + Guid.NewGuid().ToString("N")[1..5] + "%%0A", StringComparison.Ordinal);

    private static string Space2MultiComment(string payload, IReadOnlyDictionary<string, string> options)
    {
        string[] modifiers = ["/**/", "/**//**/", "/**//**//**/"];
        var output = new StringBuilder();
        foreach (var character in payload) output.Append(character == ' ' ? modifiers[Random.Shared.Next(3)] : character.ToString());
        return output.ToString();
    }

    private static string Space2Newline(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] variants = ["%0a", "%0A", "\n", "%0d%0a"];
        return payload.Replace(" ", variants[Random.Shared.Next(variants.Length)], StringComparison.Ordinal);
    }

    private static string Space2Null(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace(" ", "%00", StringComparison.Ordinal);
    private static string Space2Plus(string payload, IReadOnlyDictionary<string, string> options) => payload.Replace(" ", "+", StringComparison.Ordinal);

    private static string Space2RandomBlank(string payload, IReadOnlyDictionary<string, string> options)
    {
        string[] blanks = ["%09", "%0A", "%0C", "%0D", "%00"];
        return string.Concat(payload.Select(character => character == ' ' ? blanks[Random.Shared.Next(blanks.Length)] : character.ToString()));
    }

    private static string Space2UrlEncode(string payload, IReadOnlyDictionary<string, string> options)
    {
        if (payload.Length == 0) return payload;
        string[] variants = ["%20", "%09", "%0b", "%0c"];
        return payload.Replace(" ", variants[Random.Shared.Next(variants.Length)], StringComparison.Ordinal);
    }
}

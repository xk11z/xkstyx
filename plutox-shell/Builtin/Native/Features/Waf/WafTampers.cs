using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Waf;

/// <summary>一个可按名称调用的纯 C# 载荷变换器。</summary>
public sealed record WafTamper(string Name, Func<string, IReadOnlyDictionary<string, string>, string> Transform);

/// <summary>全部 88 个 tamper 的进程内注册表和链式执行入口。</summary>
public static partial class WafTampers
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private static readonly IReadOnlyList<WafTamper> Rules = Build();
    private static readonly IReadOnlyDictionary<string, WafTamper> ByName =
        Rules.ToDictionary(rule => rule.Name, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<WafTamper> All => Rules;
    public static IReadOnlyList<string> Names => Rules.Select(rule => rule.Name).ToArray();
    public static int TamperCount => Rules.Count;

    private static IReadOnlyList<WafTamper> Build()
    {
        var rules = new List<WafTamper>(88)
        {
            new("apostrephemask", ApostropheMask),
            new("apostrephenullify", ApostropheNullify),
            new("appendnull", AppendNull),
            new("base64encode", Base64Encode),
            new("booleanmask", BooleanMask),
            new("buffer_overflow", BufferOverflow),
            new("char_concat", CharConcat),
            new("chunked_transfer", ChunkedTransfer),
            new("cmd_obfuscation", CmdObfuscation),
            new("content_type_bypass", ContentTypeBypass),
            new("crlf_injection", CrlfInjection),
            new("decimal_entities", DecimalEntities),
            new("double_sql_comment", DoubleSqlComment),
            new("doubleurlencode", DoubleUrlEncode),
            new("ebcdic_charset_encode", EbcdicCharsetEncode),
            new("enclosebrackets", EncloseBrackets),
            new("encoding_chain", EncodingChain),
            new("escapequotes", EscapeQuotes),
            new("hex_encoding", HexEncoding),
            new("hex_string_literal", HexStringLiteral),
            new("hpp", Hpp),
            new("hpp_split", HppSplit),
            new("html_hex_entities", HtmlHexEntities),
            new("iis_unicode_urlencode", IisUnicodeUrlEncode),
            new("inline_keyword_split", InlineKeywordSplit),
            new("json_encoding", JsonEncoding),
            new("keyword_avoidance", KeywordAvoidance),
            new("lowercase", Lowercase),
            new("maskenclosebrackets", MaskEncloseBrackets),
            new("method_tamper", MethodTamper),
            new("modsec", ModSec),
            new("modsecspace2comment", ModSecSpace2Comment),
            new("multipart_fragment", MultipartFragment),
            new("mysql_version_comment", MySqlVersionComment),
            new("nested_comment_fragment", NestedCommentFragment),
            new("nested_encoding", NestedEncoding),
            new("null_byte_fragment", NullByteFragment),
            new("obfuscatebyhtmlcomment", ObfuscateByHtmlComment),
            new("obfuscatebyhtmlentity", ObfuscateByHtmlEntity),
            new("obfuscatebyordinal", ObfuscateByOrdinal),
            new("operator_swap", OperatorSwap),
            new("overlong_utf8", OverlongUtf8),
            new("param_fragment", ParamFragment),
            new("path_traversal_obfuscation", PathTraversalObfuscation),
            new("percent_newline_split", PercentNewlineSplit),
            new("pipeline_fragment", PipelineFragment),
            new("prependnull", PrependNull),
            new("randomcase", RandomCase),
            new("randomcomments", RandomComments),
            new("randomdecoys", RandomDecoys),
            new("randomhexcase", RandomHexCase),
            new("randomjunkcharacters", RandomJunkCharacters),
            new("randomtabify", RandomTabify),
            new("randomunicode", RandomUnicode),
            new("randomwildcard", RandomWildcard),
            new("reverse_encoding", ReverseEncoding),
            new("scientific_notation", ScientificNotation),
            new("selective_urlencode", SelectiveUrlEncode),
            new("space2comment", Space2Comment),
            new("space2doubledash", Space2DoubleDash),
            new("space2hash", Space2Hash),
            new("space2multicomment", Space2MultiComment),
            new("space2newline", Space2Newline),
            new("space2null", Space2Null),
            new("space2plus", Space2Plus),
            new("space2randomblank", Space2RandomBlank),
            new("space2urlencode", Space2UrlEncode),
            new("sql_comment_fragment", SqlCommentFragment),
            new("sql_numeric_bypass", SqlNumericBypass),
            new("sql_paren_wrap", SqlParenWrap),
            new("sql_versioned_keywords", SqlVersionedKeywords),
            new("ssti_obfuscation", SstiObfuscation),
            new("tabifyspacecommon", TabifySpaceCommon),
            new("tabifyspaceuncommon", TabifySpaceUncommon),
            new("tripleurlencode", TripleUrlEncode),
            new("unhex_concat", UnhexConcat),
            new("unicode_escape", UnicodeEscape),
            new("unicode_fullwidth", UnicodeFullwidth),
            new("unicode_normalize", UnicodeNormalize),
            new("uppercase", Uppercase),
            new("urlencode", UrlEncode),
            new("urlencodeall", UrlEncodeAll),
            new("whitespace_variation", WhitespaceVariation),
            new("xml_encoding", XmlEncoding),
            new("xss_attribute_injection", XssAttributeInjection),
            new("xss_event_handler", XssEventHandler),
            new("xss_javascript_obfuscation", XssJavascriptObfuscation),
            new("xss_vector_variation", XssVectorVariation),
        };
        if (rules.Count != 88 || rules.Select(rule => rule.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != 88)
            throw new InvalidOperationException("tamper 数量或源文件名称不完整");
        return rules.AsReadOnly();
    }

    /// <summary>按给定顺序依次执行变换，后一项接收前一项的输出。</summary>
    public static string Apply(string payload, IEnumerable<string> names, IReadOnlyDictionary<string, string>? options = null)
    {
        options ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var result = payload ?? "";
        foreach (var name in names)
        {
            var key = name.Trim();
            if (key.Length == 0) continue;
            if (!ByName.TryGetValue(key, out var tamper))
                throw new ArgumentException($"未知 tamper：{key}", nameof(names));
            result = tamper.Transform(result, options);
        }
        return result;
    }

    public static string Apply(string payload, string names, IReadOnlyDictionary<string, string>? options = null) =>
        Apply(payload, names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), options);

    private static int OptionInt(IReadOnlyDictionary<string, string> options, string name, int fallback) =>
        options.TryGetValue(name, out var value) && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : fallback;

    private static string Option(IReadOnlyDictionary<string, string> options, string name, string fallback) =>
        options.TryGetValue(name, out var value) && !string.IsNullOrEmpty(value) ? value : fallback;

    private static bool AsciiPunctuation(char value) => value is >= '!' and <= '/' or >= ':' and <= '@' or >= '[' and <= '`' or >= '{' and <= '~';

    private static string Quote(string value, string safe = "", bool plus = false) => QuoteBytes(Encoding.UTF8.GetBytes(value), safe, plus);

    private static string QuoteBytes(byte[] bytes, string safe = "", bool plus = false)
    {
        var output = new StringBuilder(bytes.Length * 3);
        foreach (var value in bytes)
        {
            var character = (char)value;
            var unreserved = character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' || "_.-~".Contains(character, StringComparison.Ordinal);
            if (unreserved || value < 128 && safe.Contains(character, StringComparison.Ordinal)) output.Append(character);
            else if (plus && value == 0x20) output.Append('+');
            else output.Append('%').Append(value.ToString("X2", CultureInfo.InvariantCulture));
        }
        return output.ToString();
    }

    private static string UrlDecodePlus(string value)
    {
        try { return Uri.UnescapeDataString(value.Replace('+', ' ')); }
        catch (UriFormatException) { return value.Replace('+', ' '); }
    }

    private static string RxReplace(string input, string pattern, string replacement, bool ignoreCase = true) =>
        Regex.Replace(input, pattern, replacement, ignoreCase ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant : RegexOptions.CultureInvariant, RegexTimeout);

    private static string RxReplace(string input, string pattern, MatchEvaluator evaluator, bool ignoreCase = true) =>
        Regex.Replace(input, pattern, evaluator, ignoreCase ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant : RegexOptions.CultureInvariant, RegexTimeout);

    private static bool RxIsMatch(string input, string pattern, bool singleline = false) =>
        Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | (singleline ? RegexOptions.Singleline : RegexOptions.None), RegexTimeout);

    private static List<string> Chunks(string value, int parts, int minimum = 2)
    {
        var size = Math.Max(minimum, value.Length / parts);
        var chunks = new List<string>();
        for (var index = 0; index < value.Length; index += size) chunks.Add(value.Substring(index, Math.Min(size, value.Length - index)));
        return chunks;
    }

    private static List<T> Sample<T>(IEnumerable<T> values, int count)
    {
        var pool = values.ToList();
        var chosen = new List<T>(Math.Min(count, pool.Count));
        while (chosen.Count < count && pool.Count > 0)
        {
            var index = Random.Shared.Next(pool.Count);
            chosen.Add(pool[index]);
            pool.RemoveAt(index);
        }
        return chosen;
    }

    private static string RandomText(int length, string alphabet)
    {
        var output = new StringBuilder(length);
        for (var index = 0; index < length; index++) output.Append(alphabet[Random.Shared.Next(alphabet.Length)]);
        return output.ToString();
    }

    private static string SwapCase(string value)
    {
        var output = new StringBuilder(value.Length);
        foreach (var character in value)
            output.Append(char.IsUpper(character) ? char.ToLowerInvariant(character) : char.ToUpperInvariant(character));
        return output.ToString();
    }

    private static string HexBytes(string value) => string.Concat(Encoding.UTF8.GetBytes(value).Select(item => item.ToString("x2", CultureInfo.InvariantCulture)));

    private static string PythonJsonString(string value)
    {
        var output = new StringBuilder(value.Length + 2).Append('"');
        foreach (var character in value)
        {
            switch (character)
            {
                case '"': output.Append("\\\""); break;
                case '\\': output.Append("\\\\"); break;
                case '\b': output.Append("\\b"); break;
                case '\f': output.Append("\\f"); break;
                case '\n': output.Append("\\n"); break;
                case '\r': output.Append("\\r"); break;
                case '\t': output.Append("\\t"); break;
                default:
                    if (character < 0x20 || character > 0x7f) output.Append("\\u").Append(((int)character).ToString("x4", CultureInfo.InvariantCulture));
                    else output.Append(character);
                    break;
            }
        }
        return output.Append('"').ToString();
    }
}

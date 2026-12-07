using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace PlutoxShell.Builtin.Native.Features.Generators;

/// <summary>按 pydictor 顺序执行前后缀、过滤和编码，并以临时文件流式落盘。</summary>
internal static class SocialDictPipeline
{
    private static readonly UTF8Encoding Utf8 = new(false);
    private static readonly HashSet<string> Encoders = new(StringComparer.OrdinalIgnoreCase)
        { "none", "b64", "md5", "md516", "sha1", "sha256", "sha512", "url" };

    internal static void Validate(SocialDictOptions options) => _ = new Transformer(options);

    internal static bool TryTransform(string raw, SocialDictOptions options, out string output)
    {
        var transformer = new Transformer(options);
        return transformer.TryTransform(raw, out output);
    }

    internal static string Encode(string value, string encoder)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        return encoder.ToLowerInvariant() switch
        {
            "none" => value,
            "b64" => Convert.ToBase64String(bytes),
            "md5" => Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant(),
            "md516" => Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant()[8..24],
            "sha1" => Convert.ToHexString(SHA1.HashData(bytes)).ToLowerInvariant(),
            "sha256" => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
            "sha512" => Convert.ToHexString(SHA512.HashData(bytes)).ToLowerInvariant(),
            // Python urllib.parse.quote 默认保留 '/'，其余按 UTF-8 百分号编码。
            "url" => Uri.EscapeDataString(value).Replace("%2F", "/", StringComparison.OrdinalIgnoreCase),
            _ => throw new InvalidOperationException($"不支持的编码类型：{encoder}"),
        };
    }

    internal static async Task<SocialDictWriteResult> WriteAsync(
        IEnumerable<string> source,
        SocialDictOptions options,
        string outputPath,
        NativeExecutionContext context,
        BigInteger estimate,
        CancellationToken cancellationToken)
    {
        var transformer = new Transformer(options);
        var directory = Path.GetDirectoryName(outputPath) ?? throw new InvalidOperationException("输出路径无效");
        Directory.CreateDirectory(directory);
        var partialPath = outputPath + ".partial";
        var result = new SocialDictWriteResult();
        var seen = options.Dedup ? new HashSet<string>(StringComparer.Ordinal) : null;
        try
        {
            await using (var stream = new FileStream(partialPath, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, true))
            await using (var writer = new StreamWriter(stream, Utf8) { NewLine = "\r\n" })
            {
                foreach (var raw in source)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (result.Processed >= options.MaxCandidates)
                        throw new InvalidOperationException("实际候选数量超过最大候选数，已停止并清理临时文件");
                    if (result.Lines >= options.MaxLines)
                    {
                        result.Truncated = true;
                        break;
                    }
                    result.Processed++;
                    if (!transformer.TryTransform(raw, out var item) || (seen is not null && !seen.Add(item)))
                    {
                        result.Skipped++;
                    }
                    else
                    {
                        var lineBytes = Utf8.GetByteCount(item) + 2L;
                        if (result.Bytes + lineBytes > options.MaxFileBytes)
                        {
                            result.Truncated = true;
                            result.Skipped++;
                            break;
                        }
                        await writer.WriteLineAsync(item.AsMemory(), cancellationToken).ConfigureAwait(false);
                        result.Bytes += lineBytes;
                        result.Lines++;
                        if (result.Samples.Count < 5) result.Samples.Add(item);
                    }
                    if (result.Processed % 256 == 0)
                        ReportProgress(context, result.Processed, estimate, result.Lines);
                }
                await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(partialPath, outputPath, true);
            ReportProgress(context, result.Processed, estimate, result.Lines);
            return result;
        }
        catch
        {
            try { if (File.Exists(partialPath)) File.Delete(partialPath); } catch (IOException) { }
            throw;
        }
    }

    private static void ReportProgress(NativeExecutionContext context, long processed, BigInteger estimate, long lines)
    {
        var percent = estimate > 0 && estimate <= long.MaxValue
            ? 5 + (int)Math.Min(90, processed * 90L / (long)estimate)
            : 50;
        context.Progress(percent, $"已处理 {processed:N0} 个候选，写入 {lines:N0} 行");
    }

    private sealed class Transformer
    {
        private readonly SocialDictOptions _options;
        private readonly Condition _occurLetter;
        private readonly Condition _occurDigital;
        private readonly Condition _occurSpecial;
        private readonly Condition _typesLetter;
        private readonly Condition _typesDigital;
        private readonly Condition _typesSpecial;
        private readonly Regex _regex;

        internal Transformer(SocialDictOptions options)
        {
            _options = options;
            if (!Encoders.Contains(options.Encode)) throw new InvalidOperationException($"不支持的编码类型：{options.Encode}");
            _occurLetter = Condition.Parse(options.OccurLetter, "occur 字母");
            _occurDigital = Condition.Parse(options.OccurDigital, "occur 数字");
            _occurSpecial = Condition.Parse(options.OccurSpecial, "occur 特殊字符");
            _typesLetter = Condition.Parse(options.TypesLetter, "types 字母");
            _typesDigital = Condition.Parse(options.TypesDigital, "types 数字");
            _typesSpecial = Condition.Parse(options.TypesSpecial, "types 特殊字符");
            try
            {
                // 与 Python re.match 一致，只从字符串开头尝试匹配，同时限制灾难性回溯。
                _regex = new Regex(@"\A(?:" + options.Regex + ")", RegexOptions.CultureInvariant,
                    TimeSpan.FromMilliseconds(250));
            }
            catch (ArgumentException error)
            {
                throw new InvalidOperationException("过滤正则表达式无效", error);
            }
        }

        internal bool TryTransform(string raw, out string output)
        {
            output = "";
            var item = _options.Head + raw + _options.Tail;
            if (item.Length == 0) return false;
            if (_options.FilterLength && (item.Length < _options.FilterMin || item.Length > _options.FilterMax)) return false;

            var letters = 0;
            var digits = 0;
            var specials = 0;
            var distinctLetters = new HashSet<char>();
            var distinctDigits = new HashSet<char>();
            var distinctSpecials = new HashSet<char>();
            foreach (var ch in item)
            {
                if (ch is >= 'A' and <= 'Z' or >= 'a' and <= 'z')
                {
                    letters++;
                    distinctLetters.Add(ch);
                }
                else if (ch is >= '0' and <= '9')
                {
                    digits++;
                    distinctDigits.Add(ch);
                }
                else if (ch is >= ' ' and <= '~')
                {
                    specials++;
                    distinctSpecials.Add(ch);
                }
            }
            if (!_occurLetter.Matches(letters) || !_occurDigital.Matches(digits) || !_occurSpecial.Matches(specials) ||
                !_typesLetter.Matches(distinctLetters.Count) || !_typesDigital.Matches(distinctDigits.Count) ||
                !_typesSpecial.Matches(distinctSpecials.Count)) return false;
            try
            {
                if (!_regex.IsMatch(item)) return false;
            }
            catch (RegexMatchTimeoutException error)
            {
                throw new InvalidOperationException("过滤正则匹配超时，请简化表达式", error);
            }
            output = Encode(item, _options.Encode);
            return output.Length > 0;
        }
    }

    private readonly struct Condition
    {
        private readonly string _operator;
        private readonly int _count;

        private Condition(string op, int count) { _operator = op; _count = count; }

        internal static Condition Parse(string text, string name)
        {
            var match = Regex.Match(text.Trim(), @"^(<=|>=|==|<|>|=)(\d+)$", RegexOptions.CultureInvariant);
            if (!match.Success || !int.TryParse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var count))
                throw new InvalidOperationException($"{name}条件格式无效，应如 <=6、>4、>=0、=2");
            return new Condition(match.Groups[1].Value, count);
        }

        internal bool Matches(int value) => _operator switch
        {
            "<" => value < _count,
            "<=" => value <= _count,
            ">" => value > _count,
            ">=" => value >= _count,
            "=" or "==" => value == _count,
            _ => false,
        };
    }
}

internal sealed class SocialDictWriteResult
{
    public long Processed { get; set; }
    public long Lines { get; set; }
    public long Skipped { get; set; }
    public long Bytes { get; set; }
    public bool Truncated { get; set; }
    public List<string> Samples { get; } = [];
}

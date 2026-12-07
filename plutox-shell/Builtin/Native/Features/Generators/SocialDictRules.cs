using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using PlutoxShell.Builtin.Native.Infrastructure;

namespace PlutoxShell.Builtin.Native.Features.Generators;

/// <summary>pydictor BASE/CHAR/CHUNK/EXTEND/CONF/SEDB 与生日、身份证插件的原生规则。</summary>
internal static class SocialDictRules
{
    internal static readonly string[] FieldNames =
    {
        "cname", "ename", "sname", "birth", "usedpwd", "phone", "uphone", "hphone",
        "email", "postcode", "nickname", "idcard", "jobnum", "otherdate", "usedchar"
    };

    internal static readonly HashSet<string> RuleNames = new(StringComparer.OrdinalIgnoreCase)
        { "single", "sd", "eb", "mail", "nb", "sb", "nn", "sn", "ss" };

    internal static readonly IReadOnlyDictionary<string, string> BaseCharsets =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["d"] = "0123456789",
            ["L"] = "abcdefghijklmnopqrstuvwxyz",
            ["c"] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            ["dL"] = "0123456789abcdefghijklmnopqrstuvwxyz",
            ["dc"] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            ["Lc"] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            ["dLc"] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        };

    private const string PythonPrintable = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ \t\n\r\v\f";
    private static readonly Dictionary<string, string> CharMap = new()
    {
        ["%space%"] = " ", ["%-%"] = "-", ["%|%"] = ",", ["%||%"] = ":",
        ["%{%"] = "{", ["%}%"] = "}", ["%[%"] = "[", ["%]%"] = "]",
        ["%(%"] = "(", ["%)%"] = ")", ["%<%"] = "<", ["%>%"] = ">",
    };
    private static readonly Dictionary<char, char> LeetMap = new()
        { ['a'] = '4', ['b'] = '6', ['e'] = '3', ['l'] = '1', ['i'] = '1', ['o'] = '0', ['s'] = '5' };
    private static readonly Regex ConfPattern = new(
        @"(?<head>[^\[]*?)\[(?<chars>[^\]]*)\]\{(?<min>\d+),(?<max>\d+)\}<(?<encode>[a-zA-Z0-9]+)>(?<tail>[^\[]*)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Lazy<SocialTricks> Tricks = new(LoadTricks);
    private static readonly Lazy<IReadOnlyList<ExtendRule>> ExtendRules = new(LoadExtendRules);
    private static readonly Lazy<IReadOnlyList<string>> WeakPasswords = new(LoadWeakPasswords);

    internal static BigInteger Estimate(SocialDictOptions options) => options.Mode switch
    {
        "base" => PowerRange(BaseCharsets[options.BaseType].Length, options.GenerationMin, options.GenerationMax),
        "char" => PowerRange(options.Characters.Length, options.GenerationMin, options.GenerationMax),
        "chunk" => Factorial(options.Chunks.Count),
        "extend" => EstimateExtend(options.Seeds, options),
        "conf" => EstimateConf(options.Conf),
        "pid4" => 99 * SuffixCount(options.Sex),
        "pid6" => 31 * 99 * SuffixCount(options.Sex),
        "pid8" => 12 * 31 * 99 * SuffixCount(options.Sex),
        "birthday" => ((BigInteger)(options.End.Date - options.Start.Date).Days + 1) * 10,
        "sedb" => EstimateSocial(options),
        _ => throw new InvalidOperationException("未知字典生成模式"),
    };

    internal static IEnumerable<string> Generate(SocialDictOptions options) => options.Mode switch
    {
        "base" => Product(BaseCharsets[options.BaseType].Select(x => x.ToString()).ToArray(), options.GenerationMin, options.GenerationMax),
        "char" => Product(options.Characters.Select(x => x.ToString()).ToArray(), options.GenerationMin, options.GenerationMax),
        "chunk" => Permutations(options.Chunks),
        "extend" => Extend(options.Seeds, options),
        "conf" => GenerateConf(options.Conf),
        "pid4" or "pid6" or "pid8" => IdCard(options.Mode, options.Sex),
        "birthday" => Birthdays(options.Start, options.End),
        "sedb" => Social(options),
        _ => throw new InvalidOperationException("未知字典生成模式"),
    };

    internal static IReadOnlyList<string> WordShaper(string raw, int level, IEnumerable<int> leetCodes)
    {
        raw = raw.Trim();
        if (raw.Length == 0) return Array.Empty<string>();
        var result = new List<string>();
        var lower = raw.ToLowerInvariant();
        var upper = raw.ToUpperInvariant();
        var capital = Capitalize(raw);
        var reverse = Reverse(raw);
        if (level <= 5) result.Add(raw);
        if (level <= 4) { result.Add(lower); result.Add(capital); }
        if (level <= 3)
        {
            result.Add(upper); result.Add(raw + raw); result.Add(lower + lower);
            result.Add(raw + upper); result.Add(lower + upper);
        }
        if (level <= 2)
        {
            result.Add(upper + raw); result.Add(upper + lower);
            result.Add(raw[0].ToString().ToLowerInvariant()); result.Add(raw[0].ToString().ToUpperInvariant());
            result.Add(reverse); result.Add(reverse.ToLowerInvariant()); result.Add(reverse.ToUpperInvariant());
        }
        if (level <= 1)
        {
            result.Add(capital + raw); result.Add(capital + lower); result.Add(capital + upper); result.Add(capital + capital);
            result.Add(Reverse(capital)); result.Add(Reverse(Capitalize(reverse)));
            result.Add(raw + reverse); result.Add(raw + reverse.ToLowerInvariant()); result.Add(raw + reverse.ToUpperInvariant());
        }
        foreach (var code in leetCodes) result.Add(Leet(raw, code));
        return result.Distinct(StringComparer.Ordinal).ToArray();
    }

    internal static string Leet(string value, int code)
    {
        if (code == 0)
        {
            var chars = value.ToCharArray();
            for (var i = 0; i < chars.Length; i++) if (LeetMap.TryGetValue(chars[i], out var mapped)) chars[i] = mapped;
            return new string(chars);
        }
        if ((code < 0 || code > 2) && (code < 11 || code > 19) && (code < 21 || code > 29)) return value;
        var reverseSearch = code == 2 || code is >= 21 and <= 29;
        var source = reverseSearch ? value.Reverse() : value;
        var found = source.FirstOrDefault(LeetMap.ContainsKey);
        if (found == '\0') return value;
        var old = found.ToString();
        var replacement = LeetMap[found].ToString();
        return code switch
        {
            1 or 2 => value.Replace(old, replacement, StringComparison.Ordinal),
            >= 11 and <= 19 => ReplaceFirst(value, old, replacement, code % 10),
            >= 21 and <= 29 => ReplaceLast(value, old, replacement, code % 20),
            _ => value,
        };
    }

    internal static IReadOnlyList<string> DateShapes(string date)
    {
        var shortDate = date[2..];
        var monthDay = date[4..];
        var year = date[..4];
        var shortYear = date.Substring(2, 2);
        var withoutZero = monthDay.Replace("0", "", StringComparison.Ordinal);
        return new[]
        {
            date, monthDay + year, shortDate, monthDay + shortYear, year, monthDay,
            year + withoutZero, withoutZero, shortYear + withoutZero, withoutZero + shortYear,
        };
    }

    internal static IEnumerable<string> SocialSingle(SocialDictOptions options)
    {
        foreach (var key in new[] { "cname", "ename", "sname", "usedpwd", "email", "nickname", "usedchar" })
            foreach (var value in options.Social[key])
                foreach (var item in WordShaper(value, options.Level, options.LeetCodes)) yield return item;
        foreach (var key in new[] { "birth", "otherdate" })
            foreach (var value in options.Social[key])
            {
                yield return value;
                yield return value[2..];
                yield return value[..4] + value[4..].Replace("0", "", StringComparison.Ordinal);
            }
        foreach (var key in new[] { "phone", "uphone", "hphone", "postcode", "jobnum" })
            foreach (var value in options.Social[key]) yield return value;
        foreach (var mail in options.Social["email"])
        {
            yield return mail;
            var at = mail.IndexOf('@');
            if (at >= 0 && at < mail.Length - 1) yield return mail[at..];
        }
        foreach (var idcard in options.Social["idcard"])
        {
            yield return idcard[..6]; yield return idcard[^4..]; yield return idcard[^6..]; yield return idcard[^8..];
        }
    }

    internal static IEnumerable<string> StringDate(IEnumerable<string> strings, IEnumerable<string> dates, SocialDictOptions options)
    {
        foreach (var text in strings)
        foreach (var date in dates)
            foreach (var item in CombineShapes(
                WordShaper(text, options.Level, options.LeetCodes), DateShapes(date))) yield return item;
    }

    internal static IEnumerable<string> MailRule(IEnumerable<string> mails, IEnumerable<string> values, bool dateValues, SocialDictOptions options)
    {
        foreach (var mail in mails)
        foreach (var value in values)
        {
            var left = dateValues ? DateShapes(value) : WordShaper(value, options.Level, options.LeetCodes);
            foreach (var item in CombineShapes(left, MailShapes(mail))) yield return item;
        }
    }

    internal static IEnumerable<string> ShortNameBirth(IEnumerable<string> names, IEnumerable<string> dates, SocialDictOptions options)
    {
        foreach (var item in StringDate(names, dates, options)) yield return item;
        foreach (var name in names)
        foreach (var date in dates)
        {
            var lower = name.ToLowerInvariant();
            var upper = name.ToUpperInvariant();
            var dateshapes = new[] { date, date[2..], date[..4] + date[4..].Replace("0", "", StringComparison.Ordinal) };
            foreach (var shape in dateshapes)
            {
                yield return lower + shape + upper;
                foreach (var suffix in Tricks.Value.Suffixes) yield return lower + shape + upper + suffix;
            }
        }
    }

    internal static IEnumerable<string> NumberNumber(IEnumerable<string> first, IEnumerable<string> second)
    {
        foreach (var left in first)
        foreach (var right in second)
        {
            var a = left.Replace("0", "", StringComparison.Ordinal);
            var b = right.Replace("0", "", StringComparison.Ordinal);
            yield return left + right; yield return a + right; yield return left + b; yield return a + b;
            foreach (var middle in Tricks.Value.Middles)
            {
                yield return left + middle + right; yield return a + middle + right;
                yield return left + middle + b; yield return a + middle + b;
                yield return right + middle + left; yield return b + middle + left;
                yield return right + middle + a; yield return b + middle + a;
            }
            foreach (var suffix in Tricks.Value.Suffixes)
            {
                yield return left + right + suffix; yield return a + right + suffix;
                yield return left + b + suffix; yield return a + b + suffix;
                yield return right + left + suffix; yield return b + left + suffix;
                yield return right + a + suffix; yield return b + a + suffix;
            }
            foreach (var prefix in Tricks.Value.Prefixes)
            {
                yield return prefix + left + right; yield return prefix + a + right;
                yield return prefix + left + b; yield return prefix + a + b;
                yield return prefix + right + left; yield return prefix + b + left;
                yield return prefix + right + a; yield return prefix + b + a;
            }
        }
    }

    internal static IEnumerable<string> StringNumber(IEnumerable<string> strings, IEnumerable<string> numbers)
    {
        foreach (var text in strings)
        foreach (var number in numbers)
        {
            var trimmed = number.Replace("0", "", StringComparison.Ordinal);
            yield return text + number; yield return text + trimmed;
            foreach (var middle in Tricks.Value.Middles)
            {
                yield return number + middle + text; yield return trimmed + middle + text;
                yield return text + middle + number; yield return text + middle + trimmed;
            }
            foreach (var suffix in Tricks.Value.Suffixes)
            {
                yield return number + text + suffix; yield return trimmed + text + suffix;
                yield return text + number + suffix; yield return text + trimmed + suffix;
            }
            foreach (var prefix in Tricks.Value.Prefixes)
            {
                yield return prefix + number + text; yield return prefix + trimmed + text;
                yield return prefix + text + number; yield return prefix + text + trimmed;
            }
        }
    }

    internal static IEnumerable<string> StringString(IEnumerable<string> first, IEnumerable<string> second, SocialDictOptions options)
    {
        foreach (var left in first)
        foreach (var right in second)
        {
            // 修复原 BaseTrick.simplejoin 将第二个列表误并入第一个列表而导致的空组合。
            yield return left + right; yield return right + left;
            foreach (var item in AffixedPairs(WordShaper(left, options.Level, options.LeetCodes),
                WordShaper(right, options.Level, options.LeetCodes))) yield return item;
        }
    }

    private static IEnumerable<string> Social(SocialDictOptions options)
    {
        if (Selected(options, "single")) foreach (var item in SocialSingle(options)) yield return item;
        if (Selected(options, "sd"))
        {
            foreach (var item in StringDate(options.Social["cname"], options.Social["birth"], options)) yield return item;
            foreach (var item in StringDate(options.Social["cname"], options.Social["otherdate"], options)) yield return item;
        }
        if (Selected(options, "eb"))
        {
            foreach (var item in StringDate(options.Social["ename"], options.Social["birth"], options)) yield return item;
            foreach (var item in StringDate(options.Social["ename"], options.Social["otherdate"], options)) yield return item;
        }
        if (Selected(options, "mail"))
        {
            foreach (var key in new[] { "cname", "ename", "sname", "usedpwd", "nickname", "usedchar" })
                foreach (var item in MailRule(options.Social["email"], options.Social[key], false, options)) yield return item;
            foreach (var key in new[] { "birth", "otherdate" })
                foreach (var item in MailRule(options.Social["email"], options.Social[key], true, options)) yield return item;
        }
        if (Selected(options, "nb"))
        {
            foreach (var item in StringDate(options.Social["nickname"], options.Social["birth"], options)) yield return item;
            foreach (var item in StringDate(options.Social["nickname"], options.Social["otherdate"], options)) yield return item;
        }
        if (Selected(options, "sb"))
        {
            foreach (var item in ShortNameBirth(options.Social["sname"], options.Social["birth"], options)) yield return item;
            foreach (var item in ShortNameBirth(options.Social["sname"], options.Social["otherdate"], options)) yield return item;
        }
        if (Selected(options, "nn"))
        {
            foreach (var pair in new[]
            {
                ("birth", "phone"), ("birth", "uphone"), ("phone", "otherdate"),
                ("uphone", "otherdate"), ("hphone", "otherdate"), ("postcode", "otherdate"),
                ("jobnum", "otherdate"), ("birth", "hphone"), ("birth", "postcode"),
                ("birth", "idcard"), ("birth", "jobnum"), ("birth", "otherdate"),
            }) foreach (var item in NumberNumber(options.Social[pair.Item1], options.Social[pair.Item2])) yield return item;
        }
        if (Selected(options, "sn"))
        {
            foreach (var key in new[] { "usedpwd", "nickname", "usedchar" })
            foreach (var number in new[] { "birth", "phone", "uphone", "hphone", "postcode", "idcard", "otherdate" })
                foreach (var item in StringNumber(options.Social[key], options.Social[number])) yield return item;
        }
        if (Selected(options, "ss"))
        {
            foreach (var pair in new[]
            {
                ("cname", "ename"), ("cname", "usedpwd"), ("cname", "email"), ("cname", "nickname"),
                ("cname", "usedchar"), ("ename", "usedpwd"), ("ename", "email"), ("ename", "nickname"),
                ("ename", "usedchar"), ("email", "nickname"), ("email", "usedchar"), ("nickname", "usedchar"),
            }) foreach (var item in StringString(options.Social[pair.Item1], options.Social[pair.Item2], options)) yield return item;
        }
        foreach (var item in WeakPasswords.Value) yield return item;
        var ready = ReadyList(options);
        if (ready.Count > 0) foreach (var item in Extend(ready, options)) yield return item;
    }

    private static BigInteger EstimateSocial(SocialDictOptions options)
    {
        BigInteger total = WeakPasswords.Value.Count;
        var combineFactor = 2 * (1 + Tricks.Value.Middles.Count + Tricks.Value.Suffixes.Count + Tricks.Value.Prefixes.Count);
        if (Selected(options, "single"))
        {
            foreach (var key in new[] { "cname", "ename", "sname", "usedpwd", "email", "nickname", "usedchar" })
                total += options.Social[key].Sum(value => WordShaper(value, options.Level, options.LeetCodes).Count);
            total += 3 * (options.Social["birth"].Count + options.Social["otherdate"].Count);
            total += new[] { "phone", "uphone", "hphone", "postcode", "jobnum" }.Sum(key => options.Social[key].Count);
            total += options.Social["email"].Sum(mail => mail.Contains('@') ? 2 : 1);
            total += 4 * options.Social["idcard"].Count;
        }
        foreach (var (rule, textKey) in new[] { ("sd", "cname"), ("eb", "ename"), ("nb", "nickname") })
            if (Selected(options, rule))
                total += StringDateEstimate(options.Social[textKey], options.Social["birth"], options, combineFactor) +
                         StringDateEstimate(options.Social[textKey], options.Social["otherdate"], options, combineFactor);
        if (Selected(options, "sb"))
            foreach (var key in new[] { "birth", "otherdate" })
            {
                total += StringDateEstimate(options.Social["sname"], options.Social[key], options, combineFactor);
                total += (BigInteger)options.Social["sname"].Count * options.Social[key].Count * 3 * (1 + Tricks.Value.Suffixes.Count);
            }
        if (Selected(options, "mail"))
        {
            var mailCount = options.Social["email"].Sum(mail => MailShapes(mail).Count);
            foreach (var key in new[] { "cname", "ename", "sname", "usedpwd", "nickname", "usedchar" })
                total += (BigInteger)mailCount * options.Social[key].Sum(value => WordShaper(value, options.Level, options.LeetCodes).Count) * combineFactor;
            total += (BigInteger)mailCount * (options.Social["birth"].Count + options.Social["otherdate"].Count) * 10 * combineFactor;
        }
        if (Selected(options, "nn"))
            foreach (var pair in new[]
            {
                ("birth", "phone"), ("birth", "uphone"), ("phone", "otherdate"), ("uphone", "otherdate"),
                ("hphone", "otherdate"), ("postcode", "otherdate"), ("jobnum", "otherdate"), ("birth", "hphone"),
                ("birth", "postcode"), ("birth", "idcard"), ("birth", "jobnum"), ("birth", "otherdate"),
            }) total += NumberNumberEstimate(options.Social[pair.Item1].Count, options.Social[pair.Item2].Count);
        if (Selected(options, "sn"))
            foreach (var key in new[] { "usedpwd", "nickname", "usedchar" })
            foreach (var number in new[] { "birth", "phone", "uphone", "hphone", "postcode", "idcard", "otherdate" })
                total += StringNumberEstimate(options.Social[key].Count, options.Social[number].Count);
        if (Selected(options, "ss"))
            foreach (var pair in new[]
            {
                ("cname", "ename"), ("cname", "usedpwd"), ("cname", "email"), ("cname", "nickname"),
                ("cname", "usedchar"), ("ename", "usedpwd"), ("ename", "email"), ("ename", "nickname"),
                ("ename", "usedchar"), ("email", "nickname"), ("email", "usedchar"), ("nickname", "usedchar"),
            }) total += StringStringEstimate(options.Social[pair.Item1], options.Social[pair.Item2], options);
        var ready = ReadyList(options);
        if (ready.Count > 0) total += EstimateExtend(ready, options);
        return total;
    }

    private static BigInteger StringDateEstimate(List<string> strings, List<string> dates, SocialDictOptions options, int factor) =>
        (BigInteger)strings.Sum(value => WordShaper(value, options.Level, options.LeetCodes).Count) * dates.Count * 10 * factor;

    private static BigInteger NumberNumberEstimate(int first, int second) =>
        (BigInteger)first * second * (4 + 8 * (Tricks.Value.Middles.Count + Tricks.Value.Suffixes.Count + Tricks.Value.Prefixes.Count));

    private static BigInteger StringNumberEstimate(int strings, int numbers) =>
        (BigInteger)strings * numbers * (2 + 4 * (Tricks.Value.Middles.Count + Tricks.Value.Suffixes.Count + Tricks.Value.Prefixes.Count));

    private static BigInteger StringStringEstimate(List<string> first, List<string> second, SocialDictOptions options)
    {
        if (first.Count == 0 || second.Count == 0) return BigInteger.Zero;
        var left = first.Sum(value => WordShaper(value, options.Level, options.LeetCodes).Count);
        var right = second.Sum(value => WordShaper(value, options.Level, options.LeetCodes).Count);
        return (BigInteger)first.Count * second.Count * 2 +
               (BigInteger)left * right * 2 *
               (Tricks.Value.Middles.Count + Tricks.Value.Suffixes.Count + Tricks.Value.Prefixes.Count);
    }

    private static IEnumerable<string> CombineShapes(IReadOnlyList<string> left, IReadOnlyList<string> right)
    {
        foreach (var a in left) foreach (var b in right) yield return a + b;
        foreach (var a in right) foreach (var b in left) yield return a + b;
        foreach (var item in AffixedPairs(left, right)) yield return item;
    }

    private static IEnumerable<string> AffixedPairs(IReadOnlyList<string> left, IReadOnlyList<string> right)
    {
        foreach (var middle in Tricks.Value.Middles)
        {
            foreach (var a in left) foreach (var b in right) yield return a + middle + b;
            foreach (var a in right) foreach (var b in left) yield return a + middle + b;
        }
        foreach (var suffix in Tricks.Value.Suffixes)
        {
            foreach (var a in left) foreach (var b in right) yield return a + b + suffix;
            foreach (var a in right) foreach (var b in left) yield return a + b + suffix;
        }
        foreach (var prefix in Tricks.Value.Prefixes)
        {
            foreach (var a in left) foreach (var b in right) yield return prefix + a + b;
            foreach (var a in right) foreach (var b in left) yield return prefix + a + b;
        }
    }

    private static IReadOnlyList<string> MailShapes(string mail)
    {
        var at = mail.IndexOf('@');
        if (at <= 0 || at >= mail.Length - 1) return new[] { mail };
        var user = mail[..at];
        var domain = mail[(at + 1)..];
        return new[] { mail, user, domain, user + "@", "@" + domain };
    }

    private static bool Selected(SocialDictOptions options, string rule) => options.Rules.Contains(rule);

    private static List<string> ReadyList(SocialDictOptions options) =>
        new[] { "cname", "ename", "sname", "usedpwd", "nickname", "usedchar" }
            .SelectMany(key => options.Social[key]).ToList();

    private static BigInteger EstimateExtend(IReadOnlyList<string> seeds, SocialDictOptions options)
    {
        if (seeds.Count == 0) return BigInteger.Zero;
        var rules = ActiveExtendRules(options);
        var shapers = seeds.Select(seed => WordShaper(seed, options.Level, options.LeetCodes)).ToArray();
        var rawPairs = BigInteger.Pow(seeds.Count(seed => seed.Length <= 5), 2);
        BigInteger total = 0;
        for (var i = 0; i < seeds.Count; i++)
        {
            var shaped = shapers[i];
            total += shaped.Count;
            foreach (var rule in rules)
            {
                var count = TemplateCount(rule.First);
                if (rule.Kind == "prefix" || rule.Kind == "suffix") total += shaped.Count * count;
                else if (rule.Kind == "prefix_suffix") total += shaped.Count * count * TemplateCount(rule.Second);
                else if (rule.Kind == "middle")
                    total += (rawPairs + BigInteger.Pow(shaped.Count(item => item.Length <= 5), 2)) * count;
            }
        }
        return total;
    }

    private static IEnumerable<string> Extend(IReadOnlyList<string> seeds, SocialDictOptions options)
    {
        if (seeds.Count == 0) yield break;
        var rules = ActiveExtendRules(options);
        var shortSeeds = seeds.Where(seed => seed.Length <= 5).ToArray();
        foreach (var seed in seeds)
        {
            var shapers = WordShaper(seed, options.Level, options.LeetCodes);
            var shortShapers = shapers.Where(item => item.Length <= 5).ToArray();
            foreach (var rule in rules.Where(rule => rule.Kind == "middle"))
            foreach (var middle in ExpandTemplate(rule.First))
            {
                foreach (var first in shortSeeds) foreach (var second in shortSeeds) yield return first + middle + second;
                foreach (var first in shortShapers) foreach (var second in shortShapers) yield return first + middle + second;
            }
            foreach (var shaped in shapers)
            {
                yield return shaped;
                foreach (var rule in rules.Where(rule => rule.Kind == "suffix"))
                foreach (var suffix in ExpandTemplate(rule.First)) yield return shaped + suffix;
                foreach (var rule in rules.Where(rule => rule.Kind == "prefix_suffix"))
                foreach (var prefix in ExpandTemplate(rule.First))
                foreach (var suffix in ExpandTemplate(rule.Second)) yield return prefix + shaped + suffix;
                foreach (var rule in rules.Where(rule => rule.Kind == "prefix"))
                foreach (var prefix in ExpandTemplate(rule.First)) yield return prefix + shaped;
            }
        }
    }

    private static IReadOnlyList<ExtendRule> ActiveExtendRules(SocialDictOptions options)
    {
        var rules = ExtendRules.Value.Where(rule => rule.Level >= options.Level).ToList();
        if (!string.IsNullOrWhiteSpace(options.ExtendPrefix)) rules.Add(new ExtendRule(5, "prefix", options.ExtendPrefix.Trim(), ""));
        if (!string.IsNullOrWhiteSpace(options.ExtendSuffix)) rules.Add(new ExtendRule(5, "suffix", options.ExtendSuffix.Trim(), ""));
        if (!string.IsNullOrWhiteSpace(options.ExtendMiddle)) rules.Add(new ExtendRule(5, "middle", options.ExtendMiddle.Trim(), ""));
        return rules;
    }

    private static IReadOnlyList<ExtendRule> LoadExtendRules()
    {
        var result = new List<ExtendRule>();
        var section = "";
        foreach (var line in NativeResources.ReadLines("socialdict/extend.conf"))
        {
            if (line.StartsWith('[') && line.EndsWith(']') && !line.Contains(','))
            {
                section = line[1..^1];
                continue;
            }
            var match = Regex.Match(line, @"^([1-5])\s+(.*)$", RegexOptions.CultureInvariant);
            if (!match.Success || section.Length == 0) continue;
            var level = int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
            var content = match.Groups[2].Value.Trim();
            if (section == "prefix_suffix")
            {
                var pair = SplitPair(content);
                if (pair is not null) result.Add(new ExtendRule(level, section, pair.Value.First, pair.Value.Second));
            }
            else if (section is "prefix" or "suffix" or "middle") result.Add(new ExtendRule(level, section, content, ""));
        }
        return result;
    }

    private static (string First, string Second)? SplitPair(string value)
    {
        var depth = 0;
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '[') depth++;
            else if (value[i] == ']') depth = Math.Max(0, depth - 1);
            else if (char.IsWhiteSpace(value[i]) && depth == 0)
            {
                var first = value[..i].Trim();
                var second = value[i..].Trim();
                if (first.Length > 0 && second.Length > 0) return (first, second);
            }
        }
        return null;
    }

    private static BigInteger TemplateCount(string template)
    {
        template = ReplaceCharMap(template);
        if (template.StartsWith('[') && template.EndsWith(']')) return ParseCharPool(template[1..^1]).Count;
        return ConfPattern.IsMatch(template) ? EstimateConf(template) : BigInteger.One;
    }

    private static IEnumerable<string> ExpandTemplate(string template)
    {
        template = ReplaceCharMap(template);
        if (template.StartsWith('[') && template.EndsWith(']'))
            foreach (var item in ParseCharPool(template[1..^1])) yield return item;
        else if (ConfPattern.IsMatch(template))
            foreach (var item in GenerateConf(template)) yield return item;
        else yield return template;
    }

    private static string ReplaceCharMap(string value)
    {
        foreach (var pair in CharMap) value = value.Replace(pair.Key, pair.Value, StringComparison.Ordinal);
        return value;
    }

    private static IReadOnlyList<string> ParseCharPool(string value)
    {
        var result = new List<string>();
        foreach (var part in value.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0))
        {
            if (part.Length == 3 && part[1] == '-')
            {
                foreach (var ch in PythonPrintable)
                    if (ch >= part[0] && ch <= part[2] && !char.IsWhiteSpace(ch)) result.Add(ch.ToString());
            }
            else result.Add(part);
        }
        return result.Distinct(StringComparer.Ordinal).ToArray();
    }

    private static BigInteger EstimateConf(string source)
    {
        BigInteger total = 1;
        foreach (var segment in ParseConf(source))
            total *= PowerRange(segment.Pool.Count, segment.Min, segment.Max);
        return total;
    }

    private static IEnumerable<string> GenerateConf(string source) => Cartesian(ParseConf(source).Select(SegmentItems).ToArray(), 0, "");

    private static IEnumerable<string> SegmentItems(ConfSegment segment)
    {
        foreach (var item in Product(segment.Pool, segment.Min, segment.Max))
            yield return SocialDictPipeline.Encode(segment.Head + item + segment.Tail, segment.Encode);
    }

    private static IReadOnlyList<ConfSegment> ParseConf(string source)
    {
        var matches = ConfPattern.Matches(source ?? "");
        if (matches.Count == 0) throw new InvalidOperationException("模板未匹配，格式如 a[0-9,a-c]{1,2}<none>_");
        if (matches.Count > 10) throw new InvalidOperationException("模板最多支持 10 段表达式");
        var result = new List<ConfSegment>();
        foreach (Match match in matches)
        {
            var min = int.Parse(match.Groups["min"].Value, CultureInfo.InvariantCulture);
            var max = int.Parse(match.Groups["max"].Value, CultureInfo.InvariantCulture);
            if (min > max || max > 32) throw new InvalidOperationException("模板长度需满足 0 <= min <= max <= 32");
            var encode = match.Groups["encode"].Value.ToLowerInvariant();
            _ = SocialDictPipeline.Encode("", encode);
            var pool = ParseCharPool(match.Groups["chars"].Value);
            if (pool.Count == 0) throw new InvalidOperationException("模板字符集不能为空");
            result.Add(new ConfSegment(match.Groups["head"].Value, pool, min, max, encode, match.Groups["tail"].Value));
        }
        return result;
    }

    private static IEnumerable<string> Product(IReadOnlyList<string> pool, int min, int max)
    {
        for (var length = min; length <= max; length++)
            foreach (var item in ProductLength(pool, length, "")) yield return item;
    }

    private static IEnumerable<string> ProductLength(IReadOnlyList<string> pool, int length, string prefix)
    {
        if (length == 0) { yield return prefix; yield break; }
        foreach (var item in pool)
            foreach (var value in ProductLength(pool, length - 1, prefix + item)) yield return value;
    }

    private static IEnumerable<string> Cartesian(IReadOnlyList<IEnumerable<string>> segments, int index, string prefix)
    {
        if (index == segments.Count) { yield return prefix; yield break; }
        foreach (var item in segments[index])
            foreach (var value in Cartesian(segments, index + 1, prefix + item)) yield return value;
    }

    private static IEnumerable<string> Permutations(IReadOnlyList<string> values)
    {
        var used = new bool[values.Count];
        var current = new StringBuilder();
        foreach (var item in Permute(values, used, current)) yield return item;
    }

    private static IEnumerable<string> Permute(IReadOnlyList<string> values, bool[] used, StringBuilder current)
    {
        if (current.Length > 0 && used.All(value => value)) { yield return current.ToString(); yield break; }
        for (var i = 0; i < values.Count; i++)
        {
            if (used[i]) continue;
            used[i] = true;
            var length = current.Length;
            current.Append(values[i]);
            foreach (var item in Permute(values, used, current)) yield return item;
            current.Length = length;
            used[i] = false;
        }
    }

    private static IEnumerable<string> IdCard(string mode, string sex)
    {
        var suffixes = IdSuffixes(sex);
        if (mode == "pid4")
        {
            for (var sequence = 1; sequence < 100; sequence++)
            foreach (var suffix in suffixes) yield return sequence.ToString("00") + suffix;
        }
        else if (mode == "pid6")
        {
            for (var day = 1; day <= 31; day++)
            for (var sequence = 1; sequence < 100; sequence++)
            foreach (var suffix in suffixes) yield return day.ToString("00") + sequence.ToString("00") + suffix;
        }
        else
        {
            for (var month = 1; month <= 12; month++)
            for (var day = 1; day <= 31; day++)
            for (var sequence = 1; sequence < 100; sequence++)
            foreach (var suffix in suffixes) yield return month.ToString("00") + day.ToString("00") + sequence.ToString("00") + suffix;
        }
    }

    private static int SuffixCount(string sex) => sex == "all" ? 110 : 55;

    private static IReadOnlyList<string> IdSuffixes(string sex)
    {
        var digits = sex switch { "m" => "13579", "f" => "02468", _ => "0123456789" };
        return digits.SelectMany(digit => "0123456789X".Select(check => digit.ToString() + check)).ToArray();
    }

    private static IEnumerable<string> Birthdays(DateTime start, DateTime end)
    {
        for (var date = start.Date; date <= end.Date; date = date.AddDays(1))
            foreach (var item in DateShapes(date.ToString("yyyyMMdd", CultureInfo.InvariantCulture))) yield return item;
    }

    private static BigInteger PowerRange(int count, int min, int max)
    {
        BigInteger result = 0;
        for (var length = min; length <= max; length++) result += BigInteger.Pow(count, length);
        return result;
    }

    private static BigInteger Factorial(int count)
    {
        BigInteger result = 1;
        for (var i = 2; i <= count; i++) result *= i;
        return result;
    }

    private static string Capitalize(string value) => value.Length == 0 ? value :
        char.ToUpperInvariant(value[0]) + value[1..].ToLowerInvariant();
    private static string Reverse(string value) => new(value.Reverse().ToArray());

    private static string ReplaceFirst(string value, string old, string replacement, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var index = value.IndexOf(old, StringComparison.Ordinal);
            if (index < 0) break;
            value = value.Remove(index, old.Length).Insert(index, replacement);
        }
        return value;
    }

    private static string ReplaceLast(string value, string old, string replacement, int count)
    {
        for (var i = 0; i < count; i++)
        {
            var index = value.LastIndexOf(old, StringComparison.Ordinal);
            if (index < 0) break;
            value = value.Remove(index, old.Length).Insert(index, replacement);
        }
        return value;
    }

    private static SocialTricks LoadTricks()
    {
        var prefixes = new List<string>();
        var suffixes = new List<string>();
        var middles = new List<string>();
        foreach (var line in NativeResources.ReadLines("socialdict/sedb_tricks.conf"))
        {
            var parts = line.Split('=', 2);
            if (parts.Length != 2) continue;
            var target = parts[0].Trim() switch
            {
                "sedb_trick_prefix_strings" => prefixes,
                "sedb_trick_suffix_strings" => suffixes,
                "sedb_trick_middle_strings" => middles,
                _ => null,
            };
            target?.AddRange(parts[1].Split(','));
        }
        return new SocialTricks(prefixes, suffixes, middles);
    }

    private static IReadOnlyList<string> LoadWeakPasswords() =>
        NativeResources.ReadLines("socialdict/weakpass/ChineseWeakPass1000.txt")
            .Concat(NativeResources.ReadLines("socialdict/weakpass/UserCommonPass.txt"))
            .Distinct(StringComparer.Ordinal).ToArray();

    private sealed record ConfSegment(string Head, IReadOnlyList<string> Pool, int Min, int Max, string Encode, string Tail);
    private sealed record ExtendRule(int Level, string Kind, string First, string Second);
    private sealed record SocialTricks(List<string> Prefixes, List<string> Suffixes, List<string> Middles);
}

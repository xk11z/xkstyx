using System.Security.Cryptography;
using System.Text;

namespace PlutoxShell.Builtin.Native.Features.Generators;

/// <summary>
/// 纯 C# CLASS 写出器。AOT 数据与当前 Java 源码哈希逐一绑定，运行时在常量池中重写密码或
/// Agent 内嵌 CLASS，再写入当前源码及摘要属性；不会调用 Java，也不会返回无关的固定类。
/// </summary>
internal static class MsmapClassWriter
{
    internal const string PasswordPlaceholder = "__MSMAP_PASSWORD_9F17C4E2__";

    internal static byte[] Build(MsmapOptions options, string source, string? internalName = null,
        bool agent = false, byte[]? embeddedClass = null)
    {
        if (agent) return BuildAgent(options, source, internalName, embeddedClass);

        var expectedSource = MsmapTemplates.JavaSource(options);
        if (!string.Equals(source, expectedSource, StringComparison.Ordinal))
            throw new InvalidOperationException("CLASS 输入源码不是当前组合生成的源码");

        var template = MsmapCompiledTemplates.Get(options.Combination);
        var placeholderOptions = options with { Password = PasswordPlaceholder };
        var normalizedSource = MsmapTemplates.JavaSource(placeholderOptions);
        VerifySourceHash(normalizedSource, template.SourceSha256, "Java");

        var replacements = new[]
        {
            new Replacement(Ascii(PasswordPlaceholder), ModifiedUtf8(options.Password)),
            new Replacement(Ascii("/" + PasswordPlaceholder), ModifiedUtf8("/" + options.Password)),
        };
        return Rewrite(template.ClassBytes, source, replacements, 1);
    }

    private static byte[] BuildAgent(MsmapOptions options, string source, string? internalName, byte[]? embeddedClass)
    {
        if (options.Model != "javax" || internalName != "AgentFileless")
            throw new InvalidOperationException("Agent CLASS 仅适用于 JDK JavaX 模型");
        if (embeddedClass == null || embeddedClass.Length == 0)
            throw new InvalidOperationException("Agent CLASS 缺少当前 HttpServlet 字节码");

        var expectedSource = MsmapTemplates.AgentSource(options.InternalClassName, embeddedClass);
        if (!string.Equals(source, expectedSource, StringComparison.Ordinal))
            throw new InvalidOperationException("Agent 输入源码不是当前 CLASS 对应的引导源码");

        var template = MsmapCompiledTemplates.Get(options.Combination);
        if (template.AgentBytes == null || template.AgentSourceSha256 == null)
            throw new InvalidOperationException("当前组合缺少 Agent AOT 数据");
        var normalizedAgentSource = MsmapTemplates.AgentSource(options.InternalClassName, Array.Empty<byte>());
        VerifySourceHash(normalizedAgentSource, template.AgentSourceSha256, "Agent");

        var oldBody = Convert.ToBase64String(template.ClassBytes);
        var newBody = Convert.ToBase64String(embeddedClass);
        var replacements = new[] { new Replacement(Ascii(oldBody), Ascii(newBody)) };
        return Rewrite(template.AgentBytes, source, replacements, 1);
    }

    private static void VerifySourceHash(string source, byte[] expected, string kind)
    {
        var actual = SHA256.HashData(Encoding.UTF8.GetBytes(source));
        if (!actual.AsSpan().SequenceEqual(expected))
            throw new InvalidOperationException($"{kind} 模板已变化，但对应 AOT CLASS 尚未更新");
    }

    private static byte[] Rewrite(byte[] classBytes, string source, Replacement[] replacements, int expectedReplacements)
    {
        var reader = new JvmReader(classBytes);
        var writer = new JvmWriter();
        if (reader.U4() != 0xCAFEBABE) throw new InvalidOperationException("AOT CLASS 魔数无效");
        writer.U4(0xCAFEBABE);
        writer.U2(reader.U2());
        writer.U2(reader.U2());
        var constantPoolCount = reader.U2();
        if (constantPoolCount > ushort.MaxValue - 2) throw new InvalidOperationException("JVM 常量池无法追加源码属性");
        writer.U2(constantPoolCount + 2);
        var replacementCount = 0;

        for (var index = 1; index < constantPoolCount; index++)
        {
            var tag = reader.U1();
            writer.U1(tag);
            if (tag == 1)
            {
                var length = reader.U2();
                var value = reader.Bytes(length);
                foreach (var replacement in replacements)
                {
                    if (!value.AsSpan().SequenceEqual(replacement.OldValue)) continue;
                    if (replacement.NewValue.Length > ushort.MaxValue)
                        throw new InvalidOperationException("JVM UTF8 常量超过 65535 字节");
                    value = replacement.NewValue;
                    replacementCount++;
                    break;
                }
                writer.U2(value.Length);
                writer.Bytes(value);
                continue;
            }

            switch (tag)
            {
                case 3:
                case 4:
                    writer.Bytes(reader.Bytes(4));
                    break;
                case 5:
                case 6:
                    writer.Bytes(reader.Bytes(8));
                    index++;
                    break;
                case 7:
                case 8:
                case 16:
                case 19:
                case 20:
                    writer.Bytes(reader.Bytes(2));
                    break;
                case 9:
                case 10:
                case 11:
                case 12:
                case 17:
                case 18:
                    writer.Bytes(reader.Bytes(4));
                    break;
                case 15:
                    writer.Bytes(reader.Bytes(3));
                    break;
                default:
                    throw new InvalidOperationException($"未知 JVM 常量池标签：{tag}");
            }
        }
        if (replacementCount != expectedReplacements)
            throw new InvalidOperationException($"CLASS 动态常量重写数量异常：期望 {expectedReplacements}，实际 {replacementCount}");

        // 新常量只追加在池尾，原有字段、方法、StackMapTable 和引导方法引用保持不动。
        var sourceAttribute = constantPoolCount;
        var digestAttribute = constantPoolCount + 1;
        WriteUtf8(writer, "MsmapSource");
        WriteUtf8(writer, "MsmapSourceSHA256");

        var tailStart = reader.Position;
        var attributesPosition = FindClassAttributes(classBytes, tailStart);
        var tail = classBytes[tailStart..];
        var oldAttributeCount = ReadU2(tail, attributesPosition);
        WriteU2(tail, attributesPosition, checked(oldAttributeCount + 2));
        writer.Bytes(tail);

        var sourceBytes = Encoding.UTF8.GetBytes(source);
        writer.U2(sourceAttribute);
        writer.U4((uint)sourceBytes.Length);
        writer.Bytes(sourceBytes);
        var digest = SHA256.HashData(sourceBytes);
        writer.U2(digestAttribute);
        writer.U4((uint)digest.Length);
        writer.Bytes(digest);
        return writer.ToArray();
    }

    private static int FindClassAttributes(byte[] bytes, int position)
    {
        var reader = new JvmReader(bytes, position);
        reader.Skip(6); // access_flags、this_class、super_class
        var interfaces = reader.U2();
        reader.Skip(interfaces * 2);
        SkipMembers(reader);
        SkipMembers(reader);
        return reader.Position - position;
    }

    private static void SkipMembers(JvmReader reader)
    {
        var members = reader.U2();
        for (var i = 0; i < members; i++)
        {
            reader.Skip(6);
            var attributes = reader.U2();
            for (var j = 0; j < attributes; j++)
            {
                reader.Skip(2);
                var length = reader.U4();
                if (length > int.MaxValue) throw new InvalidOperationException("JVM 属性过长");
                reader.Skip((int)length);
            }
        }
    }

    private static void WriteUtf8(JvmWriter writer, string value)
    {
        var bytes = ModifiedUtf8(value);
        writer.U1(1);
        writer.U2(bytes.Length);
        writer.Bytes(bytes);
    }

    private static byte[] Ascii(string value) => Encoding.ASCII.GetBytes(value);

    private static int ReadU2(byte[] bytes, int position) => bytes[position] << 8 | bytes[position + 1];

    private static void WriteU2(byte[] bytes, int position, int value)
    {
        bytes[position] = (byte)(value >> 8);
        bytes[position + 1] = (byte)value;
    }

    private static byte[] ModifiedUtf8(string value)
    {
        using var stream = new MemoryStream();
        foreach (var ch in value)
        {
            if (ch is >= '\u0001' and <= '\u007f') stream.WriteByte((byte)ch);
            else if (ch <= '\u07ff')
            {
                stream.WriteByte((byte)(0xc0 | (ch >> 6) & 0x1f));
                stream.WriteByte((byte)(0x80 | ch & 0x3f));
            }
            else
            {
                stream.WriteByte((byte)(0xe0 | (ch >> 12) & 0x0f));
                stream.WriteByte((byte)(0x80 | (ch >> 6) & 0x3f));
                stream.WriteByte((byte)(0x80 | ch & 0x3f));
            }
        }
        return stream.ToArray();
    }

    private sealed record Replacement(byte[] OldValue, byte[] NewValue);

    private sealed class JvmReader
    {
        private readonly byte[] _bytes;
        internal int Position { get; private set; }
        internal JvmReader(byte[] bytes, int position = 0) { _bytes = bytes; Position = position; }
        internal int U1()
        {
            Ensure(1);
            return _bytes[Position++];
        }
        internal int U2() => U1() << 8 | U1();
        internal uint U4() => (uint)(U2() << 16 | U2());
        internal byte[] Bytes(int count)
        {
            Ensure(count);
            var result = _bytes[Position..(Position + count)];
            Position += count;
            return result;
        }
        internal void Skip(int count) => _ = Bytes(count);
        private void Ensure(int count)
        {
            if (count < 0 || Position + count > _bytes.Length)
                throw new InvalidOperationException("JVM CLASS 数据提前结束");
        }
    }

    private sealed class JvmWriter
    {
        private readonly MemoryStream _stream = new();
        internal JvmWriter U1(int value) { _stream.WriteByte((byte)value); return this; }
        internal JvmWriter U2(int value) { U1(value >> 8); return U1(value); }
        internal JvmWriter U4(uint value) { U2((int)(value >> 16)); return U2((int)value); }
        internal JvmWriter Bytes(byte[] bytes) { _stream.Write(bytes, 0, bytes.Length); return this; }
        internal byte[] ToArray() => _stream.ToArray();
    }
}

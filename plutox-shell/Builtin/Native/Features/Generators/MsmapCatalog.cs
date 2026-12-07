namespace PlutoxShell.Builtin.Native.Features.Generators;

/// <summary>MSMAP 的一次合法生成选择。</summary>
internal sealed record MsmapOptions(
    string Language,
    string Container,
    string Model,
    string Decoder,
    string Stub,
    string Password,
    string Format,
    bool AutoBuild)
{
    public string ClassName
    {
        get
        {
            if (Model.Equals("javax", StringComparison.OrdinalIgnoreCase)) return "HttpServlet";
            if (Container == "tomcat" && Model == "wsfilter") return "TomcatWsFilter";
            return char.ToUpperInvariant(Container[0]) + Container[1..] + char.ToUpperInvariant(Model[0]) + Model[1..];
        }
    }

    public string InternalClassName => Model.Equals("javax", StringComparison.OrdinalIgnoreCase)
        ? "javax/servlet/http/HttpServlet"
        : ClassName;

    public string Combination => $"{Language}/{Container}/{Model}/{Decoder}/{Stub}";
}

/// <summary>与 dependency.py 完全一致的 132 项依赖矩阵。</summary>
internal static class MsmapCatalog
{
    internal static readonly string[] Containers = ["tomcat", "resin", "weblogic", "spring", "jdk"];
    internal static readonly string[] Decoders = ["raw", "base64", "xor", "aes128", "rc4"];
    internal static readonly string[] Formats = ["java", "source", "class", "base64", "jsp", "jspx", "all"];

    internal static MsmapOptions Parse(NativeScanRequest request)
    {
        string Option(string name, string fallback = "")
        {
            var value = request.Option(name);
            if (string.IsNullOrWhiteSpace(value)) value = request.Option("mem-" + name);
            return string.IsNullOrWhiteSpace(value) ? fallback : value.Trim();
        }

        var language = Option("language", "java").ToLowerInvariant();
        var container = Option("container").ToLowerInvariant();
        var model = Option("model").ToLowerInvariant();
        var decoder = Option("decoder").ToLowerInvariant();
        var stub = Option("stub").ToLowerInvariant();
        var password = request.Option("password");
        if (password.Length == 0) password = request.Option("mem-password");
        var format = Option("format", "java").ToLowerInvariant();
        var autoBuild = request.Options.ContainsKey("auto-build") || request.Options.ContainsKey("autoBuild")
            ? request.OptionBool("auto-build", request.OptionBool("autoBuild"))
            : !format.Equals("java", StringComparison.OrdinalIgnoreCase) &&
              !format.Equals("source", StringComparison.OrdinalIgnoreCase);

        if (language != "java")
            throw new InvalidOperationException("mem-language 仅支持 java");
        if (!Containers.Contains(container))
            throw new InvalidOperationException("container 仅支持 tomcat、resin、weblogic、spring、jdk");
        if (!Decoders.Contains(decoder))
            throw new InvalidOperationException("decoder 仅支持 raw、base64、xor、aes128、rc4");
        if (string.IsNullOrEmpty(password))
            throw new InvalidOperationException("password 不能为空");
        if (!Formats.Contains(format))
            throw new InvalidOperationException("format 仅支持 java/source、class、base64、jsp、jspx、all");
        if (format is "jsp" or "jspx" && container == "spring" && model == "handler")
            throw new InvalidOperationException("Spring Handler 不支持直接生成 jsp/jspx，请使用 class、base64、all 或 SPEL");
        if (format != "java" && format != "source" && !autoBuild)
            throw new InvalidOperationException($"format={format} 需要 auto-build=true");
        if (!IsSupported(container, model, decoder, stub))
            throw new InvalidOperationException($"不支持的 MSMAP 组合：{container}/{model}/{decoder}/{stub}；请检查 dependency.py 依赖矩阵");

        return new MsmapOptions(language, container, model, decoder, stub, password, format, autoBuild);
    }

    internal static bool IsSupported(string container, string model, string decoder, string stub)
    {
        container = container.ToLowerInvariant();
        model = model.ToLowerInvariant();
        decoder = decoder.ToLowerInvariant();
        stub = stub.ToLowerInvariant();
        if (!Decoders.Contains(decoder)) return false;

        var models = container switch
        {
            "tomcat" => new[] { "valve", "listener", "wsfilter", "servlet" },
            "resin" => new[] { "listener" },
            "weblogic" => new[] { "listener" },
            "spring" => new[] { "interceptor", "handler" },
            "jdk" => new[] { "javax" },
            _ => [],
        };
        if (!models.Contains(model)) return false;

        if (container == "tomcat" && model == "wsfilter") return stub is "cmd" or "jspjs";
        if (container == "weblogic") return stub == "cmd";
        if (container == "spring" && model == "handler")
            return stub is "cmd" or "jspjs" || decoder == "aes128" && stub == "godzilla";
        if (container == "jdk" && model == "javax")
            return stub is "cmd" or "antsword" or "jspjs" || decoder == "aes128" && stub == "godzilla";

        if (stub is "cmd" or "antsword" or "jspjs") return true;
        if (decoder == "xor" && stub == "behinder") return true;
        return decoder == "aes128" && stub is "behinder" or "godzilla";
    }

    internal static IEnumerable<MsmapOptions> EnumerateCombinations()
    {
        foreach (var container in Containers)
        {
            var models = container switch
            {
                "tomcat" => new[] { "valve", "listener", "wsfilter", "servlet" },
                "resin" => new[] { "listener" },
                "weblogic" => new[] { "listener" },
                "spring" => new[] { "interceptor", "handler" },
                "jdk" => new[] { "javax" },
                _ => [],
            };
            foreach (var model in models)
            foreach (var decoder in Decoders)
            foreach (var stub in new[] { "cmd", "antsword", "jspjs", "behinder", "godzilla" })
            {
                if (IsSupported(container, model, decoder, stub))
                    yield return new MsmapOptions("java", container, model, decoder, stub, "msmap", "class", true);
            }
        }
    }
}

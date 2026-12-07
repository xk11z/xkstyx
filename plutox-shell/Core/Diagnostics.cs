using System.Text.Json.Nodes;

namespace PlutoxShell.Core;

/// <summary>资产体检与自动修复（对应 Python 版 diagnostics.py）。</summary>
public static class Diagnostics
{
    private static string NowRfc3339() => DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:sszzz");

    private static bool ConfigHasCategory(JsonObject config, string categoryId)
    {
        foreach (var node in config["categories"] as JsonArray ?? new JsonArray())
        {
            if (node is JsonObject category && (category["id"]?.ToString() ?? "") == categoryId)
            {
                return true;
            }
        }
        return false;
    }

    private static string DiagnosticPythonPath(JsonObject config)
    {
        var configured = Runtimes.PythonFromEnvironment(config["environment"] as JsonObject);
        if (configured.Length > 0)
        {
            return configured;
        }
        var found = Runtimes.FindOnPath("python.exe") ?? Runtimes.FindOnPath("python");
        return found ?? "";
    }

    private static string DiagnosticJavaPath(JsonObject config, string environmentId)
    {
        return Runtimes.JavaFromEnvironment(config["environment"] as JsonObject, environmentId);
    }

    public static JsonObject DiagnoseTools(JsonObject config, IReadOnlyCollection<string>? selectedIds = null)
    {
        HashSet<string>? selected = null;
        if (selectedIds is not null)
        {
            var wanted = selectedIds
                .Select(id => (id ?? "").Trim())
                .Where(id => id.Length > 0)
                .ToHashSet(StringComparer.Ordinal);
            // 空集合等价于不筛选（与 Python 版保持一致）
            selected = wanted.Count == 0 ? null : wanted;
        }

        var results = new JsonArray();
        int healthy = 0, warnings = 0, errors = 0, fixable = 0;
        var javaVersions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var javaErrors = new Dictionary<string, Exception?>(StringComparer.OrdinalIgnoreCase);
        var jarRequirements = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var jarErrors = new Dictionary<string, Exception?>(StringComparer.OrdinalIgnoreCase);

        foreach (var node in config["items"] as JsonArray ?? new JsonArray())
        {
            if (node is not JsonObject item)
            {
                continue;
            }
            if (selected is not null && !selected.Contains(item["id"]?.ToString() ?? ""))
            {
                continue;
            }
            var result = DiagnoseTool(item, config, javaVersions, javaErrors, jarRequirements, jarErrors);
            var categoryId = item["categoryId"]?.ToString() ?? "";
            if (result["status"]!.ToString() == "HEALTHY" && categoryId.Length > 0 &&
                !ConfigHasCategory(config, categoryId))
            {
                result["status"] = "WARNING";
                result["code"] = "MISSING_CATEGORY";
                result["summary"] = "所属分类不存在";
            }
            var canFix = CanAutoFix(item, result, config);
            result["autoFixable"] = canFix;
            if (canFix)
            {
                fixable++;
            }
            switch (result["status"]!.ToString())
            {
                case "ERROR":
                    errors++;
                    break;
                case "WARNING":
                    warnings++;
                    break;
                default:
                    healthy++;
                    break;
            }
            results.Add(result);
        }

        return new JsonObject
        {
            ["checkedAt"] = NowRfc3339(),
            ["total"] = results.Count,
            ["healthy"] = healthy,
            ["warnings"] = warnings,
            ["errors"] = errors,
            ["fixable"] = fixable,
            ["results"] = results,
        };
    }

    private static JsonObject DiagnoseTool(
        JsonObject item,
        JsonObject config,
        Dictionary<string, int> javaVersions,
        Dictionary<string, Exception?> javaErrors,
        Dictionary<string, int> jarRequirements,
        Dictionary<string, Exception?> jarErrors)
    {
        var itemId = item["id"]?.ToString() ?? "";
        var name = item["name"]?.ToString() ?? "";
        var kind = item["type"]?.ToString() ?? "";
        var raw = item["command"]?.ToString() ?? "";
        string target;
        if (kind == "command")
        {
            target = PortablePaths.ResolveText(raw).Trim();
        }
        else if (kind != "url")
        {
            target = PortablePaths.ResolvePath(raw);
        }
        else
        {
            target = raw.Trim();
        }

        var result = new JsonObject
        {
            ["itemId"] = itemId,
            ["name"] = name,
            ["type"] = kind,
            ["path"] = target,
            ["status"] = "HEALTHY",
            ["summary"] = "配置正常",
            ["detail"] = "",
        };

        JsonObject Fail(string code, string summary, Exception? error = null)
        {
            result["status"] = "ERROR";
            result["code"] = code;
            result["summary"] = summary;
            if (error is not null)
            {
                result["detail"] = error.Message;
            }
            return result;
        }

        JsonObject Warn(string code, string summary, string detail = "")
        {
            result["status"] = "WARNING";
            result["code"] = code;
            result["summary"] = summary;
            result["detail"] = detail;
            return result;
        }

        if (target.Length == 0)
        {
            return Fail("EMPTY_TARGET", "目标为空");
        }

        if (kind == "url")
        {
            var candidate = target.Contains("://", StringComparison.Ordinal) ? target : "https://" + target;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) ||
                (uri.Scheme != "http" && uri.Scheme != "https") ||
                string.IsNullOrEmpty(uri.Host))
            {
                return Fail("INVALID_URL", "URL 格式无效");
            }
        }
        else if (kind == "command")
        {
            if (target.Length > (16 << 10))
            {
                return Warn("LONG_COMMAND", "命令内容过长", "建议拆分为独立脚本后再添加");
            }
        }
        else if (kind == "folder")
        {
            if (!Directory.Exists(target) && !File.Exists(target))
            {
                return Fail("MISSING_TARGET", "文件夹不存在");
            }
            if (!Directory.Exists(target))
            {
                return Fail("TYPE_MISMATCH", "目标不是文件夹");
            }
        }
        else if (kind is "file" or "application" or "python" or "java")
        {
            if (!Directory.Exists(target) && !File.Exists(target))
            {
                return Fail("MISSING_TARGET", "目标文件不存在");
            }
            if (Directory.Exists(target))
            {
                return Fail("TYPE_MISMATCH", "目标指向文件夹");
            }
            var extension = Path.GetExtension(target).ToLowerInvariant();
            if (kind == "application" && extension is ".py" or ".jar")
            {
                return Warn("TYPE_MISMATCH", "武器类型与文件不匹配", $"{extension} 文件应使用对应的武器类型");
            }
            if (kind == "python")
            {
                if (extension != ".py")
                {
                    return Fail("TYPE_MISMATCH", "Python 武器必须是 .py 文件");
                }
                var pythonPath = DiagnosticPythonPath(config);
                if (pythonPath.Length == 0)
                {
                    return Fail("PYTHON_UNAVAILABLE", "Python 解释器不可用");
                }
                result["detail"] = "解释器：" + pythonPath;
            }
            if (kind == "java")
            {
                if (extension != ".jar")
                {
                    return Fail("TYPE_MISMATCH", "Java 武器必须是 .jar 文件");
                }
                var javaPath = DiagnosticJavaPath(config, item["javaEnvironmentId"]?.ToString() ?? "");
                if (javaPath.Length == 0)
                {
                    return Fail("JAVA_UNAVAILABLE", "Java 环境不可用");
                }
                if (!javaVersions.ContainsKey(javaPath))
                {
                    try
                    {
                        javaVersions[javaPath] = Runtimes.DetectJavaMajor(javaPath).Major;
                        javaErrors[javaPath] = null;
                    }
                    catch (Exception error)
                    {
                        javaVersions[javaPath] = 0;
                        javaErrors[javaPath] = error;
                    }
                }
                if (javaErrors.GetValueOrDefault(javaPath) is not null)
                {
                    return Fail("JAVA_UNAVAILABLE", "Java 环境检测失败", javaErrors[javaPath]);
                }
                if (!jarRequirements.ContainsKey(target))
                {
                    try
                    {
                        jarRequirements[target] = Runtimes.RequiredJavaMajor(target);
                        jarErrors[target] = null;
                    }
                    catch (Exception error)
                    {
                        jarRequirements[target] = 0;
                        jarErrors[target] = error;
                    }
                }
                if (jarErrors.GetValueOrDefault(target) is not null)
                {
                    return Fail("INVALID_JAR", "JAR 兼容性检测失败", jarErrors[target]);
                }
                var required = jarRequirements[target];
                var current = javaVersions[javaPath];
                if (required > current)
                {
                    return Fail("JAVA_INCOMPATIBLE", $"需要 Java {required}+，当前为 Java {current}");
                }
                result["detail"] = $"Java {current} · JAR 最低要求 Java {required}";
            }
        }
        else
        {
            return Warn("UNKNOWN_TYPE", "未知武器类型", kind);
        }

        var arguments = item["launchParams"]?.ToString() ?? "";
        if (arguments.Length > 0)
        {
            try
            {
                CommandRunner.SplitCommandLine(arguments);
            }
            catch (Exception error)
            {
                return Fail("INVALID_ARGUMENTS", "启动参数无效", error);
            }
        }
        if (kind == "java")
        {
            arguments = item["javaProgramParams"]?.ToString() ?? "";
            if (arguments.Length > 0)
            {
                try
                {
                    CommandRunner.SplitCommandLine(arguments);
                }
                catch (Exception error)
                {
                    return Fail("INVALID_ARGUMENTS", "Java 程序参数无效", error);
                }
            }
        }
        return result;
    }

    private static bool CanAutoFix(JsonObject item, JsonObject result, JsonObject config)
    {
        var target = item["command"]?.ToString() ?? "";
        var trimmed = target.Trim();
        if (trimmed != trimmed.Trim('"'))
        {
            return true;
        }
        var categoryId = item["categoryId"]?.ToString() ?? "";
        if (categoryId.Length > 0)
        {
            var categories = config["categories"] as JsonArray ?? new JsonArray();
            var valid = categories.OfType<JsonObject>()
                .Any(category => (category["id"]?.ToString() ?? "") == categoryId);
            if (!valid && categories.Count > 0)
            {
                return true;
            }
        }
        var code = result["code"]?.ToString() ?? "";
        return code is "TYPE_MISMATCH" or "PYTHON_UNAVAILABLE" or "JAVA_UNAVAILABLE"
            or "JAVA_INCOMPATIBLE" or "UNKNOWN_TYPE" or "MISSING_CATEGORY";
    }

    // ----- 自动修复 -----------------------------------------------------
    private static string ValidFallbackCategory(JsonObject config)
    {
        var categories = (config["categories"] as JsonArray ?? new JsonArray()).OfType<JsonObject>().ToList();
        var valid = categories
            .Select(category => category["id"]?.ToString() ?? "")
            .Where(id => id.Length > 0)
            .ToHashSet(StringComparer.Ordinal);
        var preferred = config["defaultCategoryId"]?.ToString() ?? "";
        if (valid.Contains(preferred))
        {
            return preferred;
        }
        return categories.Count == 0 ? "" : categories[0]["id"]?.ToString() ?? "";
    }

    private static string InferredToolType(string current, string target, bool isDirectory)
    {
        if (isDirectory)
        {
            return "folder";
        }
        var extension = Path.GetExtension(target).ToLowerInvariant();
        if (extension == ".py")
        {
            return "python";
        }
        if (extension == ".jar")
        {
            return "java";
        }
        if (extension == ".exe" && current is "file" or "application" or "python" or "java")
        {
            return "application";
        }
        if (current == "folder")
        {
            return "file";
        }
        return current;
    }

    private static void CleanupTypeSpecificFields(JsonObject item, string kind)
    {
        if (kind != "java")
        {
            item.Remove("javaEnvironmentId");
            item.Remove("javaProgramParams");
        }
        if (kind is not ("command" or "python" or "java" or "application"))
        {
            item.Remove("runInTerminal");
        }
    }

    private static List<(string Id, string Path, int Major)> DetectConfiguredJavaRuntimes(JsonObject config)
    {
        var environment = config["environment"] as JsonObject;
        var result = new List<(string Id, string Path, int Major)>();
        foreach (var node in environment?["javaEnvironments"] as JsonArray ?? new JsonArray())
        {
            if (node is not JsonObject entry)
            {
                continue;
            }
            var identifier = entry["id"]?.ToString() ?? "";
            var javaPath = Runtimes.JavaExecutable(entry["path"]?.ToString() ?? "");
            if (identifier.Length == 0 || javaPath.Length == 0)
            {
                continue;
            }
            try
            {
                var (major, _) = Runtimes.DetectJavaMajor(javaPath);
                result.Add((identifier, javaPath, major));
            }
            catch (Exception)
            {
                // 检测失败的运行时直接跳过
            }
        }
        result.Sort((left, right) => left.Major.CompareTo(right.Major));
        return result;
    }

    /// <summary>就地修复配置，返回修复报告；是否保存由调用方决定。</summary>
    public static JsonObject AutoFixTools(JsonObject config)
    {
        var categories = (config["categories"] as JsonArray ?? new JsonArray()).OfType<JsonObject>().ToList();
        var validCategories = categories
            .Where(category => (category["id"]?.ToString() ?? "").Length > 0)
            .ToDictionary(
                category => category["id"]!.ToString(),
                category => category["name"]?.ToString() ?? "",
                StringComparer.Ordinal);
        var fallbackCategory = ValidFallbackCategory(config);
        var javaRuntimes = DetectConfiguredJavaRuntimes(config);
        var pythonReplacement = Runtimes.ValidatedSystemPython();
        var pythonUpdated = false;
        var messages = new JsonArray();
        var fixedItems = 0;
        var changes = 0;

        foreach (var node in config["items"] as JsonArray ?? new JsonArray())
        {
            if (node is not JsonObject item)
            {
                continue;
            }
            var name = item["name"]?.ToString() ?? "";
            var kind = item["type"]?.ToString() ?? "";
            var rawTarget = (item["command"]?.ToString() ?? "").Trim();
            var reasons = new List<string>();

            var cleanTarget = rawTarget.Trim().Trim('"').Trim();
            if (rawTarget != cleanTarget)
            {
                item["command"] = cleanTarget;
                reasons.Add("清理路径引号");
            }
            // URL 与命令文本不是文件系统路径，只解析便携变量，避免 Path.GetFullPath 误判
            var resolvedTarget = kind is "url" or "command"
                ? PortablePaths.ResolveText(cleanTarget).Trim()
                : PortablePaths.ResolvePath(cleanTarget);

            if (name.Trim().Length == 0 && cleanTarget.Length > 0)
            {
                var fileName = Path.GetFileName(resolvedTarget);
                item["name"] = fileName.Length > 0 ? fileName : cleanTarget;
                name = item["name"]!.ToString();
                reasons.Add("补全武器名称");
            }

            var categoryId = item["categoryId"]?.ToString() ?? "";
            if (categoryId.Length > 0 && !validCategories.ContainsKey(categoryId) &&
                fallbackCategory.Length > 0)
            {
                item["categoryId"] = fallbackCategory;
                item["categoryName"] = validCategories.GetValueOrDefault(fallbackCategory, "");
                reasons.Add("修复失效分类");
            }

            if (kind == "url" && cleanTarget.Length > 0 && !cleanTarget.Contains("://", StringComparison.Ordinal))
            {
                var candidate = "https://" + cleanTarget;
                if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
                {
                    item["command"] = candidate;
                    cleanTarget = candidate;
                    reasons.Add("补全 HTTPS 协议");
                }
            }

            var exists = Directory.Exists(resolvedTarget) || File.Exists(resolvedTarget);
            if (exists)
            {
                var corrected = InferredToolType(kind, resolvedTarget, Directory.Exists(resolvedTarget));
                if (corrected != kind)
                {
                    item["type"] = corrected;
                    kind = corrected;
                    CleanupTypeSpecificFields(item, kind);
                    reasons.Add("修正武器类型");
                }
            }

            if (kind == "python" && DiagnosticPythonPath(config).Length == 0 &&
                pythonReplacement.Length > 0 && !pythonUpdated)
            {
                var environment = config["environment"] as JsonObject ?? new JsonObject();
                environment["python"] = pythonReplacement;
                config["environment"] = environment;
                pythonUpdated = true;
                reasons.Add("切换到可用 Python");
            }

            if (kind == "java" && Path.GetExtension(resolvedTarget).Equals(".jar", StringComparison.OrdinalIgnoreCase))
            {
                var required = 0;
                try
                {
                    required = Runtimes.RequiredJavaMajor(resolvedTarget);
                }
                catch (Exception)
                {
                    required = 0;
                }
                if (required > 0)
                {
                    var currentId = item["javaEnvironmentId"]?.ToString();
                    if (string.IsNullOrWhiteSpace(currentId))
                    {
                        currentId = (config["environment"] as JsonObject)?["defaultJavaEnvironmentId"]?.ToString() ?? "";
                    }
                    var compatible = javaRuntimes.Any(runtime => runtime.Id == currentId && runtime.Major >= required);
                    if (!compatible)
                    {
                        var replacement = javaRuntimes.FirstOrDefault(runtime => runtime.Major >= required);
                        if (replacement.Id is not null)
                        {
                            item["javaEnvironmentId"] = replacement.Id;
                            reasons.Add($"匹配 Java {replacement.Major} 环境");
                        }
                    }
                }
            }

            if (reasons.Count > 0)
            {
                fixedItems++;
                changes += reasons.Count;
                messages.Add($"{name}：{string.Join("、", reasons)}");
            }
        }

        var remaining = DiagnoseTools(config);
        return new JsonObject
        {
            ["fixedItems"] = fixedItems,
            ["changes"] = changes,
            ["remainingErrors"] = remaining["errors"]?.DeepClone() ?? 0,
            ["remainingWarnings"] = remaining["warnings"]?.DeepClone() ?? 0,
            ["messages"] = messages,
        };
    }
}

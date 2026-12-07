using System.Text.Json.Nodes;
using PlutoxShell.Builtin.Native;

namespace PlutoxShell.Core;

/// <summary>MCP 服务接入与批量维护接口（对应 Python 版 app.py 的 MCP 相关方法）。</summary>
public sealed partial class Api
{
    private static readonly Dictionary<string, (string Type, bool Terminal)> ToolSuffixes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            [".exe"] = ("application", false),
            [".py"] = ("python", false),
            [".pyw"] = ("python", false),
            [".jar"] = ("java", false),
            [".bat"] = ("command", true),
            [".cmd"] = ("command", true),
            [".ps1"] = ("command", true),
            [".sh"] = ("command", true),
        };

    private McpServer? _mcp;

    private McpServer Mcp =>
        _mcp ??= new McpServer(ConfigSnapshot, RunToolFromMcp, McpAdmin, _store.Logf);

    private JsonObject ConfigSnapshot()
    {
        lock (_lock)
        {
            return _config.DeepClone().AsObject();
        }
    }

    private JsonObject McpSettings()
    {
        var settings = _config["settings"] as JsonObject;
        return settings?["mcp"] as JsonObject ?? new JsonObject();
    }

    private void BootstrapMcp()
    {
        var settings = McpSettings();
        if (!ToBool(settings["enabled"]))
        {
            return;
        }
        try
        {
            Mcp.Start(ToInt(settings["port"], McpServer.DefaultPort));
        }
        catch (Exception error)
        {
            _store.Logf("WARN", $"MCP 服务自动启动失败：{error.Message}");
        }
    }

    public void Shutdown()
    {
        _nativeJobs?.Dispose();
        try
        {
            _mcp?.Stop();
        }
        catch (Exception)
        {
            // 退出阶段忽略
        }
    }

    private JsonObject McpStatus()
    {
        var status = Mcp.Status();
        status["enabled"] = ToBool(McpSettings()["enabled"]);
        return status;
    }

    private JsonNode SetMcpEnabled(bool enabled)
    {
        var port = ToInt(McpSettings()["port"], McpServer.DefaultPort);
        if (enabled)
        {
            Mcp.Start(port);
        }
        else
        {
            Mcp.Stop();
        }
        lock (_lock)
        {
            if (_config["settings"] is JsonObject settings)
            {
                var mcp = settings["mcp"] as JsonObject ?? new JsonObject();
                mcp["enabled"] = enabled;
                mcp["port"] = port;
                settings["mcp"] = mcp;
                _store.Save(_config);
            }
        }
        return McpStatus();
    }

    // ----- 运行审计 -----------------------------------------------------
    private void LogRunEvent(string itemName, string itemType, string status, string detail)
    {
        itemName = (itemName ?? "").Trim();
        if (itemName.Length == 0)
        {
            itemName = "未命名武器";
        }
        itemType = (itemType ?? "").Trim().ToLowerInvariant();
        if (itemType.Length == 0)
        {
            itemType = "unknown";
        }
        status = (status ?? "").Trim().ToUpperInvariant();
        detail = (detail ?? "").Trim();
        var level = status switch
        {
            "ERROR" or "FAILED" => "ERROR",
            "WARN" or "WARNING" or "CANCELLED" => "WARN",
            _ => "INFO",
        };
        if (status.Length == 0)
        {
            status = "INFO";
        }
        _store.LogRunEvent(level, itemName, itemType, status, detail);
    }

    // ----- MCP 运行武器 -------------------------------------------------
    private JsonObject RunToolFromMcp(JsonObject item, JsonObject arguments)
    {
        var kind = (item["type"]?.ToString() ?? "").Trim().ToLowerInvariant();
        var name = (item["name"]?.ToString() ?? "").Trim();
        if (name.Length == 0)
        {
            name = "未命名武器";
        }
        var overrides = (arguments["arguments"]?.ToString() ?? "").Trim();
        _store.Logf("INFO", $"MCP 请求运行武器，名称=\"{name}\"，类型=\"{kind}\"");
        var message = DispatchToolRun(item, kind, overrides);
        var status = kind is "application" or "python" or "java" ? "LAUNCHED" : "SUCCESS";
        LogRunEvent(name, kind, status, message);
        return new JsonObject
        {
            ["ok"] = true,
            ["name"] = name,
            ["type"] = kind,
            ["message"] = message,
        };
    }

    private string DispatchToolRun(JsonObject item, string kind, string overrides)
    {
        var raw = (item["command"]?.ToString() ?? "").Trim();
        var target = raw.Trim('"');
        var name = item["name"]?.ToString() ?? "";
        switch (kind)
        {
            case "url":
                if (raw.Length == 0)
                {
                    throw new InvalidOperationException("URL 不能为空");
                }
                var url = raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                          raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    ? raw
                    : "https://" + raw;
                CommandRunner.OpenUrl(url);
                return $"已在浏览器打开 {url}";

            case "file":
            case "folder":
                var opened = ResolvePortablePath(raw);
                if (opened.Length == 0)
                {
                    throw new InvalidOperationException("路径不能为空");
                }
                if (!File.Exists(opened) && !Directory.Exists(opened))
                {
                    throw new InvalidOperationException($"路径不存在：{opened}");
                }
                CommandRunner.OpenPath(opened);
                return $"已打开：{opened}";

            case "command":
                {
                    var lines = raw.Split('\n')
                        .Select(line => line.Trim())
                        .Where(line => line.Length > 0)
                        .ToList();
                    if (overrides.Length > 0)
                    {
                        lines.Add(overrides);
                    }
                    var command = string.Join(" & ", lines);
                    if (command.Length == 0)
                    {
                        throw new InvalidOperationException("命令不能为空");
                    }
                    if (ToBool(item["runInTerminal"]))
                    {
                        return ExecuteInTerminal(command, "", "");
                    }
                    _ = Task.Run(() =>
                    {
                        try
                        {
                            ExecuteCommand(command, "");
                        }
                        catch (Exception error)
                        {
                            LogRunEvent(name, "command", "ERROR", $"执行失败：{error.Message}");
                        }
                    });
                    return "命令已在后台开始执行";
                }

            case "python":
                {
                    var result = ExecutePythonTool(new JsonObject
                    {
                        ["name"] = name,
                        ["targetPath"] = target,
                        ["programArgs"] = overrides.Length > 0
                            ? overrides
                            : item["launchParams"]?.ToString() ?? "",
                        ["workingDirectory"] = Path.GetDirectoryName(target) ?? "",
                        ["runInTerminal"] = ToBool(item["runInTerminal"]),
                    });
                    return result["message"]?.ToString() ?? "已启动";
                }

            case "java":
                {
                    var result = ExecuteJavaTool(new JsonObject
                    {
                        ["name"] = name,
                        ["targetPath"] = target,
                        ["runtimeArgs"] = item["launchParams"]?.ToString() ?? "",
                        ["programArgs"] = item["javaProgramParams"]?.ToString() ?? "",
                        ["workingDirectory"] = Path.GetDirectoryName(target) ?? "",
                        ["javaEnvironmentId"] = item["javaEnvironmentId"]?.ToString() ?? "",
                        ["runInTerminal"] = ToBool(item["runInTerminal"]),
                    });
                    return result["message"]?.ToString() ?? "已启动";
                }

            case "application":
                {
                    var result = StartApplicationTool(new JsonObject
                    {
                        ["name"] = name,
                        ["executable"] = target,
                        ["arguments"] = overrides.Length > 0
                            ? overrides
                            : item["launchParams"]?.ToString() ?? "",
                        ["workingDirectory"] = Path.GetDirectoryName(target) ?? "",
                        ["runInTerminal"] = ToBool(item["runInTerminal"]),
                    });
                    return result["message"]?.ToString() ?? "已启动";
                }
        }
        throw new InvalidOperationException($"暂不支持通过 MCP 运行类型：{(kind.Length == 0 ? "未知" : kind)}");
    }

    // ----- MCP 批量维护 -------------------------------------------------
    internal JsonObject McpAdmin(string action, JsonObject arguments) => action switch
    {
        "scan_folder" => McpScanFolder(arguments),
        "import_folder" => McpImportFolder(arguments),
        "add_tools" => McpAddTools(arguments),
        "update_tools" => McpUpdateTools(arguments),
        "delete_tools" => McpDeleteTools(arguments),
        "create_category" => McpCreateCategory(arguments),
        "update_category" => McpUpdateCategory(arguments),
        "delete_category" => McpDeleteCategory(arguments),
        "list_knowledge_categories" => McpListKnowledgeCategories(arguments),
        "create_knowledge_category" => McpCreateKnowledgeCategory(arguments),
        "update_knowledge_category" => McpUpdateKnowledgeCategory(arguments),
        "delete_knowledge_category" => McpDeleteKnowledgeCategory(arguments),
        "list_knowledge" => McpListKnowledge(arguments),
        "get_knowledge" => McpGetKnowledge(arguments),
        "create_knowledge" => McpCreateKnowledge(arguments),
        "update_knowledge" => McpUpdateKnowledge(arguments),
        "delete_knowledge" => McpDeleteKnowledge(arguments),
        "list_native_features" => McpListNativeFeatures(arguments),
        "run_native_feature" => McpRunNativeFeature(arguments),
        "get_native_job" => McpGetNativeJob(arguments),
        "cancel_native_job" => McpCancelNativeJob(arguments),
        _ => throw new InvalidOperationException($"未知操作：{action}"),
    };

    // ----- MCP 内置原生功能 -------------------------------------------------
    private JsonObject McpListNativeFeatures(JsonObject arguments)
    {
        var query = (arguments["query"]?.ToString() ?? "").Trim();
        var catalog = NativeFeatureCatalog.Describe(NativeJobs.NativeFeatures);
        if (query.Length == 0)
        {
            return new JsonObject { ["total"] = catalog.Count, ["features"] = catalog };
        }

        var filtered = new JsonArray();
        foreach (var node in catalog)
        {
            if (node is not JsonObject feature) continue;
            var haystack = string.Join(" ",
                feature["id"]?.ToString() ?? "",
                feature["name"]?.ToString() ?? "",
                feature["group"]?.ToString() ?? "",
                feature["description"]?.ToString() ?? "");
            if (haystack.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                filtered.Add(feature.DeepClone());
            }
        }
        return new JsonObject { ["total"] = filtered.Count, ["features"] = filtered };
    }

    private JsonObject McpRunNativeFeature(JsonObject arguments)
    {
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        if (id.Length == 0) throw new InvalidOperationException("请提供内置功能 id");

        var options = new JsonObject();
        if (arguments["options"] is JsonObject provided)
        {
            foreach (var pair in provided) options[pair.Key] = pair.Value?.DeepClone();
        }
        if (arguments["confirm"] is not null) options["confirm"] = ToBool(arguments["confirm"]);
        if (arguments["save"] is not null) options["save"] = ToBool(arguments["save"]);
        if (arguments["proxy"] is not null) options["proxy"] = arguments["proxy"]!.ToString();

        var request = new JsonObject
        {
            ["feature"] = id,
            ["target"] = (arguments["target"]?.ToString() ?? "").Trim(),
            ["options"] = options,
            ["debug"] = arguments["debug"] is not null && ToBool(arguments["debug"]),
        };

        var started = NativeJobs.Start(NativeScanRequest.FromJson(request));
        var wait = arguments["wait"] is null || ToBool(arguments["wait"]);
        if (!wait) return started;

        var jobId = started["jobId"]?.ToString() ?? "";
        var timeout = 240;
        if (arguments["timeoutSeconds"] is JsonValue timeoutNode &&
            timeoutNode.TryGetValue<int>(out var seconds))
        {
            timeout = Math.Clamp(seconds, 5, 600);
        }

        var deadline = DateTime.UtcNow.AddSeconds(timeout);
        while (DateTime.UtcNow < deadline)
        {
            var snapshot = NativeJobs.Get(jobId);
            var status = snapshot["status"]?.ToString() ?? "";
            if (status is "completed" or "failed" or "cancelled") return snapshot;
            Thread.Sleep(250);
        }

        var last = NativeJobs.Get(jobId);
        last["waitTimedOut"] = true;
        last["hint"] = "作业仍在运行，可用 get_native_job 继续查询，或 cancel_native_job 取消";
        return last;
    }

    private JsonObject McpGetNativeJob(JsonObject arguments)
    {
        var jobId = (arguments["jobId"]?.ToString() ?? "").Trim();
        if (jobId.Length == 0) throw new InvalidOperationException("请提供 jobId");
        return NativeJobs.Get(jobId);
    }

    private JsonObject McpCancelNativeJob(JsonObject arguments)
    {
        var jobId = (arguments["jobId"]?.ToString() ?? "").Trim();
        if (jobId.Length == 0) throw new InvalidOperationException("请提供 jobId");
        return NativeJobs.Cancel(jobId);
    }

    private JsonObject McpScanFolder(JsonObject arguments)
    {
        var rawPath = (arguments["path"]?.ToString() ?? "").Trim().Trim('"');
        if (rawPath.Length == 0)
        {
            throw new InvalidOperationException("请提供文件夹路径");
        }
        var folder = ResolvePortablePath(rawPath);
        if (!Directory.Exists(folder))
        {
            throw new InvalidOperationException($"文件夹不存在：{folder}");
        }
        var recursiveNode = arguments["recursive"];
        var recursive = recursiveNode is null || ToBool(recursiveNode);
        var wanted = (arguments["types"] as JsonArray ?? new JsonArray())
            .Select(node => (node?.ToString() ?? "").Trim().TrimStart('.').ToLowerInvariant())
            .Where(item => item.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (wanted.Count == 0)
        {
            wanted = ToolSuffixes.Keys.Select(suffix => suffix.TrimStart('.')).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        const int limit = 5000;
        var tools = new JsonArray();
        var pending = new Queue<(string Folder, int Depth)>();
        pending.Enqueue((folder, 0));
        while (pending.Count > 0 && tools.Count < limit)
        {
            var (current, depth) = pending.Dequeue();
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(current).OrderBy(path => path, StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                continue;
            }
            foreach (var file in files)
            {
                var suffix = Path.GetExtension(file).ToLowerInvariant();
                if (!ToolSuffixes.TryGetValue(suffix, out var meta) ||
                    !wanted.Contains(suffix.TrimStart('.')))
                {
                    continue;
                }
                long size = 0;
                try
                {
                    size = new FileInfo(file).Length;
                }
                catch (Exception)
                {
                    // 忽略无法读取大小的文件
                }
                tools.Add(new JsonObject
                {
                    ["name"] = Path.GetFileNameWithoutExtension(file),
                    ["type"] = meta.Type,
                    ["command"] = file,
                    ["runInTerminal"] = meta.Terminal,
                    ["size"] = size,
                    ["relativePath"] = Path.GetRelativePath(folder, file),
                });
                if (tools.Count >= limit)
                {
                    break;
                }
            }
            if (!recursive || depth >= 4)
            {
                continue;
            }
            IEnumerable<string> directories;
            try
            {
                directories = Directory.EnumerateDirectories(current)
                    .Where(path =>
                    {
                        var name = Path.GetFileName(path);
                        if (name.StartsWith('.') || name.StartsWith('$'))
                        {
                            return false;
                        }
                        return name.ToLowerInvariant() is not ("node_modules" or "__pycache__" or "venv" or ".git");
                    })
                    .OrderBy(path => path, StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                continue;
            }
            foreach (var directory in directories)
            {
                pending.Enqueue((directory, depth + 1));
            }
        }
        return new JsonObject
        {
            ["ok"] = true,
            ["path"] = folder,
            ["total"] = tools.Count,
            ["tools"] = tools,
        };
    }

    private JsonObject McpImportFolder(JsonObject arguments)
    {
        var scan = McpScanFolder(arguments);
        var folder = scan["path"]?.ToString() ?? "";
        var category = (arguments["category"]?.ToString() ?? "").Trim();
        if (category.Length == 0)
        {
            category = Path.GetFileName(folder.TrimEnd('\\', '/'));
            if (category.Length == 0)
            {
                category = "导入武器";
            }
        }
        if (ToBool(arguments["dry_run"]))
        {
            return new JsonObject
            {
                ["ok"] = true,
                ["dryRun"] = true,
                ["folder"] = folder,
                ["category"] = category,
                ["total"] = scan["total"]?.DeepClone(),
                ["tools"] = scan["tools"]?.DeepClone(),
            };
        }
        var result = McpAddTools(new JsonObject
        {
            ["tools"] = scan["tools"]?.DeepClone(),
            ["category"] = category,
        });
        result["dryRun"] = false;
        result["folder"] = folder;
        result["category"] = category;
        return result;
    }

    private JsonObject McpAddTools(JsonObject arguments)
    {
        var rawTools = arguments["tools"] as JsonArray;
        if (rawTools is null || rawTools.Count == 0)
        {
            throw new InvalidOperationException("tools 不能为空");
        }
        var defaultCategory = (arguments["category"]?.ToString() ?? "").Trim();
        var added = new JsonArray();
        var skipped = new JsonArray();
        lock (_lock)
        {
            var items = _config["items"] as JsonArray;
            if (items is null)
            {
                items = new JsonArray();
                _config["items"] = items;
            }
            var existing = items
                .OfType<JsonObject>()
                .Select(item => (item["command"]?.ToString() ?? "").Trim().ToLowerInvariant())
                .Where(command => command.Length > 0)
                .ToHashSet(StringComparer.Ordinal);
            foreach (var node in rawTools)
            {
                if (node is not JsonObject raw)
                {
                    continue;
                }
                var name = (raw["name"]?.ToString() ?? "").Trim();
                var command = (raw["command"]?.ToString() ?? "").Trim();
                if (name.Length == 0 || command.Length == 0)
                {
                    skipped.Add(new JsonObject { ["name"] = name, ["reason"] = "缺少 name 或 command" });
                    continue;
                }
                if (existing.Contains(command.ToLowerInvariant()))
                {
                    skipped.Add(new JsonObject { ["name"] = name, ["reason"] = "已存在相同命令" });
                    continue;
                }
                var item = BuildMcpItem(raw, defaultCategory);
                items.Add(item);
                existing.Add(command.ToLowerInvariant());
                added.Add(item.DeepClone());
            }
            if (added.Count > 0)
            {
                CommitToolChangesLocked();
            }
        }
        return new JsonObject
        {
            ["ok"] = true,
            ["added"] = added,
            ["skipped"] = skipped,
            ["total"] = added.Count,
        };
    }

    private JsonObject McpUpdateTools(JsonObject arguments)
    {
        var patches = arguments["updates"] as JsonArray;
        if (patches is null || patches.Count == 0)
        {
            throw new InvalidOperationException("updates 不能为空");
        }
        var updated = new JsonArray();
        var missing = new JsonArray();
        lock (_lock)
        {
            foreach (var node in patches)
            {
                if (node is not JsonObject patch)
                {
                    continue;
                }
                var item = LocateItemLocked(patch);
                if (item is null)
                {
                    missing.Add(patch["id"]?.ToString() ?? patch["name"]?.ToString() ?? "");
                    continue;
                }
                ApplyMcpPatchLocked(item, patch);
                updated.Add(new JsonObject
                {
                    ["id"] = item["id"]?.DeepClone(),
                    ["name"] = item["name"]?.DeepClone(),
                    ["type"] = item["type"]?.DeepClone(),
                });
            }
            if (updated.Count > 0)
            {
                CommitToolChangesLocked();
            }
        }
        return new JsonObject
        {
            ["ok"] = true,
            ["updated"] = updated,
            ["missing"] = missing,
            ["total"] = updated.Count,
        };
    }

    private JsonObject McpDeleteTools(JsonObject arguments)
    {
        var targets = arguments["targets"] as JsonArray;
        if (targets is null || targets.Count == 0)
        {
            throw new InvalidOperationException("targets 不能为空");
        }
        if (arguments["confirm"] is not JsonValue confirm || !ToBool(confirm))
        {
            throw new InvalidOperationException("删除不可逆，请传 confirm=true 确认后再执行");
        }
        var deleted = new JsonArray();
        var missing = new JsonArray();
        lock (_lock)
        {
            var items = _config["items"] as JsonArray ?? new JsonArray();
            foreach (var node in targets)
            {
                if (node is not JsonObject selector)
                {
                    continue;
                }
                var item = LocateItemLocked(selector);
                if (item is null)
                {
                    missing.Add(selector["id"]?.ToString() ?? selector["name"]?.ToString() ?? "");
                    continue;
                }
                items.Remove(item);
                PurgeItemReferencesLocked(item["id"]?.ToString() ?? "");
                deleted.Add(new JsonObject
                {
                    ["id"] = item["id"]?.DeepClone(),
                    ["name"] = item["name"]?.DeepClone(),
                });
            }
            if (deleted.Count > 0)
            {
                CommitToolChangesLocked();
            }
        }
        return new JsonObject
        {
            ["ok"] = true,
            ["deleted"] = deleted,
            ["missing"] = missing,
            ["total"] = deleted.Count,
        };
    }

    private static JsonObject CategoryPayload(JsonObject category) => new()
    {
        ["id"] = category["id"]?.DeepClone(),
        ["name"] = category["name"]?.DeepClone(),
        ["icon"] = category["icon"]?.ToString() is { Length: > 0 } icon ? icon : "fa-folder",
    };

    private JsonObject McpCreateCategory(JsonObject arguments)
    {
        var name = (arguments["name"]?.ToString() ?? "").Trim();
        if (name.Length == 0)
        {
            throw new InvalidOperationException("分类名称不能为空");
        }
        var icon = (arguments["icon"]?.ToString() ?? "").Trim();
        if (icon.Length == 0)
        {
            icon = "fa-folder";
        }
        lock (_lock)
        {
            var categories = _config["categories"] as JsonArray;
            if (categories is null)
            {
                categories = new JsonArray();
                _config["categories"] = categories;
            }
            foreach (var node in categories.OfType<JsonObject>())
            {
                if ((node["name"]?.ToString() ?? "").Trim() == name)
                {
                    return new JsonObject
                    {
                        ["ok"] = true,
                        ["created"] = false,
                        ["category"] = CategoryPayload(node),
                    };
                }
            }
            var category = new JsonObject
            {
                ["id"] = NextMcpIdLocked(),
                ["name"] = name,
                ["icon"] = icon,
            };
            categories.Add(category);
            var order = _config["categoryOrder"] as JsonArray;
            if (order is null)
            {
                order = new JsonArray();
                _config["categoryOrder"] = order;
            }
            order.Add(category["id"]!.DeepClone());
            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["created"] = true,
                ["category"] = CategoryPayload(category),
            };
        }
    }

    private JsonObject McpUpdateCategory(JsonObject arguments)
    {
        var categoryId = (arguments["id"]?.ToString() ?? "").Trim();
        var currentName = (arguments["name"]?.ToString() ?? "").Trim();
        var newName = (arguments["newName"]?.ToString() ?? "").Trim();
        var newIcon = (arguments["icon"]?.ToString() ?? "").Trim();
        if (categoryId.Length == 0 && currentName.Length == 0)
        {
            throw new InvalidOperationException("请提供分类 id 或名称");
        }
        if (newName.Length == 0 && newIcon.Length == 0)
        {
            throw new InvalidOperationException("请提供 newName 或 icon");
        }
        lock (_lock)
        {
            var categories = (_config["categories"] as JsonArray ?? new JsonArray())
                .OfType<JsonObject>()
                .ToList();
            JsonObject? target = null;
            foreach (var category in categories)
            {
                if (categoryId.Length > 0)
                {
                    if ((category["id"]?.ToString() ?? "") == categoryId)
                    {
                        target = category;
                        break;
                    }
                }
                else if ((category["name"]?.ToString() ?? "").Trim() == currentName)
                {
                    target = category;
                    break;
                }
            }
            if (target is null)
            {
                throw new InvalidOperationException("未找到对应分类");
            }
            if (newName.Length > 0 && newName != (target["name"]?.ToString() ?? ""))
            {
                foreach (var category in categories)
                {
                    if (ReferenceEquals(category, target))
                    {
                        continue;
                    }
                    if ((category["name"]?.ToString() ?? "").Trim() == newName)
                    {
                        throw new InvalidOperationException($"分类名称已存在：{newName}");
                    }
                }
                target["name"] = newName;
                foreach (var item in (_config["items"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
                {
                    if ((item["categoryId"]?.ToString() ?? "") == (target["id"]?.ToString() ?? ""))
                    {
                        item["categoryName"] = newName;
                    }
                }
            }
            if (newIcon.Length > 0)
            {
                target["icon"] = newIcon;
            }
            CommitToolChangesLocked();
            return new JsonObject { ["ok"] = true, ["category"] = CategoryPayload(target) };
        }
    }

    private JsonObject BuildMcpItem(JsonObject raw, string defaultCategory)
    {
        var command = (raw["command"]?.ToString() ?? "").Trim();
        var kind = NormalizeMcpType(raw["type"]?.ToString());
        if (kind.Length == 0)
        {
            var suffix = Path.GetExtension(command).ToLowerInvariant();
            kind = ToolSuffixes.TryGetValue(suffix, out var meta) ? meta.Type : "command";
        }
        var categoryName = (raw["category"]?.ToString() ?? "").Trim();
        if (categoryName.Length == 0)
        {
            categoryName = defaultCategory;
        }
        var (categoryId, resolvedName) = EnsureCategoryLocked(categoryName);
        var item = new JsonObject
        {
            ["id"] = NextMcpIdLocked(),
            ["name"] = (raw["name"]?.ToString() ?? "").Trim(),
            ["type"] = kind,
            ["command"] = command,
            ["categoryId"] = categoryId,
            ["categoryName"] = resolvedName,
            ["icon"] = DefaultMcpIcon(kind),
            ["iconType"] = "fa",
            ["imagePath"] = "",
            ["launchParams"] = raw["launchParams"]?.ToString() ?? "",
            ["description"] = raw["description"]?.ToString() ?? "",
            ["tags"] = raw["tags"]?.ToString() ?? "",
        };
        if (kind is "command" or "python" or "java" or "application")
        {
            var terminalNode = raw["runInTerminal"];
            item["runInTerminal"] = terminalNode is null ? kind == "command" : ToBool(terminalNode);
        }
        if (kind == "java")
        {
            item["javaEnvironmentId"] = raw["javaEnvironmentId"]?.ToString() ?? "";
            item["javaProgramParams"] = raw["javaProgramParams"]?.ToString() ?? "";
        }
        return item;
    }

    private void ApplyMcpPatchLocked(JsonObject item, JsonObject patch)
    {
        var newName = (patch["newName"]?.ToString() ?? "").Trim();
        if (newName.Length > 0)
        {
            item["name"] = newName;
        }
        if (patch.ContainsKey("type"))
        {
            var kind = NormalizeMcpType(patch["type"]?.ToString());
            if (kind.Length > 0)
            {
                item["type"] = kind;
            }
        }
        if (patch.ContainsKey("command"))
        {
            item["command"] = (patch["command"]?.ToString() ?? "").Trim();
        }
        foreach (var field in new[] { "description", "tags", "launchParams", "javaEnvironmentId", "javaProgramParams" })
        {
            if (patch.ContainsKey(field))
            {
                item[field] = patch[field]?.ToString() ?? "";
            }
        }
        if (patch.ContainsKey("runInTerminal"))
        {
            item["runInTerminal"] = ToBool(patch["runInTerminal"]);
        }
        if (patch.ContainsKey("category"))
        {
            var (categoryId, categoryName) = EnsureCategoryLocked((patch["category"]?.ToString() ?? "").Trim());
            item["categoryId"] = categoryId;
            item["categoryName"] = categoryName;
        }
    }

    private JsonObject? LocateItemLocked(JsonObject selector)
    {
        var toolId = (selector["id"]?.ToString() ?? "").Trim();
        var name = (selector["name"]?.ToString() ?? "").Trim();
        var items = (_config["items"] as JsonArray ?? new JsonArray()).OfType<JsonObject>().ToList();
        if (toolId.Length > 0)
        {
            foreach (var item in items)
            {
                if ((item["id"]?.ToString() ?? "") == toolId)
                {
                    return item;
                }
            }
        }
        if (name.Length > 0)
        {
            var lowered = name.ToLowerInvariant();
            foreach (var item in items)
            {
                if ((item["name"]?.ToString() ?? "").Trim().ToLowerInvariant() == lowered)
                {
                    return item;
                }
            }
            var matches = items
                .Where(item => (item["name"]?.ToString() ?? "").ToLowerInvariant().Contains(lowered, StringComparison.Ordinal))
                .ToList();
            if (matches.Count == 1)
            {
                return matches[0];
            }
        }
        return null;
    }

    private (string? Id, string Name) EnsureCategoryLocked(string name)
    {
        if (name.Length == 0)
        {
            return (null, "");
        }
        var categories = _config["categories"] as JsonArray;
        if (categories is null)
        {
            categories = new JsonArray();
            _config["categories"] = categories;
        }
        foreach (var node in categories.OfType<JsonObject>())
        {
            if ((node["name"]?.ToString() ?? "").Trim() == name)
            {
                return (node["id"]?.ToString() ?? "", name);
            }
        }
        var category = new JsonObject
        {
            ["id"] = NextMcpIdLocked(),
            ["name"] = name,
            ["icon"] = "fa-folder",
        };
        categories.Add(category);
        var order = _config["categoryOrder"] as JsonArray;
        if (order is null)
        {
            order = new JsonArray();
            _config["categoryOrder"] = order;
        }
        order.Add(category["id"]!.DeepClone());
        return (category["id"]!.ToString(), name);
    }

    // ----- MCP 武器分类删除 ------------------------------------------------
    private JsonObject McpDeleteCategory(JsonObject arguments)
    {
        if (!ToBool(arguments["confirm"]))
        {
            throw new InvalidOperationException("删除分类需要显式传 confirm=true");
        }
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        var name = (arguments["name"]?.ToString() ?? "").Trim();
        if (id.Length == 0 && name.Length == 0)
        {
            throw new InvalidOperationException("请提供分类 id 或 name");
        }

        lock (_lock)
        {
            var categories = _config["categories"] as JsonArray ?? new JsonArray();
            JsonObject? target = null;
            foreach (var node in categories.OfType<JsonObject>())
            {
                if (id.Length > 0
                        ? (node["id"]?.ToString() ?? "") == id
                        : (node["name"]?.ToString() ?? "").Trim() == name)
                {
                    target = node;
                    break;
                }
            }
            if (target is null)
            {
                throw new InvalidOperationException($"分类不存在：{(id.Length > 0 ? id : name)}");
            }

            var targetId = target["id"]?.ToString() ?? "";
            categories.Remove(target);
            if (_config["categoryOrder"] is JsonArray order)
            {
                var kept = order
                    .Where(node => (node?.ToString() ?? "") != targetId)
                    .Select(node => node?.DeepClone())
                    .ToArray();
                order.Clear();
                foreach (var node in kept)
                {
                    order.Add(node);
                }
            }
            foreach (var item in (_config["items"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
            {
                if ((item["categoryId"]?.ToString() ?? "") == targetId)
                {
                    item["categoryId"] = "";
                    item["categoryName"] = "";
                }
            }

            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["total"] = 1,
                ["deleted"] = CategoryPayload(target),
                ["message"] = "分类已删除，原分类下的武器已变为未分类",
            };
        }
    }

    // ----- MCP 漏洞知识库 --------------------------------------------------
    private JsonObject KnowledgeStoreLocked()
    {
        if (_config["knowledge"] is not JsonObject store)
        {
            store = new JsonObject();
            _config["knowledge"] = store;
        }
        if (store["categories"] is not JsonArray)
        {
            store["categories"] = new JsonArray();
        }
        if (store["entries"] is not JsonArray)
        {
            store["entries"] = new JsonArray();
        }
        if (store["usage"] is not JsonObject)
        {
            store["usage"] = new JsonObject();
        }
        return store;
    }

    private static JsonArray KnowledgeCategories(JsonObject store) => (JsonArray)store["categories"]!;

    private static JsonArray KnowledgeEntries(JsonObject store) => (JsonArray)store["entries"]!;

    private string NextKnowledgeIdLocked(JsonArray array, string prefix)
    {
        var used = array.OfType<JsonObject>()
            .Select(node => node["id"]?.ToString() ?? "")
            .ToHashSet(StringComparer.Ordinal);
        var candidate = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        string id;
        do
        {
            id = $"{prefix}-{candidate}";
            candidate++;
        }
        while (used.Contains(id));
        return id;
    }

    private static string KnowledgeNow() => DateTimeOffset.UtcNow.ToString("o");

    private static string KnowledgeCategoryName(JsonArray categories, string categoryId)
    {
        if (categoryId.Length == 0)
        {
            return "未分类";
        }
        return categories.OfType<JsonObject>()
            .FirstOrDefault(node => (node["id"]?.ToString() ?? "") == categoryId)?["name"]?.ToString()
            ?? "未分类";
    }

    private static JsonObject KnowledgeCategoryPayload(JsonObject store, JsonObject category)
    {
        var id = category["id"]?.ToString() ?? "";
        var count = KnowledgeEntries(store).OfType<JsonObject>()
            .Count(entry => (entry["categoryId"]?.ToString() ?? "") == id);
        return new JsonObject
        {
            ["id"] = id,
            ["name"] = category["name"]?.ToString() ?? "",
            ["count"] = count,
        };
    }

    private static JsonObject KnowledgeEntryPayload(JsonObject entry, string categoryName, bool includeContent)
    {
        var content = entry["content"]?.ToString() ?? "";
        var payload = new JsonObject
        {
            ["id"] = entry["id"]?.DeepClone(),
            ["title"] = entry["title"]?.ToString() ?? "",
            ["categoryId"] = entry["categoryId"]?.ToString() ?? "",
            ["categoryName"] = categoryName,
            ["isFavorite"] = ToBool(entry["isFavorite"]),
            ["createdAt"] = entry["createdAt"]?.ToString() ?? "",
            ["updatedAt"] = entry["updatedAt"]?.ToString() ?? "",
            ["preview"] = content.Length <= 160 ? content : content[..160],
        };
        if (includeContent)
        {
            payload["content"] = content;
        }
        return payload;
    }

    private static JsonObject? FindKnowledgeEntry(JsonArray entries, string id, string title)
    {
        if (id.Length > 0)
        {
            return entries.OfType<JsonObject>()
                .FirstOrDefault(entry => (entry["id"]?.ToString() ?? "") == id);
        }
        if (title.Length == 0)
        {
            return null;
        }
        return entries.OfType<JsonObject>()
                   .FirstOrDefault(entry => (entry["title"]?.ToString() ?? "").Trim()
                       .Equals(title, StringComparison.OrdinalIgnoreCase))
               ?? entries.OfType<JsonObject>()
                   .FirstOrDefault(entry => (entry["title"]?.ToString() ?? "")
                       .Contains(title, StringComparison.OrdinalIgnoreCase));
    }

    private (string Id, string Name) ResolveKnowledgeCategoryLocked(JsonObject store, string value, bool createIfMissing)
    {
        var text = (value ?? "").Trim();
        if (text.Length == 0)
        {
            return ("", "未分类");
        }
        var categories = KnowledgeCategories(store);
        foreach (var node in categories.OfType<JsonObject>())
        {
            if ((node["id"]?.ToString() ?? "") == text ||
                (node["name"]?.ToString() ?? "").Trim() == text)
            {
                return (node["id"]?.ToString() ?? "", node["name"]?.ToString() ?? "");
            }
        }
        if (!createIfMissing)
        {
            throw new InvalidOperationException($"知识分类不存在：{text}");
        }
        var category = new JsonObject
        {
            ["id"] = NextKnowledgeIdLocked(categories, "kc"),
            ["name"] = text,
            ["createdAt"] = KnowledgeNow(),
        };
        categories.Add(category);
        return (category["id"]!.ToString(), text);
    }

    private static bool KnowledgeMatchesCategory(JsonObject entry, string value, JsonArray categories)
    {
        var categoryId = entry["categoryId"]?.ToString() ?? "";
        if (categoryId == value)
        {
            return true;
        }
        return categories.OfType<JsonObject>().Any(node =>
            (node["id"]?.ToString() ?? "") == categoryId &&
            (node["name"]?.ToString() ?? "").Trim() == value);
    }

    private JsonObject McpListKnowledgeCategories(JsonObject arguments)
    {
        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            var items = new JsonArray(categories.OfType<JsonObject>()
                .Select(node => KnowledgeCategoryPayload(store, node))
                .ToArray());
            return new JsonObject
            {
                ["ok"] = true,
                ["total"] = items.Count,
                ["categories"] = items,
            };
        }
    }

    private JsonObject McpCreateKnowledgeCategory(JsonObject arguments)
    {
        var name = (arguments["name"]?.ToString() ?? "").Trim();
        if (name.Length == 0)
        {
            throw new InvalidOperationException("知识分类名称不能为空");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            foreach (var node in categories.OfType<JsonObject>())
            {
                if ((node["name"]?.ToString() ?? "").Trim() == name)
                {
                    return new JsonObject
                    {
                        ["ok"] = true,
                        ["created"] = false,
                        ["category"] = KnowledgeCategoryPayload(store, node),
                    };
                }
            }
            var category = new JsonObject
            {
                ["id"] = NextKnowledgeIdLocked(categories, "kc"),
                ["name"] = name,
                ["createdAt"] = KnowledgeNow(),
            };
            categories.Add(category);
            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["created"] = true,
                ["category"] = KnowledgeCategoryPayload(store, category),
            };
        }
    }

    private JsonObject McpUpdateKnowledgeCategory(JsonObject arguments)
    {
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        var name = (arguments["name"]?.ToString() ?? "").Trim();
        var newName = (arguments["newName"]?.ToString() ?? "").Trim();
        if (id.Length == 0 && name.Length == 0)
        {
            throw new InvalidOperationException("请提供知识分类 id 或 name");
        }
        if (newName.Length == 0)
        {
            throw new InvalidOperationException("请提供新的分类名称 newName");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            JsonObject? target = null;
            foreach (var node in categories.OfType<JsonObject>())
            {
                if (id.Length > 0
                        ? (node["id"]?.ToString() ?? "") == id
                        : (node["name"]?.ToString() ?? "").Trim() == name)
                {
                    target = node;
                    break;
                }
            }
            if (target is null)
            {
                throw new InvalidOperationException($"知识分类不存在：{(id.Length > 0 ? id : name)}");
            }
            if (categories.OfType<JsonObject>().Any(node =>
                    node != target && (node["name"]?.ToString() ?? "").Trim() == newName))
            {
                throw new InvalidOperationException($"知识分类已存在：{newName}");
            }
            target["name"] = newName;
            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["category"] = KnowledgeCategoryPayload(store, target),
            };
        }
    }

    private JsonObject McpDeleteKnowledgeCategory(JsonObject arguments)
    {
        if (!ToBool(arguments["confirm"]))
        {
            throw new InvalidOperationException("删除知识分类需要显式传 confirm=true");
        }
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        var name = (arguments["name"]?.ToString() ?? "").Trim();
        if (id.Length == 0 && name.Length == 0)
        {
            throw new InvalidOperationException("请提供知识分类 id 或 name");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            JsonObject? target = null;
            foreach (var node in categories.OfType<JsonObject>())
            {
                if (id.Length > 0
                        ? (node["id"]?.ToString() ?? "") == id
                        : (node["name"]?.ToString() ?? "").Trim() == name)
                {
                    target = node;
                    break;
                }
            }
            if (target is null)
            {
                throw new InvalidOperationException($"知识分类不存在：{(id.Length > 0 ? id : name)}");
            }

            var targetId = target["id"]?.ToString() ?? "";
            categories.Remove(target);
            foreach (var entry in KnowledgeEntries(store).OfType<JsonObject>())
            {
                if ((entry["categoryId"]?.ToString() ?? "") == targetId)
                {
                    entry["categoryId"] = "";
                }
            }
            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["deleted"] = new JsonObject
                {
                    ["id"] = targetId,
                    ["name"] = target["name"]?.ToString() ?? "",
                },
                ["message"] = "知识分类已删除，原分类下的知识已变为未分类",
            };
        }
    }

    private JsonObject McpListKnowledge(JsonObject arguments)
    {
        var query = (arguments["query"]?.ToString() ?? "").Trim();
        var category = (arguments["category"]?.ToString() ?? "").Trim();
        var favoriteOnly = ToBool(arguments["favoriteOnly"]);
        var recentOnly = ToBool(arguments["recentOnly"]);
        var includeContent = ToBool(arguments["includeContent"]);
        var limit = Math.Clamp(ToInt(arguments["limit"], 50), 1, 500);

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var entries = KnowledgeEntries(store);
            var categories = KnowledgeCategories(store);
            var usage = (JsonObject)store["usage"]!;

            var matched = entries.OfType<JsonObject>().Where(entry =>
            {
                if (favoriteOnly && !ToBool(entry["isFavorite"]))
                {
                    return false;
                }
                if (recentOnly && usage[entry["id"]?.ToString() ?? ""] is null)
                {
                    return false;
                }
                if (category.Length > 0 && !KnowledgeMatchesCategory(entry, category, categories))
                {
                    return false;
                }
                if (query.Length > 0)
                {
                    var haystack = $"{entry["title"]} {entry["content"]} {entry["categoryId"]}";
                    if (haystack.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return false;
                    }
                }
                return true;
            }).ToList();

            if (recentOnly)
            {
                matched = matched
                    .OrderByDescending(entry => usage[entry["id"]?.ToString() ?? ""]?["lastUsed"]?.ToString() ?? "")
                    .ToList();
            }
            else
            {
                matched = matched
                    .OrderByDescending(entry => entry["updatedAt"]?.ToString() ?? "")
                    .ToList();
            }

            var payload = new JsonArray(matched.Take(limit)
                .Select(entry => KnowledgeEntryPayload(
                    entry,
                    KnowledgeCategoryName(categories, entry["categoryId"]?.ToString() ?? ""),
                    includeContent))
                .ToArray());
            return new JsonObject
            {
                ["ok"] = true,
                ["total"] = matched.Count,
                ["returned"] = payload.Count,
                ["entries"] = payload,
            };
        }
    }

    private JsonObject McpGetKnowledge(JsonObject arguments)
    {
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        var title = (arguments["title"]?.ToString() ?? "").Trim();
        if (id.Length == 0 && title.Length == 0)
        {
            throw new InvalidOperationException("请提供知识 id 或 title");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            var entry = FindKnowledgeEntry(KnowledgeEntries(store), id, title)
                ?? throw new InvalidOperationException($"知识不存在：{(id.Length > 0 ? id : title)}");
            return new JsonObject
            {
                ["ok"] = true,
                ["entry"] = KnowledgeEntryPayload(
                    entry,
                    KnowledgeCategoryName(categories, entry["categoryId"]?.ToString() ?? ""),
                    true),
            };
        }
    }

    private JsonObject McpCreateKnowledge(JsonObject arguments)
    {
        var title = (arguments["title"]?.ToString() ?? "").Trim();
        if (title.Length == 0)
        {
            throw new InvalidOperationException("知识标题不能为空");
        }
        var content = arguments["content"]?.ToString() ?? "";
        var categoryValue = arguments["category"]?.ToString() ?? "";

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            var entries = KnowledgeEntries(store);
            var (categoryId, categoryName) = ResolveKnowledgeCategoryLocked(store, categoryValue, true);
            var now = KnowledgeNow();
            var entry = new JsonObject
            {
                ["id"] = NextKnowledgeIdLocked(entries, "k"),
                ["title"] = title,
                ["content"] = content,
                ["categoryId"] = categoryId,
                ["isFavorite"] = ToBool(arguments["favorite"]),
                ["createdAt"] = now,
                ["updatedAt"] = now,
            };
            entries.Add(entry);
            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["created"] = true,
                ["entry"] = KnowledgeEntryPayload(entry, KnowledgeCategoryName(categories, categoryId), true),
            };
        }
    }

    private JsonObject McpUpdateKnowledge(JsonObject arguments)
    {
        var id = (arguments["id"]?.ToString() ?? "").Trim();
        var title = (arguments["title"]?.ToString() ?? "").Trim();
        if (id.Length == 0 && title.Length == 0)
        {
            throw new InvalidOperationException("请提供知识 id 或 title");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var categories = KnowledgeCategories(store);
            var entry = FindKnowledgeEntry(KnowledgeEntries(store), id, title)
                ?? throw new InvalidOperationException($"知识不存在：{(id.Length > 0 ? id : title)}");

            if (arguments.ContainsKey("newTitle"))
            {
                var newTitle = (arguments["newTitle"]?.ToString() ?? "").Trim();
                if (newTitle.Length == 0)
                {
                    throw new InvalidOperationException("新的标题不能为空");
                }
                entry["title"] = newTitle;
            }
            if (arguments.ContainsKey("content"))
            {
                entry["content"] = arguments["content"]?.ToString() ?? "";
            }
            if (arguments.ContainsKey("category"))
            {
                var (categoryId, _) = ResolveKnowledgeCategoryLocked(
                    store, arguments["category"]?.ToString() ?? "", true);
                entry["categoryId"] = categoryId;
            }
            if (arguments.ContainsKey("favorite"))
            {
                entry["isFavorite"] = ToBool(arguments["favorite"]);
            }
            entry["updatedAt"] = KnowledgeNow();

            var entryId = entry["id"]?.ToString() ?? "";
            if (arguments.ContainsKey("markUsed") && ToBool(arguments["markUsed"]))
            {
                var usage = (JsonObject)store["usage"]!;
                var current = usage[entryId] as JsonObject ?? new JsonObject();
                current["count"] = ToInt(current["count"], 0) + 1;
                current["lastUsed"] = KnowledgeNow();
                usage[entryId] = current;
            }

            CommitToolChangesLocked();
            return new JsonObject
            {
                ["ok"] = true,
                ["updated"] = true,
                ["entry"] = KnowledgeEntryPayload(
                    entry,
                    KnowledgeCategoryName(categories, entry["categoryId"]?.ToString() ?? ""),
                    true),
            };
        }
    }

    private JsonObject McpDeleteKnowledge(JsonObject arguments)
    {
        if (!ToBool(arguments["confirm"]))
        {
            throw new InvalidOperationException("删除知识需要显式传 confirm=true");
        }
        var targets = arguments["targets"] as JsonArray;
        var singleId = (arguments["id"]?.ToString() ?? "").Trim();
        var singleTitle = (arguments["title"]?.ToString() ?? "").Trim();
        if ((targets is null || targets.Count == 0) && singleId.Length == 0 && singleTitle.Length == 0)
        {
            throw new InvalidOperationException("请提供 targets，或 id / title");
        }

        lock (_lock)
        {
            var store = KnowledgeStoreLocked();
            var entries = KnowledgeEntries(store);
            var usage = (JsonObject)store["usage"]!;
            var deleted = new JsonArray();
            var missing = new JsonArray();

            void DeleteOne(string id, string title)
            {
                var entry = FindKnowledgeEntry(entries, id.Trim(), title.Trim());
                if (entry is null)
                {
                    missing.Add(id.Length > 0 ? id : title);
                    return;
                }
                var entryId = entry["id"]?.ToString() ?? "";
                deleted.Add(new JsonObject
                {
                    ["id"] = entryId,
                    ["title"] = entry["title"]?.ToString() ?? "",
                });
                entries.Remove(entry);
                usage.Remove(entryId);
            }

            if (targets is not null && targets.Count > 0)
            {
                foreach (var node in targets.OfType<JsonObject>())
                {
                    DeleteOne(node["id"]?.ToString() ?? "", node["title"]?.ToString() ?? node["name"]?.ToString() ?? "");
                }
            }
            else
            {
                DeleteOne(singleId, singleTitle);
            }

            if (deleted.Count > 0)
            {
                CommitToolChangesLocked();
            }
            return new JsonObject
            {
                ["ok"] = true,
                ["total"] = deleted.Count,
                ["deleted"] = deleted,
                ["missing"] = missing,
            };
        }
    }

    private string NextMcpIdLocked()
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in new[] { "items", "categories" })
        {
            foreach (var entry in (_config[key] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
            {
                used.Add(entry["id"]?.ToString() ?? "");
            }
        }
        var candidate = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        while (used.Contains(candidate.ToString()))
        {
            candidate++;
        }
        return candidate.ToString();
    }

    private static string NormalizeMcpType(string? value)
    {
        var text = (value ?? "").Trim().ToLowerInvariant();
        return text switch
        {
            "app" or "exe" or "program" => "application",
            "cmd" or "shell" or "bat" => "command",
            "py" or "python3" => "python",
            "jar" => "java",
            "link" or "web" or "website" => "url",
            "dir" or "directory" or "path" => "folder",
            _ => text,
        };
    }

    private static string DefaultMcpIcon(string kind) => kind switch
    {
        "application" => "fa-rocket",
        "python" => "fa-file-code",
        "java" => "fa-mug-hot",
        "url" => "fa-globe",
        "file" => "fa-file",
        "folder" => "fa-folder-open",
        _ => "fa-terminal",
    };

    private void PurgeItemReferencesLocked(string itemId)
    {
        if (itemId.Length == 0)
        {
            return;
        }
        (_config["usageStats"] as JsonObject)?.Remove(itemId);
        if (_config["sortOrders"] is JsonObject orders)
        {
            foreach (var key in orders.Select(pair => pair.Key).ToList())
            {
                if (orders[key] is not JsonArray values)
                {
                    continue;
                }
                var kept = values
                    .Where(node => (node?.ToString() ?? "") != itemId)
                    .Select(node => node?.DeepClone())
                    .ToArray();
                var next = new JsonArray(kept);
                orders[key] = next;
            }
        }
    }

    private void CommitToolChangesLocked()
    {
        _store.Save(_config);
        _store.Logf("INFO", "MCP 已更新配置");
        _window?.EvaluateScript("window.__hlReloadConfig && window.__hlReloadConfig()");
    }

    private static string ResolvePortablePath(string value)
    {
        var text = (value ?? "").Trim().Trim('"');
        if (text.Length == 0)
        {
            return "";
        }
        return PortablePaths.ResolvePath(text);
    }
}

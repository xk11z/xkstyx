using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PlutoxShell.Core;

/// <summary>轻量 MCP 服务：通过本地 HTTP(JSON-RPC) 把武器清单暴露给 AI 客户端。</summary>
public sealed class McpServer
{
    public const int DefaultPort = 47114;
    private const string DefaultProtocolVersion = "2025-06-18";
    private const int MaxBodyBytes = 4 * 1024 * 1024;

    private static readonly HashSet<string> SupportedProtocols = new(StringComparer.Ordinal)
    {
        "2025-06-18", "2025-03-26", "2024-11-05",
    };

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static readonly JsonArray ToolDefinitions = JsonNode.Parse("""
    [
      {
        "name": "list_tools",
        "description": "列出武器库中的武器，可按分类或关键字筛选。返回字段：id、名称、类型、分类、命令或路径、描述、标签。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "query": {"type": "string", "description": "关键字，匹配名称、描述、标签或命令"},
            "category": {"type": "string", "description": "分类名称或分类 id"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "get_tool",
        "description": "按 id 或名称获取单个武器的完整信息。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "武器 id"},
            "name": {"type": "string", "description": "武器名称（可模糊匹配）"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "list_categories",
        "description": "列出所有业务分类及各自的武器数量。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
      },
      {
        "name": "create_category",
        "description": "创建业务分类。同名分类已存在时直接返回已存在的分类。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "name": {"type": "string", "description": "分类名称"},
            "icon": {"type": "string", "description": "FontAwesome 图标类名，默认 fa-folder"}
          },
          "required": ["name"],
          "additionalProperties": false
        }
      },
      {
        "name": "update_category",
        "description": "修改分类名称或图标（按 id 或名称定位）；重命名会同步更新该分类下所有武器的分类名称。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "分类 id"},
            "name": {"type": "string", "description": "分类当前名称（精确匹配）"},
            "newName": {"type": "string", "description": "新的分类名称"},
            "icon": {"type": "string", "description": "新的 FontAwesome 图标类名，如 fa-shield"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "get_environment",
        "description": "查看当前的 Python、Java 与武器根目录配置。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
      },
      {
        "name": "run_tool",
        "description": "运行武器库中的武器，等同于在界面上点击运行按钮。支持 command、python、java、application、url、file、folder 类型。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "武器 id"},
            "name": {"type": "string", "description": "武器名称（可模糊匹配）"},
            "arguments": {"type": "string", "description": "可选，覆盖该武器的启动参数"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "scan_folder",
        "description": "扫描文件夹，识别其中可注册为武器的文件（exe/py/jar/bat/cmd/ps1/sh），仅预览不入库。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "path": {"type": "string", "description": "文件夹绝对路径"},
            "recursive": {"type": "boolean", "description": "是否递归子目录，默认 true"},
            "types": {"type": "array", "items": {"type": "string"}, "description": "限定扩展名，如 [\"exe\",\"py\"]"}
          },
          "required": ["path"],
          "additionalProperties": false
        }
      },
      {
        "name": "import_folder",
        "description": "扫描文件夹并批量添加为武器，按扩展名自动判定类型；同名命令会跳过。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "path": {"type": "string", "description": "文件夹绝对路径"},
            "category": {"type": "string", "description": "写入的分类名，默认用文件夹名"},
            "recursive": {"type": "boolean"},
            "types": {"type": "array", "items": {"type": "string"}},
            "dry_run": {"type": "boolean", "description": "为 true 时只预览不写入"}
          },
          "required": ["path"],
          "additionalProperties": false
        }
      },
      {
        "name": "add_tools",
        "description": "批量新增武器。command 相同的武器会被跳过。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "tools": {
              "type": "array",
              "items": {
                "type": "object",
                "properties": {
                  "name": {"type": "string"},
                  "type": {"type": "string"},
                  "command": {"type": "string"},
                  "description": {"type": "string"},
                  "tags": {"type": "string"},
                  "category": {"type": "string"},
                  "runInTerminal": {"type": "boolean"},
                  "launchParams": {"type": "string"},
                  "javaEnvironmentId": {"type": "string"},
                  "javaProgramParams": {"type": "string"}
                },
                "required": ["name", "command"]
              }
            },
            "category": {"type": "string", "description": "未指定分类时的默认分类名"}
          },
          "required": ["tools"],
          "additionalProperties": false
        }
      },
      {
        "name": "update_tools",
        "description": "批量修改武器字段（按 id 或 name 定位），未提供的字段保持不变。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "updates": {
              "type": "array",
              "items": {
                "type": "object",
                "properties": {
                  "id": {"type": "string"},
                  "name": {"type": "string"},
                  "newName": {"type": "string"},
                  "type": {"type": "string"},
                  "command": {"type": "string"},
                  "description": {"type": "string"},
                  "tags": {"type": "string"},
                  "category": {"type": "string"},
                  "runInTerminal": {"type": "boolean"},
                  "launchParams": {"type": "string"},
                  "javaEnvironmentId": {"type": "string"},
                  "javaProgramParams": {"type": "string"}
                }
              }
            }
          },
          "required": ["updates"],
          "additionalProperties": false
        }
      },
      {
        "name": "delete_tools",
        "description": "批量删除武器（按 id 或 name 定位）。必须传 confirm=true 才会执行。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "targets": {
              "type": "array",
              "items": {
                "type": "object",
                "properties": {
                  "id": {"type": "string"},
                  "name": {"type": "string"}
                }
              }
            },
            "confirm": {"type": "boolean", "description": "确认删除，需显式传 true"}
          },
          "required": ["targets", "confirm"],
          "additionalProperties": false
        }
      },
      {
        "name": "delete_category",
        "description": "删除业务分类（按 id 或名称）。分类下的武器会变为未分类。必须传 confirm=true。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "分类 id"},
            "name": {"type": "string", "description": "分类名称（精确匹配）"},
            "confirm": {"type": "boolean", "description": "确认删除，需显式传 true"}
          },
          "required": ["confirm"],
          "additionalProperties": false
        }
      },
      {
        "name": "list_knowledge_categories",
        "description": "列出漏洞知识库的全部分类及每类知识数量。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
      },
      {
        "name": "create_knowledge_category",
        "description": "创建漏洞知识分类；同名分类已存在时直接返回已存在的分类。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "name": {"type": "string", "description": "知识分类名称，例如：实战SSRF寻找方法"}
          },
          "required": ["name"],
          "additionalProperties": false
        }
      },
      {
        "name": "update_knowledge_category",
        "description": "重命名漏洞知识分类（按 id 或名称定位）。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "知识分类 id"},
            "name": {"type": "string", "description": "知识分类当前名称"},
            "newName": {"type": "string", "description": "新的分类名称"}
          },
          "required": ["newName"],
          "additionalProperties": false
        }
      },
      {
        "name": "delete_knowledge_category",
        "description": "删除漏洞知识分类，分类下的知识会变为未分类。必须传 confirm=true。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "知识分类 id"},
            "name": {"type": "string", "description": "知识分类名称"},
            "confirm": {"type": "boolean", "description": "确认删除，需显式传 true"}
          },
          "required": ["confirm"],
          "additionalProperties": false
        }
      },
      {
        "name": "list_knowledge",
        "description": "列出漏洞知识库中的知识条目，支持关键字、分类、收藏、近期使用筛选。默认不返回正文，只返回摘要。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "query": {"type": "string", "description": "关键字，匹配标题、正文与分类"},
            "category": {"type": "string", "description": "知识分类名称或分类 id"},
            "favoriteOnly": {"type": "boolean", "description": "只返回已收藏的知识"},
            "recentOnly": {"type": "boolean", "description": "只返回近期使用过的知识"},
            "includeContent": {"type": "boolean", "description": "为 true 时返回完整正文"},
            "limit": {"type": "integer", "description": "返回条数上限，默认 50，最大 500"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "get_knowledge",
        "description": "按 id 或标题获取单条漏洞知识的完整内容。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "知识 id"},
            "title": {"type": "string", "description": "知识标题（可模糊匹配）"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "create_knowledge",
        "description": "新增一条漏洞知识。分类不存在时会自动创建。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "title": {"type": "string", "description": "知识标题"},
            "content": {"type": "string", "description": "正文，支持换行"},
            "category": {"type": "string", "description": "知识分类名称或 id"},
            "favorite": {"type": "boolean", "description": "是否收藏"}
          },
          "required": ["title"],
          "additionalProperties": false
        }
      },
      {
        "name": "update_knowledge",
        "description": "修改漏洞知识（按 id 或标题定位），未提供的字段保持不变。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "知识 id"},
            "title": {"type": "string", "description": "用于定位的当前标题"},
            "newTitle": {"type": "string", "description": "新的标题"},
            "content": {"type": "string", "description": "新的正文"},
            "category": {"type": "string", "description": "新的知识分类名称或 id，传空字符串表示未分类"},
            "favorite": {"type": "boolean", "description": "是否收藏"},
            "markUsed": {"type": "boolean", "description": "是否把这次操作计入近期使用"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "delete_knowledge",
        "description": "删除一条或多条漏洞知识（按 id 或标题定位）。必须传 confirm=true。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "targets": {
              "type": "array",
              "items": {
                "type": "object",
                "properties": {
                  "id": {"type": "string"},
                  "title": {"type": "string"}
                }
              }
            },
            "id": {"type": "string", "description": "单条删除时的知识 id"},
            "title": {"type": "string", "description": "单条删除时的知识标题"},
            "confirm": {"type": "boolean", "description": "确认删除，需显式传 true"}
          },
          "required": ["confirm"],
          "additionalProperties": false
        }
      },
      {
        "name": "list_native_features",
        "description": "列出内置原生功能（目录扫描、API 文档发现、API 批量测试、若依检测、APK 分析、JWT、POC 等），返回 id、名称、分组、目标类型与完整参数定义（key/type/default/options），可直接用于 run_native_feature 的 options。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "query": {"type": "string", "description": "按 id、名称、分组或描述过滤"}
          },
          "additionalProperties": false
        }
      },
      {
        "name": "run_native_feature",
        "description": "运行内置原生功能，参数通过 options 传入（key 见 list_native_features）。口令尝试、RCE、未授权测试等敏感模块必须显式传 confirm=true。默认等待执行完成并返回 summary、records、files；大范围扫描可传 wait=false，随后用 get_native_job 轮询。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "id": {"type": "string", "description": "功能 id，如 dir、apidoc、apibatch、ruoyi、apkscan"},
            "target": {"type": "string", "description": "目标地址或路径；部分功能（如 shellgen、socialdict）可留空"},
            "options": {"type": "object", "description": "功能参数，键名与界面参数一致", "additionalProperties": true},
            "confirm": {"type": "boolean", "description": "确认已获授权，敏感模块必需"},
            "save": {"type": "boolean", "description": "是否生成 CSV/报告，默认 true"},
            "wait": {"type": "boolean", "description": "是否等待完成，默认 true"},
            "timeoutSeconds": {"type": "integer", "description": "等待上限秒数，默认 240，最大 600"},
            "debug": {"type": "boolean", "description": "失败时返回完整异常"}
          },
          "required": ["id"],
          "additionalProperties": false
        }
      },
      {
        "name": "get_native_job",
        "description": "查询内置功能作业的状态与结果（run_native_feature 传 wait=false 或等待超时后使用）。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "jobId": {"type": "string", "description": "作业 id"}
          },
          "required": ["jobId"],
          "additionalProperties": false
        }
      },
      {
        "name": "cancel_native_job",
        "description": "取消正在运行的内置功能作业。",
        "inputSchema": {
          "type": "object",
          "properties": {
            "jobId": {"type": "string", "description": "作业 id"}
          },
          "required": ["jobId"],
          "additionalProperties": false
        }
      }
    ]
    """)!.AsArray();

    private static readonly string[] ItemFields =
    {
        "id", "name", "type", "categoryId", "categoryName", "command", "description",
        "tags", "runInTerminal", "launchParams", "javaEnvironmentId", "javaProgramParams",
    };

    private readonly Func<JsonObject> _configProvider;
    private readonly Func<JsonObject, JsonObject, JsonObject> _executor;
    private readonly Func<string, JsonObject, JsonObject> _admin;
    private readonly Action<string, string> _log;
    private readonly object _lock = new();
    private readonly HashSet<string> _sessions = new(StringComparer.Ordinal);
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private int _port = DefaultPort;
    private string? _startedAt;
    private string? _connectedAt;
    private int _requests;

    public McpServer(
        Func<JsonObject> configProvider,
        Func<JsonObject, JsonObject, JsonObject> executor,
        Func<string, JsonObject, JsonObject> admin,
        Action<string, string> logger)
    {
        _configProvider = configProvider;
        _executor = executor;
        _admin = admin;
        _log = logger;
    }

    public bool Running
    {
        get
        {
            lock (_lock)
            {
                return _listener is not null;
            }
        }
    }

    public JsonObject Start(int? port = null)
    {
        lock (_lock)
        {
            if (_listener is not null)
            {
                return StatusLocked();
            }
            var targetPort = port is > 0 ? port.Value : DefaultPort;
            TcpListener listener;
            try
            {
                listener = new TcpListener(IPAddress.Loopback, targetPort);
                listener.Start();
            }
            catch (SocketException error)
            {
                throw new InvalidOperationException(
                    $"MCP 服务启动失败，端口 {targetPort} 可能已被占用：{error.Message}");
            }
            _listener = listener;
            _port = ((IPEndPoint)listener.LocalEndpoint).Port;
            _startedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            _sessions.Clear();
            _connectedAt = null;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _ = Task.Run(() => AcceptLoopAsync(listener, token));
        }
        _log("INFO", $"MCP 服务已启动：http://127.0.0.1:{_port}/mcp");
        return Status();
    }

    public JsonObject Stop()
    {
        TcpListener? listener;
        CancellationTokenSource? cts;
        lock (_lock)
        {
            listener = _listener;
            cts = _cts;
            _listener = null;
            _cts = null;
            _startedAt = null;
            _sessions.Clear();
            _connectedAt = null;
        }
        try
        {
            cts?.Cancel();
            listener?.Stop();
        }
        catch (Exception)
        {
            // 忽略关闭异常
        }
        _log("INFO", "MCP 服务已停止");
        return Status();
    }

    public JsonObject Status()
    {
        lock (_lock)
        {
            return StatusLocked();
        }
    }

    private JsonObject StatusLocked() => new()
    {
        ["running"] = _listener is not null,
        ["port"] = _port,
        ["url"] = $"http://127.0.0.1:{_port}/mcp",
        ["startedAt"] = _startedAt,
        ["requests"] = _requests,
        ["sessions"] = _sessions.Count,
        ["connected"] = _sessions.Count > 0,
        ["connectedAt"] = _connectedAt,
        ["tools"] = ToolDefinitions.Count,
    };

    // ----- HTTP 传输 ----------------------------------------------------
    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(token);
            }
            catch (Exception)
            {
                return;
            }
            _ = Task.Run(() => HandleClientAsync(client, token), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken token)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                await using var stream = client.GetStream();
                var reader = new HttpReader(stream);
                while (!token.IsCancellationRequested)
                {
                    var requestLine = await reader.ReadLineAsync(token);
                    if (requestLine is null)
                    {
                        return;
                    }
                    if (requestLine.Length == 0)
                    {
                        continue;
                    }
                    var parts = requestLine.Split(' ');
                    if (parts.Length < 2)
                    {
                        return;
                    }
                    var method = parts[0].ToUpperInvariant();
                    var target = parts[1];
                    var keepAlive = true;
                    var contentLength = 0;
                    while (true)
                    {
                        var line = await reader.ReadLineAsync(token);
                        if (line is null)
                        {
                            return;
                        }
                        if (line.Length == 0)
                        {
                            break;
                        }
                        var colon = line.IndexOf(':');
                        if (colon <= 0)
                        {
                            continue;
                        }
                        var name = line[..colon].Trim();
                        var value = line[(colon + 1)..].Trim();
                        if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                        {
                            int.TryParse(value, out contentLength);
                        }
                        else if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase) &&
                                 value.Equals("close", StringComparison.OrdinalIgnoreCase))
                        {
                            keepAlive = false;
                        }
                    }
                    byte[] body = Array.Empty<byte>();
                    if (contentLength > 0)
                    {
                        if (contentLength > MaxBodyBytes)
                        {
                            await WriteResponseAsync(stream, 400, "{\"error\":\"Invalid body\"}", null);
                            return;
                        }
                        body = await reader.ReadExactlyAsync(contentLength, token);
                    }

                    var path = target.Split('?')[0];
                    var (status, payload, sessionId) = Route(method, path, body);
                    var hasBody = payload is not null;
                    await WriteResponseAsync(stream, status, payload, hasBody ? sessionId : null);
                    if (!keepAlive)
                    {
                        return;
                    }
                }
            }
            catch (Exception)
            {
                // 客户端断开或取消，忽略
            }
        }
    }

    private (int Status, string? Payload, string? SessionId) Route(string method, string path, byte[] body)
    {
        if (method == "OPTIONS")
        {
            return (204, null, null);
        }
        if (method == "GET")
        {
            if (path is "/" or "/health")
            {
                var status = Status();
                var health = new JsonObject { ["status"] = "ok" };
                foreach (var pair in status.ToList())
                {
                    status.Remove(pair.Key);
                    health[pair.Key] = pair.Value?.DeepClone();
                }
                return (200, health.ToJsonString(JsonOptions), null);
            }
            if (path == "/mcp")
            {
                return (405, "{\"error\":\"请使用 POST /mcp 发送 JSON-RPC 请求\"}", null);
            }
            return (404, "{\"error\":\"Not Found\"}", null);
        }
        if (method != "POST")
        {
            return (405, "{\"error\":\"Method Not Allowed\"}", null);
        }
        if (path is not ("/mcp" or "/"))
        {
            return (404, "{\"error\":\"Not Found\"}", null);
        }
        if (body.Length == 0)
        {
            return (400, "{\"error\":\"Invalid body\"}", null);
        }

        JsonNode? message;
        try
        {
            message = JsonNode.Parse(Encoding.UTF8.GetString(body));
        }
        catch (Exception)
        {
            return (400, "{\"error\":\"Invalid JSON\"}", null);
        }

        var batch = message is JsonArray;
        var messages = message is JsonArray array ? array.ToList() : new List<JsonNode?> { message };
        var responses = new JsonArray();
        string? sessionId = null;
        foreach (var item in messages)
        {
            JsonObject? response;
            try
            {
                response = HandleMessage(item);
            }
            catch (Exception error)
            {
                _log("ERROR", $"MCP 请求处理失败：{error.Message}");
                response = Error(null, -32603, $"Internal error: {error.Message}");
            }
            if (response is null)
            {
                continue;
            }
            if (response["__sessionId"] is JsonNode candidate)
            {
                sessionId = candidate.ToString();
                response.Remove("__sessionId");
            }
            responses.Add(response);
        }

        if (responses.Count == 0)
        {
            return (202, null, null);
        }
        var payload = batch
            ? responses.ToJsonString(JsonOptions)
            : responses[0]!.ToJsonString(JsonOptions);
        return (200, payload, sessionId);
    }

    private static async Task WriteResponseAsync(
        Stream stream, int status, string? payload, string? sessionId)
    {
        var reason = status switch
        {
            200 => "OK",
            202 => "Accepted",
            204 => "No Content",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "OK",
        };
        var body = payload is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(payload);
        var builder = new StringBuilder();
        builder.Append($"HTTP/1.1 {status} {reason}\r\n");
        if (payload is not null)
        {
            builder.Append("Content-Type: application/json; charset=utf-8\r\n");
        }
        builder.Append($"Content-Length: {body.Length}\r\n");
        builder.Append("Access-Control-Allow-Origin: *\r\n");
        builder.Append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        builder.Append("Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization\r\n");
        builder.Append("Access-Control-Expose-Headers: Mcp-Session-Id\r\n");
        if (!string.IsNullOrEmpty(sessionId))
        {
            builder.Append($"Mcp-Session-Id: {sessionId}\r\n");
        }
        builder.Append("\r\n");
        var header = Encoding.ASCII.GetBytes(builder.ToString());
        await stream.WriteAsync(header);
        if (body.Length > 0)
        {
            await stream.WriteAsync(body);
        }
        await stream.FlushAsync();
    }

    // ----- JSON-RPC -----------------------------------------------------
    public JsonObject? HandleMessage(JsonNode? message)
    {
        if (message is not JsonObject request)
        {
            return Error(null, -32600, "Invalid Request");
        }
        var requestId = request["id"]?.DeepClone();
        var method = request["method"]?.ToString();
        var parameters = request["params"] as JsonObject ?? new JsonObject();
        Interlocked.Increment(ref _requests);

        if (method is null)
        {
            return Error(requestId, -32600, "Invalid Request");
        }
        if (requestId is null && method.StartsWith("notifications/", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            switch (method)
            {
                case "initialize":
                    {
                        var requested = parameters["protocolVersion"]?.ToString() ?? "";
                        var protocolVersion = SupportedProtocols.Contains(requested)
                            ? requested
                            : DefaultProtocolVersion;
                        var sessionId = Guid.NewGuid().ToString("N");
                        bool first;
                        lock (_lock)
                        {
                            first = _sessions.Count == 0;
                            _sessions.Add(sessionId);
                            _connectedAt ??= DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                        }
                        if (first)
                        {
                            _log("INFO", "MCP 客户端已连接");
                        }
                        var result = new JsonObject
                        {
                            ["protocolVersion"] = protocolVersion,
                            ["capabilities"] = new JsonObject
                            {
                                ["tools"] = new JsonObject { ["listChanged"] = false },
                            },
                            ["serverInfo"] = new JsonObject
                            {
                                ["name"] = "xkstyx",
                                ["version"] = "1.0.0",
                            },
                            ["instructions"] = "这是本地武器库接口：可以查询武器与分类、查看运行环境、"
                                + "运行指定武器，也可以扫描文件夹并批量增删改武器；"
                                + "同时可以完整读写漏洞知识库（分类、知识条目、收藏、搜索与近期使用）。",
                        };
                        var response = Result(requestId, result);
                        response["__sessionId"] = sessionId;
                        return response;
                    }
                case "ping":
                    return Result(requestId, new JsonObject());
                case "tools/list":
                    return Result(requestId, new JsonObject { ["tools"] = ToolDefinitions.DeepClone() });
                case "tools/call":
                    return CallTool(requestId, parameters);
                case "resources/list":
                    return Result(requestId, new JsonObject { ["resources"] = new JsonArray() });
                case "prompts/list":
                    return Result(requestId, new JsonObject { ["prompts"] = new JsonArray() });
            }
        }
        catch (Exception error)
        {
            _log("ERROR", $"MCP 请求处理失败：{error.Message}");
            return Error(requestId, -32603, $"Internal error: {error.Message}");
        }
        return Error(requestId, -32601, $"Method not found: {method}");
    }

    private JsonObject CallTool(JsonNode? requestId, JsonObject parameters)
    {
        var name = parameters["name"]?.ToString() ?? "";
        var arguments = parameters["arguments"] as JsonObject ?? new JsonObject();
        JsonNode payload;
        try
        {
            payload = name switch
            {
                "list_tools" => ListTools(arguments),
                "get_tool" => PublicItem(FindItem(arguments)),
                "list_categories" => ListCategories(),
                "create_category" => AdminCall("create_category", arguments),
                "update_category" => AdminCall("update_category", arguments),
                "delete_category" => AdminCall("delete_category", arguments),
                "get_environment" => GetEnvironment(),
                "run_tool" => RunTool(arguments),
                "scan_folder" => AdminCall("scan_folder", arguments),
                "import_folder" => AdminCall("import_folder", arguments),
                "add_tools" => AdminCall("add_tools", arguments),
                "update_tools" => AdminCall("update_tools", arguments),
                "delete_tools" => AdminCall("delete_tools", arguments),
                "list_knowledge_categories" => AdminCall("list_knowledge_categories", arguments),
                "create_knowledge_category" => AdminCall("create_knowledge_category", arguments),
                "update_knowledge_category" => AdminCall("update_knowledge_category", arguments),
                "delete_knowledge_category" => AdminCall("delete_knowledge_category", arguments),
                "list_knowledge" => AdminCall("list_knowledge", arguments),
                "get_knowledge" => AdminCall("get_knowledge", arguments),
                "create_knowledge" => AdminCall("create_knowledge", arguments),
                "update_knowledge" => AdminCall("update_knowledge", arguments),
                "delete_knowledge" => AdminCall("delete_knowledge", arguments),
                "list_native_features" => AdminCall("list_native_features", arguments),
                "run_native_feature" => AdminCall("run_native_feature", arguments),
                "get_native_job" => AdminCall("get_native_job", arguments),
                "cancel_native_job" => AdminCall("cancel_native_job", arguments),
                _ => throw new KeyNotFoundException($"未知武器: {name}"),
            };
        }
        catch (KeyNotFoundException)
        {
            return Error(requestId, -32602, $"未知武器: {name}");
        }
        catch (Exception error) when (error is InvalidOperationException or IOException
            or ArgumentException or UnauthorizedAccessException)
        {
            return Result(requestId, new JsonObject
            {
                ["content"] = new JsonArray(new JsonObject
                {
                    ["type"] = "text",
                    ["text"] = error.Message,
                }),
                ["isError"] = true,
            });
        }

        return Result(requestId, new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject
            {
                ["type"] = "text",
                ["text"] = payload.ToJsonString(new JsonSerializerOptions(JsonOptions)
                {
                    WriteIndented = true,
                }),
            }),
            ["structuredContent"] = payload.DeepClone(),
            ["isError"] = false,
        });
    }

    // ----- 数据 ---------------------------------------------------------
    private JsonObject Config() => _configProvider() ?? new JsonObject();

    private List<JsonObject> Items() =>
        (Config()["items"] as JsonArray ?? new JsonArray())
        .OfType<JsonObject>()
        .ToList();

    private static JsonObject PublicItem(JsonObject item)
    {
        var data = new JsonObject();
        foreach (var field in ItemFields)
        {
            if (item.TryGetPropertyValue(field, out var value))
            {
                data[field] = value?.DeepClone();
            }
        }
        if (data["tags"] is JsonValue tags && tags.TryGetValue<string>(out var text))
        {
            var list = new JsonArray();
            foreach (var tag in text.Split(','))
            {
                var trimmed = tag.Trim();
                if (trimmed.Length > 0)
                {
                    list.Add(trimmed);
                }
            }
            data["tags"] = list;
        }
        return data;
    }

    private JsonNode ListTools(JsonObject arguments)
    {
        var query = (arguments["query"]?.ToString() ?? "").Trim().ToLowerInvariant();
        var category = (arguments["category"]?.ToString() ?? "").Trim().ToLowerInvariant();
        var results = new JsonArray();
        foreach (var item in Items())
        {
            if (category.Length > 0)
            {
                var categoryId = (item["categoryId"]?.ToString() ?? "").ToLowerInvariant();
                var categoryName = (item["categoryName"]?.ToString() ?? "").ToLowerInvariant();
                if (category != categoryId && category != categoryName)
                {
                    continue;
                }
            }
            if (query.Length > 0)
            {
                var haystack = string.Join(" ", new[]
                {
                    item["name"], item["description"], item["command"],
                    item["categoryName"], item["tags"],
                }.Select(node => node?.ToString() ?? "")).ToLowerInvariant();
                if (!haystack.Contains(query, StringComparison.Ordinal))
                {
                    continue;
                }
            }
            results.Add(PublicItem(item));
        }
        return results;
    }

    private JsonObject FindItem(JsonObject arguments)
    {
        var toolId = (arguments["id"]?.ToString() ?? "").Trim();
        var toolName = (arguments["name"]?.ToString() ?? "").Trim().ToLowerInvariant();
        if (toolId.Length == 0 && toolName.Length == 0)
        {
            throw new InvalidOperationException("请提供 id 或 name");
        }
        var items = Items();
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
        if (toolName.Length > 0)
        {
            var exact = items
                .Where(item => (item["name"]?.ToString() ?? "").Trim().ToLowerInvariant() == toolName)
                .ToList();
            if (exact.Count > 0)
            {
                return exact[0];
            }
            var partial = items
                .Where(item => (item["name"]?.ToString() ?? "").ToLowerInvariant().Contains(toolName, StringComparison.Ordinal))
                .ToList();
            if (partial.Count == 1)
            {
                return partial[0];
            }
            if (partial.Count > 1)
            {
                throw new InvalidOperationException(
                    "匹配到多个武器，请提供更精确的名称："
                    + string.Join("、", partial.Take(8).Select(item => item["name"]?.ToString() ?? "")));
            }
        }
        throw new InvalidOperationException("未找到对应武器");
    }

    private JsonObject GetEnvironment()
    {
        var environment = Config()["environment"] as JsonObject ?? new JsonObject();
        return new JsonObject
        {
            ["python"] = environment["python"]?.ToString() ?? "",
            ["java"] = environment["java"]?.ToString() ?? "",
            ["toolsRoot"] = environment["toolsRoot"]?.ToString() ?? "",
            ["javaEnvironments"] = environment["javaEnvironments"]?.DeepClone() ?? new JsonArray(),
        };
    }

    private JsonArray ListCategories()
    {
        var config = Config();
        var categories = (config["categories"] as JsonArray ?? new JsonArray())
            .OfType<JsonObject>()
            .ToList();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var item in Items())
        {
            var key = item["categoryId"]?.ToString() ?? "";
            counts[key] = counts.GetValueOrDefault(key) + 1;
        }
        var result = new JsonArray();
        foreach (var category in categories)
        {
            result.Add(new JsonObject
            {
                ["id"] = category["id"]?.DeepClone(),
                ["name"] = category["name"]?.DeepClone(),
                ["icon"] = category["icon"]?.DeepClone(),
                ["count"] = counts.GetValueOrDefault(category["id"]?.ToString() ?? ""),
            });
        }
        if (counts.TryGetValue("", out var uncategorized) && uncategorized > 0)
        {
            result.Add(new JsonObject
            {
                ["id"] = null,
                ["name"] = "未分类",
                ["icon"] = "fa-inbox",
                ["count"] = uncategorized,
            });
        }
        return result;
    }

    private JsonObject AdminCall(string action, JsonObject arguments)
    {
        _log("INFO", $"MCP 维护武器：{action}");
        return _admin(action, arguments);
    }

    private JsonObject RunTool(JsonObject arguments)
    {
        var item = FindItem(arguments);
        var payload = _executor(item, arguments);
        payload["tool"] = PublicItem(item);
        return payload;
    }

    private static JsonObject Result(JsonNode? requestId, JsonNode result) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = requestId?.DeepClone(),
        ["result"] = result,
    };

    private static JsonObject Error(JsonNode? requestId, int code, string message) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = requestId?.DeepClone(),
        ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
    };

    /// <summary>极简 HTTP 读取器：按行读请求头，按长度读请求体，支持 keep-alive。</summary>
    private sealed class HttpReader
    {
        private readonly Stream _stream;
        private readonly byte[] _buffer = new byte[8192];
        private int _position;
        private int _length;

        public HttpReader(Stream stream) => _stream = stream;

        public async Task<string?> ReadLineAsync(CancellationToken token)
        {
            var bytes = new List<byte>(128);
            while (true)
            {
                if (_position >= _length)
                {
                    _length = await _stream.ReadAsync(_buffer, token);
                    _position = 0;
                    if (_length <= 0)
                    {
                        return bytes.Count == 0 ? null : Encoding.UTF8.GetString(bytes.ToArray());
                    }
                }
                var value = _buffer[_position++];
                if (value == (byte)'\n')
                {
                    if (bytes.Count > 0 && bytes[^1] == (byte)'\r')
                    {
                        bytes.RemoveAt(bytes.Count - 1);
                    }
                    return Encoding.UTF8.GetString(bytes.ToArray());
                }
                bytes.Add(value);
                if (bytes.Count > 64 * 1024)
                {
                    return null;
                }
            }
        }

        public async Task<byte[]> ReadExactlyAsync(int count, CancellationToken token)
        {
            var result = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                if (_position < _length)
                {
                    var take = Math.Min(_length - _position, count - offset);
                    Buffer.BlockCopy(_buffer, _position, result, offset, take);
                    _position += take;
                    offset += take;
                    continue;
                }
                _length = await _stream.ReadAsync(_buffer, token);
                _position = 0;
                if (_length <= 0)
                {
                    throw new IOException("连接已关闭");
                }
            }
            return result;
        }
    }
}

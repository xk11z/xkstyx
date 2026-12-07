# xkstyx

面向授权安全测试的一体化桌面武器库。基于 .NET 8 + WinForms + WebView2 构建，28 个内置功能全部以 C# 原生实现，在**单进程内**完成，不依赖 Python、Java 或任何外部命令行工具。单文件 exe，双击即用。

![单兵作战系统](plutoToolBox/单兵作战系统.png)

## 特性

- **单文件客户端**：一个 `xkstyx.exe`，无需安装运行时，界面资源、字典、指纹、POC 规则全部内嵌。
- **28 个原生功能**：覆盖 Web 侦察、API 测试、小程序测试、漏洞检测与利用、信息收集、Webshell 与内存马、其他工具、云安全。
- **三大工作台**：单兵作战系统（外部武器资产管理）、漏洞知识库（实战笔记）、内置武器（原生功能）。
- **统一作业模型**：后台作业、实时进度、随时取消、结果自动落盘 CSV。
- **代理与超时**：全局代理配置，所有原生网络请求自动继承。
- **离线优先**：无网络也可运行绝大多数核心功能。
- **MCP 集成**：内置本地 MCP Server，可接入 AI 客户端以工具方式查询与驱动武器库。
- **桌面悬浮球**：可拖动、单击切换面板、右键快捷菜单。

## 界面总览

顶部工作台标签在三个工作区之间切换；标题栏中央为带 STYX 文字环的星球动效，两侧展示内网/出网 IP，右上角实时显示 CPU 与内存占用。

### 单兵作战系统

外部工具资产的统一管理：分类、收藏、近期使用、批量导入文件夹、快捷键、终端启动、参数覆盖等。工具按扩展名自动识别类型（exe / py / jar / bat / cmd / ps1 / sh），支持 `${TOOLKIT_ROOT}`、`${TOOLS_ROOT}` 便携路径变量。

### 漏洞知识库

内置漏洞知识管理：分类增删改查、条目增删改查、收藏、搜索、近期使用，支持 Markdown 阅读/编辑双态，可接入 MCP 让 AI 读写知识条目。

![漏洞知识库](plutoToolBox/知识库.png)

### 内置武器

28 个原生功能的功能导航栏（支持拖动排序与跨分组移动），每个功能渲染独立的参数表单与结果区，结果支持状态码筛选条、折叠展示与 CSV 导出。

## 内置武器功能矩阵

### Web 侦察

| 功能 | ID | 说明 |
| --- | --- | --- |
| 目录扫描 | `dir` | 多字典目录爆破；软 404 通配基线过滤（含 401/403 基线）；失败计数与摘要；单请求超时可调；403 绕过探测 |
| CMS 指纹识别 | `cms` | 详细 / 快速 / 深度 / 极速四种模式，内置 CMS 指纹库 |
| WAF 检测与绕过 | `waf` | wafw00f 指纹规则识别 WAF；Tamper 链改写请求；绕过测试 |
| 水洞 | `water` | 响应头缺失、目录列表、接口文档、Spring Actuator、默认页、robots/sitemap、CORS、主机头注入、Cookie SameSite、不安全 HTTP 方法、页面敏感信息等 15+ 项审计，附修复建议 |
| 403 绕过检测 | `bypass403` | 路径变形与请求头变形两类绕过探测 |

![水洞](plutoToolBox/水洞.png)

### API 测试

| 功能 | ID | 说明 |
| --- | --- | --- |
| API 提取 | `webscan` | JSFinder、APIFinder、Packer 三种引擎，从首页与外链 JS 提取 API 与敏感信息 |
| Swagger 接口测试 | `swagger` | 文档自动发现（递归解析 + 前后缀组合探测）、Swagger 2.0 / OpenAPI 3 解析、参数自动填充、并发探测、401/403 认证绕过、敏感参数识别 |
| API 文档发现与未授权检测 | `apidoc` | GraphQL introspection、SOAP WSDL、REST WADL、Spring Boot Actuator 端点枚举；未授权访问验证需显式授权 |
| API 批量测试 | `apibatch` | 接口清单批量对比匿名 / 登录态 / 对照账号三份响应，自动判定未授权可访问、越权可疑、需鉴权、登录墙、5xx；敏感信息识别；每条记录携带完整响应包（超 16KB 截断）折叠展示；支持 GET/POST/PUT/PATCH/HEAD/OPTIONS 与自定义请求头、请求体、Content-Type |

![API 测试](plutoToolBox/api.png)

### 小程序测试

| 功能 | ID | 说明 |
| --- | --- | --- |
| 小程序解包 | `wxapkg` | 明文 wxapkg 解析、V1MMWX 加密包解密（AppID 派生密钥）、批量目录扫描、API 提取、7 类敏感信息检测、小程序信息在线查询；结果按 AppID 隔离输出 |

![小程序解包](plutoToolBox/小程序.png)

### 漏洞检测与利用

| 功能 | ID | 说明 |
| --- | --- | --- |
| POC 漏洞检测 | `poc` | web / framework / middleware / port / redteam 五类规则库，覆盖常见框架与中间件漏洞 |
| 若依漏洞检测 | `ruoyi` | 按 ruoyi-scan 作者思路完整集成：指纹版本识别、未授权访问、SQL 报错注入与时间盲注、任意文件读取、Thymeleaf SSTI、Shiro 特征、信息泄露、中间件未授权、Druid / 后台 / Nacos 默认口令、JeecgBoot / 芋道全量检测；RCE 仅做无害前置验证（SSTI 7\*7 求值、env 探针等），不执行系统命令 |
| 常规漏洞扫描 | `vulnscan` | 未授权访问 + 弱密码协议验证，检测项按类型联动勾选，支持自定义端口 |
| JWT 安全测试 | `jwt` | JWS 解析与弱点检测、10+ 类攻击载荷构造、HMAC 弱密钥爆破（11 万行内置字典、5 种密钥编码）、RSA 共模攻击、jku/kid 注入、公钥/JWKS 签名验证、批量在线发送对比验证、自定义 Header/Payload 重签、Burp Intruder 字典导出 |
| 信息泄露扫描 | `infoleak` | 备份文件、Git、SVN、DS_Store、.env 等常见泄露 |
| 信息泄露攻击 | `leakattack` | 基于泄露内容的进一步利用验证 |
| 文件上传漏洞扫描 | `upload` | 上传点识别、后缀 / MIME / 大小写等绕过测试、代码执行入口判定 |
| 文件包含漏洞扫描 | `lfi` | 本地 / 远程包含探测、目录遍历、伪 Shell 生成 |

### 信息收集

| 功能 | ID | 说明 |
| --- | --- | --- |
| IP 信息收集 | `ip` | 归属地、ASN、开放端口与协议识别、favicon mmh3 指纹、29 类敏感端口风险标注 |
| 域名信息查询 | `domain` | WHOIS、DNS 记录、CDN 关联、泛解析检测、CNAME 接管检测（19 类指纹）、SPF/DMARC 策略分析、证书详情 / 端口扫描 / ICP 备案 |
| 信息追踪 GhostTracker | `track` | 手机号、邮箱等公开信息关联 |
| 地图 Key 验证 | `mapkey` | 主流地图服务 Key 有效性检测 |

### Webshell 与内存马

| 功能 | ID | 说明 |
| --- | --- | --- |
| Webshell 生成 | `shellgen` | 多语言多类型 Webshell 生成，含免测试连接的直接访问方式说明 |
| Java 内存马生成 | `msmap` | 132 种组合（Filter / Servlet / Listener / Agent 等），支持多种封装格式输出 |

### 其他工具

| 功能 | ID | 说明 |
| --- | --- | --- |
| 社工字典生成 | `socialdict` | 基于 pydictor 思路重写：10 种生成模式、15 类社工信息字段、9 类 SEDB 规则、通用过滤、8 种编码、流式写入与数量 / 行数 / 文件大小限额，联动式可视化表单，样例预览 |
| APK 安全分析 | `apkscan` | 静态分析 APK 或脱壳后 Smali 目录：二进制 Manifest 解析（包名 / 版本 / 权限 / 导出组件）、DEX 字符串、签名证书、加固壳识别、第三方 SDK、敏感信息（含数据库连接与完整 PEM 私钥）、OWASP Mobile 审计；可选 JADX 深度反编译（内置 jadx，需本机 Java 11+）；输出 CSV 与 HTML 报告 |

![社工字典生成](plutoToolBox/字典生成.png)

### 云安全

| 功能 | ID | 说明 |
| --- | --- | --- |
| OSS 桶列举 | `oss` | 兼容 S3 / OSS 两种 XML 响应格式，自动翻页，内置敏感文件规则标注，单桶上限 1500 条 |
| 云凭证验证 | `cloud` | 阿里云 STS 临时凭证与访问密钥有效性验证，需显式授权，凭证字段不落盘 |

## 授权与安全设计

- **确认门控**：口令测试、未授权测试、RCE 验证、批量请求、云凭证验证等敏感操作，必须在界面勾选「确认已获授权」（或 MCP 传入 `confirm=true`）才会执行。
- **无害验证原则**：RCE 类模块只做无害前置验证（SSTI 求值、探针路由、env 读取），不执行系统命令、不写入文件、不修改目标配置。
- **无 DELETE**：API 批量测试不提供 DELETE 请求方法，避免误删目标数据。
- **敏感数据不落盘**：云凭证等敏感字段仅在内存中使用，不写入结果、不写入 CSV。
- **运行审计**：运行日志按天落盘 `data/logs/`，配置自动备份到 `data/backups/`。

## MCP 集成

内置 MCP Server 监听 `127.0.0.1:47114/mcp`（JSON-RPC，含协议协商、会话、CORS），仅在设置中开启后生效。提供三类工具：

- **武器管理**：`list_tools`、`get_tool`、`run_tool`、`list_categories`、`create_category`、`update_category`、`delete_category`、`get_environment`、`scan_folder`、`import_folder`、`add_tools`、`update_tools`、`delete_tools`
- **知识库**：`list_knowledge_categories`、`create_knowledge_category`、`update_knowledge_category`、`delete_knowledge_category`、`list_knowledge`、`get_knowledge`、`create_knowledge`、`update_knowledge`、`delete_knowledge`
- **内置武器**：`list_native_features`、`run_native_feature`、`get_native_job`、`cancel_native_job`（功能元数据实时解析自内置种子，支持 `confirm` / `wait` / 轮询异步模式）

## 环境要求

- **运行**：Windows 10 1809+ / Windows 11（x64），WebView2 运行时（Windows 11 自带）；APK 深度反编译需本机 Java 11+。
- **构建**：.NET SDK 8.0（仓库自带便携工具链于 `.tools/dotnet8`，可直接使用）。

## 构建与发布

```powershell
dotnet restore plutox-shell\PlutoxShell.csproj
dotnet publish plutox-shell\PlutoxShell.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o dist
```

产物为 `dist\xkstyx.exe`，可直接分发（APK 深度反编译需随包携带 `Tools\jadx` 目录；`data` 目录为个人数据，不要分发）。

运行回归测试：

```powershell
dotnet run --project tests\PlutoxShell.Tests\PlutoxShell.Tests.csproj
```

> 部分杀毒软件会对自包含单文件程序产生启发式误报（运行时需解压 DLL 到临时目录），请将 `xkstyx.exe` 加入白名单。

## 目录结构

```
plutox-shell/            桌面外壳（WinForms + WebView2）
  App/                   窗口、启动动画、悬浮球、JS 桥接
  Core/                  HTTP API、MCP Server、作业存储、内嵌 Web 服务
  Builtin/Native/        原生功能引擎
    Infrastructure/      统一 HTTP、CSV 输出、代理与资源读取
    Features/            各分类功能实现
frontend/                Web 界面（原生 HTML/JS，无构建步骤）
  public/js/             内置功能种子定义（builtin-seed.js）与界面逻辑
assets/config/           字典、指纹、POC、模板等内嵌数据
plutox-shell/Tools/jadx/ 内置 JADX（APK 深度反编译，Apache-2.0）
plutoToolBox/            README 截图
tests/PlutoxShell.Tests/ 回归测试（28 个功能全量断言）
dist/                    发布产物 xkstyx.exe
```

## 免责声明

本工具仅供**合法授权的安全测试、红队演练与教学研究**使用。使用者应确保已获得目标系统的明确授权，并遵守当地法律法规。作者不对任何滥用行为承担责任。

## 许可证

本项目参考了多个开源安全工具的设计与规则数据（见「致谢」）。若其中包含 GPLv3 授权代码的衍生实现，则本项目整体应遵循 **GPLv3**。若确认所有代码均为独立实现，可调整为其他许可证。

## 致谢

- [Packer-Fuzzer](https://github.com/rtcatc/Packer-Fuzzer) — API 提取引擎设计参考（Apache 2.0）
- [jaysenwxapkg](https://github.com/jaysenwxapkg) — wxapkg 解包与解密逻辑参考
- [xkInfoScan](https://github.com/xkInfoScan) — 信息收集规则参考
- [jwt_tool](https://github.com/ticarpi/jwt_tool) — JWT 测试思路参考
- [wafw00f](https://github.com/EnableSecurity/wafw00f) — WAF 指纹规则参考
- [pydictor](https://github.com/LandGrey/pydictor) — 社工字典生成规则参考
- [ruoyi-scan](https://github.com/graynendo/ruoyi-scan) — 若依漏洞检测思路参考
- [APIKit](https://github.com/wyzxxz/APIKit) — API 文档发现思路参考
- [APKDeepLens](https://github.com/ARMOR-COMMUNITY/APKDeepLens) / [AppInfoScanner](https://github.com/kelvinBen/AppInfoScanner) — APK 分析思路参考
- [swagger-exp](https://github.com/lijiejie/swagger-exp) — Swagger 测试思路参考
- [Font Awesome 5](https://fontawesome.com/) — 界面图标
- [JADX](https://github.com/skylot/jadx) — APK 深度反编译（Apache-2.0，随包分发）

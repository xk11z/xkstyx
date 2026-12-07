// xkstyx 内置武器种子数据（功能驱动版）。
// 每个工具（tool）下挂若干功能模块（features），左侧功能树按 group 分组展示，
// 点击功能后右侧操作台根据 params 渲染参数表单，并生成 .NET 原生作业请求。
//
// 字段约定：
//   target: 'url' | 'ip' | 'domain' | 'none'，决定目标输入框与请求 target 字段
//   params: 目标之外的参数表单字段
//     type=text|number|select|checkbox|checkboxes|textarea|keyvalues；select 的 options=[[值, 文案]]
//     checkboxes 可用 dependsOn + optionsBy 按其他字段值联动选项
//     showWhen={ 字段key: [允许值] } 控制字段显示；keyvalues 为可增删的信息类型+值动态行
//     key=原生请求选项名；未提供 key 时由既有 flag 字段派生
//     advanced=true 时归入「高级参数」折叠区
const vulnscanUnauthorizedModules = [
  ['ftp', 'FTP'], ['jboss', 'JBoss'], ['solr', 'Solr'], ['weblogic', 'WebLogic'],
  ['ldap', 'LDAP'], ['redis', 'Redis'], ['nfs', 'NFS'], ['zookeeper', 'Zookeeper'],
  ['vnc', 'VNC'], ['elasticsearch', 'Elasticsearch'], ['jenkins', 'Jenkins'], ['kibana', 'Kibana'],
  ['ipc', 'IPC'], ['druid', 'Druid'], ['swaggerui', 'Swagger UI'], ['docker', 'Docker'],
  ['rabbitmq', 'RabbitMQ Management'], ['memcached', 'Memcached'], ['dubbo', 'Dubbo'],
  ['bt_phpmyadmin', '宝塔 phpMyAdmin'], ['rsync', 'Rsync'], ['kubernetes_api_server', 'Kubernetes API Server'],
  ['couchdb', 'CouchDB'], ['spring_boot_actuator', 'Spring Boot Actuator'], ['uwsgi', 'uWSGI'],
  ['thinkadmin_v6', 'ThinkAdmin V6'], ['php_fpm_fastcgi', 'PHP-FPM FastCGI'], ['mongodb', 'MongoDB'],
  ['jupyter_notebook', 'Jupyter Notebook'], ['apache_spark', 'Apache Spark'], ['docker_registry', 'Docker Registry'],
  ['hadoop_yarn', 'Hadoop YARN'], ['kong', 'Kong'], ['wordpress', 'WordPress'], ['zabbix', 'Zabbix'],
  ['activemq', 'ActiveMQ'], ['harbor', 'Harbor'], ['atlassian_crowd', 'Atlassian Crowd']
];
const vulnscanWeakPasswordModules = [
  ['ftp', 'FTP'], ['ssh', 'SSH'], ['telnet', 'Telnet'], ['tomcat', 'Tomcat'], ['mysql', 'MySQL'],
  ['mongodb', 'MongoDB'], ['rdp', 'RDP'], ['smb', 'SMB'], ['vnc', 'VNC'], ['imap', 'IMAP'],
  ['pop3', 'POP3'], ['sqlserver', 'SQL Server'], ['weblogic', 'WebLogic'], ['svn', 'SVN'],
  ['redis', 'Redis'], ['memcached', 'Memcached'], ['elasticsearch', 'Elasticsearch']
];
const vulnscanAllModules = [...new Map(
  [...vulnscanUnauthorizedModules, ...vulnscanWeakPasswordModules].map(item => [item[0], item])
).values()];
const vulnscanModuleOptions = {
  unauthorized: [['all', '全部'], ...vulnscanUnauthorizedModules],
  weakpass: [['all', '全部'], ...vulnscanWeakPasswordModules],
  all: [['all', '全部'], ...vulnscanAllModules]
};
const socialDictFieldOptions = [
  ['cname', '中文全拼'], ['ename', '英文名'], ['sname', '简拼'], ['birth', '生日 YYYYMMDD'],
  ['usedpwd', '曾用密码'], ['phone', '手机号'], ['uphone', '曾用手机号'], ['hphone', '座机号'],
  ['email', '邮箱'], ['postcode', '邮编'], ['nickname', '昵称'], ['idcard', '身份证号'],
  ['jobnum', '工号 / 学号'], ['otherdate', '其他日期 YYYYMMDD'], ['usedchar', '常用字符']
];

window.BUILTIN_SEED = {
  version: 5,
  tools: [
    {
      key: 'xkinfoscan',
      name: 'xkinfoscan 信息收集引擎',
      icon: 'fa-satellite-dish',
      badge: '.NET 原生化',
      category: '信息收集与侦察',
      description:
        '多功能网络信息扫描工具，覆盖 Web 侦察、API 测试、漏洞检测与利用、信息收集、Webshell 与内存马生成。左侧选择具体功能，右侧填写参数后启动。',
      features: [
        // ---------------- Web 侦察 ----------------
        {
          id: 'dir', name: '目录扫描', icon: 'fa-folder-open', group: 'Web 侦察',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '对目标站点进行目录与敏感路径爆破，支持自定义请求方法与线程数。',
          params: [
            { flag: '--module', key: 'module', label: '字典模块', type: 'select', value: 'tophigh', options: [['tophigh', 'tophigh 高频路径'], ['shell', 'shell'], ['dir', 'dir'], ['asp', 'asp'], ['aspx', 'aspx'], ['php', 'php'], ['py', 'py'], ['sql', 'sql'], ['pl', 'pl'], ['cgi', 'cgi'], ['cfm', 'cfm'], ['thinkphp', 'thinkphp'], ['jsp', 'jsp'], ['mdb', 'mdb'], ['fck', 'fck'], ['springboot', 'springboot'], ['backup', 'backup'], ['wordpress', 'wordpress'], ['phpmyadmin', 'phpmyadmin'], ['phpcms', 'phpcms'], ['discuz', 'discuz'], ['dedecms', 'dedecms'], ['ecshop', 'ecshop'], ['ewebeditor', 'ewebeditor'], ['empire', 'empire'], ['mdir', 'mdir 大字典'], ['masp', 'masp 大字典'], ['maspx', 'maspx 大字典'], ['mjsp', 'mjsp 大字典'], ['mmdb', 'mmdb 大字典'], ['mfck', 'mfck 大字典'], ['mphp', 'mphp 大字典']] },
            { flag: '-m', key: 'm', label: '请求方法', type: 'select', value: 'get', options: [['get', 'GET'], ['head', 'HEAD'], ['post', 'POST']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--timeout', key: 'timeout', label: '单请求超时（秒）', type: 'number', value: 5, min: 1, max: 30, advanced: true }
          ]
        },
        {
          id: 'cms', name: 'CMS 指纹识别', icon: 'fa-fingerprint', group: 'Web 侦察',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '识别目标站点使用的 CMS 及版本，提供详细 / 快速 / 深度 / 极速四种模式。',
          params: [
            { flag: '--cms-mode', label: '识别模式', type: 'select', value: 'rapid', options: [['json', 'json 详细(含版本)'], ['rapid', 'rapid 快速'], ['holdsword', 'holdsword 深度(插件)'], ['fast', 'fast 极速']] }
          ]
        },
        {
          id: 'webscan', name: 'API 提取', icon: 'fa-plug', group: 'API 测试',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '从页面与 JS 中提取 API 接口、请求参数、关联域名与敏感信息，可选 API 路径推测。',
          params: [
            { flag: '--webscan-mode', key: 'webscan-mode', label: '提取引擎', type: 'select', value: 'apifinder', options: [['apifinder', 'APIFinder API/敏感信息'], ['jsfinder', 'JSFinder URL/子域名'], ['packer', 'Packer 打包接口提取']] },
            { flag: '--scan-mode', key: 'scan-mode', label: '爬取方式', type: 'select', value: 'simple', options: [['simple', 'simple 当前页面及关联JS'], ['deep', 'deep 递归爬取']] },
            { flag: '--depth', key: 'depth', label: '递归深度', type: 'number', value: 3, min: 1, max: 5 },
            { flag: '--cookie', key: 'cookie', label: '请求 Cookie', type: 'text', value: '', placeholder: '可选', advanced: true },
            { flag: '--bruteforce', key: 'bruteforce', label: 'API 路径推测（APIFinder）', type: 'checkbox', value: false, advanced: true },
            { flag: '--delay', key: 'delay', label: '请求间隔（毫秒）', type: 'number', value: 0, min: 0, max: 60000, advanced: true },
            { flag: '--max-pages', key: 'max-pages', label: '最大页面数', type: 'number', value: 100, min: 1, max: 1000, advanced: true }
          ]
        },
        {
          id: 'wxapkg', name: '小程序解包', icon: 'fa-download', group: '小程序测试',
          target: 'url', targetLabel: 'wxapkg 文件或目录路径', targetPlaceholder: 'C:\\path\\to\\app.wxapkg',
          desc: '解包微信小程序 wxapkg（含 V1MMWX 加密包），提取 API 接口、请求参数与敏感信息，全部本地进程内完成。',
          params: [
            { flag: '--appid', key: 'appid', label: '小程序 AppID', type: 'text', value: '', placeholder: 'wx 开头的 18 位标识，加密包必需' },
            { flag: '--out', key: 'out', label: '解包输出目录', type: 'text', value: '', placeholder: '留空输出到作业目录', advanced: true },
            { flag: '--online', key: 'online', label: '在线查询小程序信息', type: 'checkbox', value: true, advanced: true },
            { flag: '--threads', key: 'threads', label: '并发线程数', type: 'number', value: 4, min: 1, max: 32, advanced: true },
            { flag: '--api-regex', key: 'api-regex', label: '自定义 API 正则', type: 'text', value: '', placeholder: '留空使用内置规则', advanced: true },
            { flag: '--sensitive-regex', key: 'sensitive-regex', label: '自定义敏感信息正则', type: 'text', value: '', placeholder: '留空使用内置 7 类规则', advanced: true }
          ]
        },
        {
          id: 'apkscan', name: 'APK 安全分析', icon: 'fa-mobile-alt', group: '其他工具',
          target: 'url', targetLabel: 'APK 文件或 Smali 目录路径', targetPlaceholder: 'C:\\path\\to\\app.apk 或脱壳后的 Smali 目录',
          desc: '原生静态分析 APK 或脱壳后的 Smali 目录：解析 AndroidManifest（包名/版本/权限/导出组件/可调试/备份/明文流量）、签名证书与加固壳；提取 URL/IP/域名/邮箱/手机号/身份证/银行卡/AK-SK/私钥/JWT/数据库连接；识别常见第三方 SDK；按 OWASP Mobile 输出安全审计（WebView、SSL、动态加载、弱加密、存储、日志、Intent 等）。输出 CSV 与 HTML 报告。不依赖 Python/Java/adb。',
          params: [
            { flag: '--input', key: 'input', label: '输入类型', type: 'select', value: 'auto', options: [['auto', '自动识别'], ['apk', 'APK 文件/目录'], ['smali', 'Smali 目录（脱壳后）']] },
            { flag: '--modules', key: 'modules', label: '检测项', type: 'checkboxes', value: 'all', options: [['all', '全部'], ['info', '基本信息/签名/加固'], ['secrets', '敏感信息提取'], ['audit', '安全审计']] },
            { flag: '--deep', key: 'deep', label: 'JADX 深度反编译（内置，较慢）', type: 'checkbox', value: false },
            { flag: '--jadx', key: 'jadx', label: '自定义 JADX 路径', type: 'text', value: '', placeholder: '留空使用内置 Tools\\jadx\\bin\\jadx.bat', advanced: true }
          ]
        },
        {
          id: 'waf', name: 'WAF 检测与绕过', icon: 'fa-shield-alt', group: 'Web 侦察',
          target: 'url', targetLabel: '目标 URL（tamper 模式可留空）', targetPlaceholder: 'https://example.com',
          desc: '原生识别目标 WAF 类型，或对 payload 进行链式改写 / 绕过测试，不调用外部程序。',
          params: [
            { flag: '--waf-mode', key: 'waf-mode', label: '模式', type: 'select', value: 'identify', options: [['identify', 'identify WAF识别'], ['tamper', 'tamper payload改写'], ['bypass', 'bypass WAF绕过'], ['probe', 'probe 主动探测（需授权）']] },
            { flag: '--attack-type', key: 'attack-type', label: '攻击载荷类型', type: 'select', value: 'sqli', options: [['sqli', 'SQL 注入'], ['xss', 'XSS'], ['lfi', '文件包含 / 目录遍历']] },
            { flag: '--payload', key: 'payload', label: '自定义 Payload', type: 'text', value: '', placeholder: '留空按攻击类型生成' },
            { flag: '--tampers', key: 'tampers', label: 'Tamper 链', type: 'text', value: '', placeholder: '如 space2comment,uppercase；bypass 留空测试全部' },
            { flag: '--timeout', key: 'timeout', label: '请求超时（秒）', type: 'number', value: 10, min: 1, max: 300 },
            { flag: '--strategy', key: 'strategy', label: '变换策略（-1 随机）', type: 'number', value: -1, min: -1, max: 10, advanced: true },
            { flag: '--variant', key: 'variant', label: 'XSS 向量变体', type: 'number', value: 0, min: 0, max: 5, advanced: true },
            { flag: '--chunk-size', key: 'chunk-size', label: '分块大小', type: 'number', value: 4, min: 1, max: 1024, advanced: true },
            { flag: '--charset', key: 'charset', label: 'EBCDIC 字符集', type: 'select', value: 'IBM037', options: [['IBM037', 'IBM037'], ['IBM500', 'IBM500'], ['IBM875', 'IBM875'], ['cp1026', 'cp1026']], advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认 probe 主动探测已获授权', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'water', name: '水洞', icon: 'fa-tint', group: 'Web 侦察',
          target: 'url', targetLabel: '目标地址', targetPlaceholder: 'https://example.com',
          desc: '检测项：响应头缺失（X-Frame-Options / CSP / XCTO / HSTS / Cookie HttpOnly、Secure、SameSite）、版本与组件泄露（Server、X-Powered-By、jQuery / Vue / React 等）、传输安全（未启用 HTTPS、SSL 证书过期 / 自签名 / 域名不匹配）、不安全 HTTP 方法（OPTIONS / TRACE）、目录列表、Swagger / API 文档、Spring Actuator、默认页与测试页、robots / sitemap、CORS 任意源、主机头注入、Source Map 源码泄露、JWT 弱算法、敏感数据 GET 传输、报错页路径与中间件信息。',
          params: [
            { flag: '--path', key: 'path', label: '检测路径', type: 'text', value: '/', advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 30, advanced: true }
          ]
        },
        {
          id: 'swagger', name: 'Swagger 接口测试', icon: 'fa-book', group: 'API 测试',
          target: 'url', targetLabel: '目标地址', targetPlaceholder: 'https://example.com 或 https://example.com/v2/api-docs',
          desc: '自动发现 Swagger / OpenAPI 文档（含 /api、/api/v2、/v2 等常见前缀，递归 swagger-resources，并跟随 http 到 https 跳转），解析接口与参数并填充占位值，对 GET / POST / PUT 接口发起一次探测，识别未授权访问、// 路径认证绕过与 url / path 等敏感参数。',
          params: [
            { flag: '--doc-path', key: 'doc-path', label: '文档路径', type: 'text', value: '', placeholder: '可选，留空自动探测常见文档路径', advanced: true },
            { flag: '-t', key: 't', label: '并发接口数', type: 'number', value: 5, min: 1, max: 20 },
            { flag: '--max-api', key: 'max-api', label: '最多测试接口数', type: 'number', value: 100, min: 1, max: 500, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 30, advanced: true }
          ]
        },
        {
          id: 'bypass403', name: '403 绕过检测', icon: 'fa-unlock', group: 'Web 侦察',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com/admin',
          desc: '针对返回 403 的路径尝试多种绕过技术（改方法、改路径、加 Header 等）。',
          params: [
            { flag: '--path', key: 'path', label: '检测路径', type: 'text', value: '', placeholder: '留空使用目标 URL 中的路径，如 /admin' }
          ]
        },

        // ---------------- 漏洞检测与利用 ----------------
        {
          id: 'poc', name: 'POC 漏洞检测', icon: 'fa-bug', group: '漏洞检测与利用',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '按类别检测 Web 应用 / 框架 / 中间件 / 端口服务 / 红队 OA 漏洞；利用动作需单独选择并确认。',
          params: [
            { flag: '--poc-mode', key: 'poc-mode', label: '检测类别', type: 'select', value: 'web', options: [['web', 'web Web应用'], ['framework', 'framework 框架'], ['middleware', 'middleware 中间件'], ['port', 'port 端口服务'], ['redteam', 'redteam 红队/OA']] },
            { flag: '--action', key: 'action', label: '执行动作', type: 'select', value: 'verify', options: [['verify', '仅检测'], ['attack', '检测后利用']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--rule', key: 'rule', label: '指定规则', type: 'text', value: '', placeholder: '留空为全部；可填规则 ID', advanced: true },
            { flag: '--command', key: 'command', label: '利用参数/命令', type: 'text', value: '', placeholder: '仅需要命令的规则使用', advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认在已授权目标执行利用', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'ruoyi', name: '若依漏洞检测', icon: 'fa-cogs', group: '漏洞检测与利用',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com 或 https://example.com/portal',
          desc: '针对若依（RuoYi / RuoYi-Vue / RuoYi-Cloud / Plus）的指纹识别与专项检测：未授权访问、Druid / Nacos 弱口令、后台默认口令、SQL 报错与时间盲注、任意文件读取、Thymeleaf SSTI、Shiro 特征、Spring 生态暴露（heapdump / Jolokia / H2）、无害上传探测、越权接口探测。RCE 支持两档：rce 为按作者逻辑的无害验证（代码生成 SSTI 求值、定时任务编辑未授权、Actuator env 可写）；rceexec 会向模板与定时任务接口提交真实命令执行载荷，用于授权靶场判断 RCE 能否真正达成。另集成信息泄露/配置（备份、.env、.git、SourceMap、目录遍历、CORS、TRACE）、中间件与 Spring 生态未授权（Redis、MinIO、RocketMQ、SBA、Config、Data REST、trace）、Spring RCE 前置（Gateway/Cloud Function/Spring4Shell/Jolokia/H2）、若依目录扫描、盲 SSRF/XXE（需回连地址）、JeecgBoot 与芋道专项。',
          params: [
            { flag: '--modules', key: 'modules', label: '检测项', type: 'checkboxes', value: 'all', options: [['all', '全部只读项'], ['fingerprint', '指纹与版本'], ['unauth', '未授权访问'], ['sqli', 'SQL 注入'], ['blindtime', 'SQL 时间盲注'], ['fileread', '任意文件读取'], ['ssti', 'Thymeleaf SSTI'], ['extended', 'Spring 生态暴露'], ['shiro', 'Shiro 特征'], ['leak', '信息泄露/配置'], ['druid', 'Druid 弱口令'], ['defaultpwd', '后台默认口令'], ['nacos', 'Nacos 弱口令'], ['upload', '无害上传探测'], ['rce', 'RCE 无害验证'], ['rceexec', 'RCE 实际执行验证'], ['springrce', 'Spring RCE 前置验证'], ['authz', '越权接口探测'], ['middleware', '中间件/生态未授权'], ['dirscan', '若依目录扫描'], ['blind', '盲 SSRF/XXE（带回连）'], ['jeecg', 'JeecgBoot 专项'], ['yudao', '芋道专项']] },
            { flag: '--cookie', key: 'cookie', label: 'Cookie（登录态，可选）', type: 'text', value: '', placeholder: 'Admin-Token=...; JSESSIONID=...' },
            { flag: '--cmd', key: 'cmd', label: 'RCE 执行命令', type: 'text', value: 'id', placeholder: '仅 rceexec/springrce 使用，默认 id', advanced: true },
            { flag: '--callback', key: 'callback', label: '盲检测回连地址', type: 'text', value: '', placeholder: '仅 blind 使用，如 http://dnslog/xxx', advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 60, advanced: true },
            { flag: '--verbose', key: 'verbose', label: '记录全部请求失败详情', type: 'checkbox', value: false, advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认已获授权（口令尝试 / RCE 执行）', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'apidoc', name: 'API 文档发现与未授权检测', icon: 'fa-sitemap', group: 'API 测试',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com 或 https://example.com/graphql',
          desc: '基于 APIKit 思路的 API 文档发现与未授权检测：GraphQL introspection 探测并导出 schema（query/mutation 字段清单）、SOAP WSDL 操作解析、REST WADL 资源解析、Spring Actuator _links 端点枚举；勾选未授权测试后对发现的 GraphQL 与 Actuator 端点批量发起匿名访问验证。',
          params: [
            { flag: '--modules', key: 'modules', label: '检测项', type: 'checkboxes', value: 'all', options: [['all', '全部只读项'], ['graphql', 'GraphQL introspection'], ['wsdl', 'SOAP WSDL'], ['wadl', 'REST WADL'], ['actuator', 'Actuator 端点枚举'], ['unauth', '未授权访问测试']] },
            { flag: '--cookie', key: 'cookie', label: 'Cookie（可选）', type: 'text', value: '', placeholder: 'SESSION=...; token=...' },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 60, advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认已获授权（未授权测试）', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'apibatch', name: 'API 批量测试', icon: 'fa-tasks', group: 'API 测试',
          target: 'none',
          desc: '批量测试 FindSomething / 雪瞳等工具导出的接口清单：粘贴多行 URL 或填写导出文件路径（txt / csv / json），可选 Base URL 拼接相对路径；对每个接口做匿名、登录态、对照账号三次请求，判定未授权可访问、越权可疑、需鉴权、登录墙、服务端错误，并识别响应中的手机号、身份证、邮箱、密钥、云 AK、JWT。支持 GET / POST / PUT / PATCH / HEAD / OPTIONS，POST/PUT/PATCH 可携带 JSON/表单请求体，并支持附加请求头（如 Authorization、X-Token），自动处理 {id}/:id 占位符，支持并发与 CSV 导出。',
          params: [
            { flag: '--list', key: 'list', label: '接口清单（每行一个 URL，或导出文件路径）', type: 'textarea', value: '', rows: 8, placeholder: 'https://api.example.com/user/list\n/api/user/{id}\nC:\\path\\urls.txt' },
            { flag: '--base', key: 'base', label: 'Base URL（可选）', type: 'text', value: '', placeholder: 'https://api.example.com；不填则按清单原始地址' },
            { flag: '--cookie', key: 'cookie', label: '登录态 Cookie（可选，未授权对比）', type: 'text', value: '', placeholder: 'SESSION=...; token=...' },
            { flag: '--cookie2', key: 'cookie2', label: '对照账号 Cookie（可选，越权对比）', type: 'text', value: '', placeholder: '第二个低权限账号 Cookie' },
            { flag: '--body', key: 'body', label: '请求体（POST/PUT/PATCH）', type: 'textarea', value: '', rows: 4, placeholder: '{"token":"aa","islogin":1}' },
            { flag: '--content-type', key: 'content-type', label: 'Content-Type', type: 'select', value: 'application/json', options: [['application/json', 'application/json'], ['application/x-www-form-urlencoded', 'x-www-form-urlencoded'], ['text/plain', 'text/plain'], ['application/xml', 'application/xml']] },
            { flag: '--headers', key: 'headers', label: '额外请求头（每行 Name: Value）', type: 'textarea', value: '', rows: 3, placeholder: 'Authorization: Bearer xxx\nX-Token: aa' },
            { flag: '--method', key: 'method', label: '请求方法', type: 'select', value: 'GET', options: [['GET', 'GET'], ['POST', 'POST'], ['PUT', 'PUT'], ['PATCH', 'PATCH'], ['HEAD', 'HEAD'], ['OPTIONS', 'OPTIONS']] },
            { flag: '--sensitive', key: 'sensitive', label: '识别响应敏感信息', type: 'checkbox', value: true },
            { flag: '--placeholder', key: 'placeholder', label: '占位符替换值', type: 'text', value: '1', advanced: true },
            { flag: '--concurrency', key: 'concurrency', label: '并发数', type: 'number', value: 8, min: 1, max: 32, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 60, advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认已获授权（批量请求）', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'vulnscan', name: '常规漏洞扫描', icon: 'fa-exclamation-triangle', group: '漏洞检测与利用',
          target: 'url', targetLabel: '目标 URL 或 IP', targetPlaceholder: 'https://example.com 或 192.168.1.1',
          desc: '未授权访问、弱密码等常规漏洞扫描，支持主动 / 被动模式及单 IP / C / B / A 段。',
          params: [
            { flag: '--vuln-type', key: 'vuln-type', label: '漏洞类型', type: 'select', value: 'unauthorized', options: [['unauthorized', '未授权访问'], ['weakpass', '弱密码'], ['all', '全部']] },
            { flag: '--custom-port', key: 'custom-port', label: '自定义端口（勾选后启用）', type: 'checkbox', value: false },
            { flag: '--port', key: 'port', label: '自定义端口号', type: 'number', value: 80, min: 1, max: 65535 },
            { flag: '--scan-mode', key: 'scan-mode', label: '扫描模式', type: 'select', value: 'active', options: [['active', '主动协议验证'], ['passive', '被动服务识别']] },
            { flag: '--range', key: 'range', label: '目标范围', type: 'select', value: 'single', options: [['single', '单个 IP'], ['cidr', 'C 段'], ['b', 'B 段'], ['a', 'A 段']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--modules', key: 'modules', label: '检测项', type: 'checkboxes', value: 'all', dependsOn: 'vuln-type', optionsBy: vulnscanModuleOptions },
            { flag: '--timeout', key: 'timeout', label: '协议超时（秒）', type: 'number', value: 5, min: 1, max: 300, advanced: true },
            { flag: '--verbose', key: 'verbose', label: '记录未发现与错误详情', type: 'checkbox', value: false, advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认大范围或弱密码主动检测已获授权', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'jwt', name: 'JWT 安全测试', icon: 'fa-id-card', group: '漏洞检测与利用',
          target: 'none',
          desc: '解析 JWT 并检测 alg=none、空签名、弱 HMAC 密钥、kid 注入、过期时间等弱点；支持共模恢复 RSA 公钥、jku 远端密钥注入与托管命令、内联 JWKS、RS/HS 混淆、Psychic 签名等攻击构造。自签名向量自动续期过期 exp；爆破支持 UTF-8/Base64/Hex/MD5/16MD5/ALL 与 11.5 万行内置字典，并可导出 Burp Intruder 字典。全部在 .NET 进程内完成。',
          params: [
            { flag: '--jwt', key: 'jwt', label: 'JWT Token', type: 'text', value: '', placeholder: 'eyJ... 可直接粘贴完整 Authorization 头' },
            { flag: '--jwt2', key: 'jwt2', label: '第二个 RS256 Token（共模攻击）', type: 'text', value: '', placeholder: '同一 RSA 私钥、不同 Header/Payload；支持 e=3/5/17/65537，后者计算较慢', advanced: true },
            { flag: '--mode', key: 'mode', label: '执行模式', type: 'select', value: 'analyze', options: [['analyze', '解析与攻击构造（离线）'], ['crack', 'HMAC 弱密钥爆破'], ['verify', '公钥 / JWKS 验证签名'], ['send', '发送测试 Token']] },
            { flag: '--full-check', key: 'full-check', label: '一键全检测（覆盖单项攻击选择）', type: 'checkbox', value: false },
            { flag: '--exploit', key: 'exploit', label: '攻击类型', type: 'select', value: 'all', options: [['all', '全部'], ['a', 'alg=none 四变体'], ['n', 'null 签名'], ['b', '空密钥'], ['k', 'RS/HS 密钥混淆'], ['i', '内联 JWKS + kid 注入'], ['s', 'jku 远端密钥注入'], ['p', 'Psychic 签名'], ['c', '共模恢复 + RS/HS 混淆']], advanced: true },
            { flag: '--claim', key: 'claim', label: '注入声明', type: 'text', value: '', placeholder: '如 role=admin', advanced: true },
            { flag: '--header-json', key: 'header-json', label: '自定义 Header JSON', type: 'text', value: '', placeholder: '留空用原 Header，如 {"alg":"HS256","typ":"JWT"}', advanced: true },
            { flag: '--payload-json', key: 'payload-json', label: '自定义 Payload JSON', type: 'text', value: '', placeholder: '留空用原 Payload，如 {"sub":"1","role":"admin"}', advanced: true },
            { flag: '--sign-alg', key: 'sign-alg', label: '重新签名算法', type: 'select', value: '', options: [['', '不重签'], ['HS256', 'HS256'], ['HS384', 'HS384'], ['HS512', 'HS512'], ['RS256', 'RS256'], ['RS384', 'RS384'], ['RS512', 'RS512'], ['ES256', 'ES256'], ['ES384', 'ES384'], ['none', 'none']], advanced: true },
            { flag: '--sign-key', key: 'sign-key', label: '签名密钥 / 私钥 PEM', type: 'text', value: '', placeholder: 'HMAC 密钥，或 RSA/ECDSA 私钥 PEM 路径或内容', advanced: true },
            { flag: '--url', key: 'url', label: '目标 URL（send 模式）', type: 'text', value: '', placeholder: 'https://example.com/api/me' },
            { flag: '--send-in', key: 'send-in', label: 'Token 位置', type: 'select', value: 'header', options: [['header', 'Authorization 头'], ['cookie', 'Cookie']], advanced: true },
            { flag: '--header-name', key: 'header-name', label: 'Header 名称', type: 'text', value: 'Authorization', advanced: true },
            { flag: '--header-prefix', key: 'header-prefix', label: 'Header 前缀', type: 'text', value: 'Bearer ', advanced: true },
            { flag: '--cookie-name', key: 'cookie-name', label: 'Cookie 名称', type: 'text', value: 'jwt', advanced: true },
            { flag: '--cookie', key: 'cookie', label: '附加 Cookie', type: 'text', value: '', placeholder: 'PHPSESSID=xxx', advanced: true },
            { flag: '--canary', key: 'canary', label: '成功关键词', type: 'text', value: '', placeholder: '如 Welcome / dashboard', advanced: true },
            { flag: '--pubkey', key: 'pubkey', label: '公钥 PEM（路径或内容）', type: 'text', value: '', placeholder: '用于 RS/HS 混淆与签名验证', advanced: true },
            { flag: '--jwks', key: 'jwks', label: 'JWKS 文件', type: 'text', value: '', placeholder: '本地 JWKS JSON 路径，用于验证', advanced: true },
            { flag: '--jwks-url', key: 'jwks-url', label: 'jku / JWKS 托管地址', type: 'text', value: '', placeholder: 'jku 注入时必填，如 http://your.host:8000/jwks.json', advanced: true },
            { flag: '--wordlist', key: 'wordlist', label: '额外字典文件', type: 'text', value: '', placeholder: 'crack 模式可选，先跑 11.5 万行内置字典再跑此文件', advanced: true },
            { flag: '--secret', key: 'secret', label: '指定密钥', type: 'text', value: '', placeholder: '已知密钥时直接校验，按下方编码解码', advanced: true },
            { flag: '--secret-mode', key: 'secret-mode', label: '密钥编码', type: 'select', value: 'UTF-8', options: [['UTF-8', 'UTF-8 原始字节'], ['Base64', 'Base64 / Base64URL 解码'], ['Hex', 'Hex 解码'], ['MD5', 'MD5 小写 Hex 字符串'], ['16MD5', '16 位 MD5（第 8-24 位）'], ['ALL', 'ALL（依次尝试五种）']], advanced: true },
            { flag: '--burp-export', key: 'burp-export', label: '导出 Burp Intruder 字典（一行一个 Token）', type: 'checkbox', value: false, advanced: true },
            { flag: '--delay', key: 'delay', label: '发送间隔（毫秒）', type: 'number', value: 0, min: 0, max: 5000, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 60, advanced: true },
            { flag: '--confirm', key: 'confirm', label: '确认已获授权发送测试 Token', type: 'checkbox', value: false }
          ]
        },
        {
          id: 'infoleak', name: '信息泄露扫描', icon: 'fa-file-contract', group: '漏洞检测与利用',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '检测备份文件、配置文件、敏感目录等信息泄露，支持基础 / 深度 / 全面三档。',
          params: [
            { flag: '--info-mode', label: '扫描模式', type: 'select', value: 'full', options: [['basic', 'basic 基础'], ['deep', 'deep 深度'], ['full', 'full 全面']] },
            { flag: '-t', label: '线程数', type: 'number', value: 10, min: 1, max: 100 }
          ]
        },
        {
          id: 'leakattack', name: '信息泄露攻击', icon: 'fa-user-secret', group: '漏洞检测与利用',
          target: 'url', targetLabel: '目标 URL', targetPlaceholder: 'https://example.com',
          desc: '针对 SVN / Git / .DS_Store 等泄露进行深度利用与源码还原。',
          params: [
            { flag: '--mode', key: 'mode', label: '泄露类型', type: 'select', value: 'svn', options: [['svn', 'SVN 源码恢复'], ['git', 'Git 对象恢复'], ['ds_store', '.DS_Store 递归恢复']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 30 }
          ]
        },
        {
          id: 'upload', name: '文件上传漏洞扫描', icon: 'fa-file-upload', group: '漏洞检测与利用',
          target: 'url', targetLabel: '上传页面 URL', targetPlaceholder: 'https://example.com/upload.html',
          desc: '自动或手动检测文件上传漏洞，支持扩展名探测、payload 模板与代码执行入口检测。',
          params: [
            { flag: '--upload-mode', label: '扫描模式', type: 'select', value: 'auto', options: [['auto', 'auto 自动检测表单'], ['manual', 'manual 手动指定表单']] },
            { flag: '--input-name', label: '文件框 name', type: 'text', value: '', placeholder: 'manual: 如 image', advanced: true },
            { flag: '--form-action', label: '表单 action', type: 'text', value: '', placeholder: 'manual: 如 upload.php', advanced: true },
            { flag: '--post-data', label: '额外 POST 数据', type: 'text', value: '', placeholder: 'key1=value1&key2=value2', advanced: true },
            { flag: '--cookies', label: '请求 Cookie', type: 'text', value: '', placeholder: 'PHPSESSID=xxx', advanced: true },
            { flag: '--not-regex', label: '失败正则', type: 'text', value: '', placeholder: 'upload failed', advanced: true },
            { flag: '--true-regex', label: '成功正则', type: 'text', value: '', placeholder: 'successfully uploaded', advanced: true },
            { flag: '--uploads-path', label: '上传目录路径', type: 'text', value: '', placeholder: '/uploads/', advanced: true },
            { flag: '--legit-extensions', label: '合法扩展名', type: 'text', value: '', placeholder: 'jpg,png,bmp', advanced: true },
            { flag: '--upload-template', label: 'payload 模板', type: 'select', value: '', options: [['', '自动'], ['phpinfo', 'phpinfo'], ['nastygif', 'nastygif'], ['nastyjpg', 'nastyjpg'], ['basicjsp', 'basicjsp']], advanced: true },
            { flag: '--code-exec-pattern', label: '代码执行URL模式', type: 'text', value: '', placeholder: '/uploads/$captGroup$', advanced: true },
            { flag: '--file-size', label: '文件大小(KB)', type: 'number', value: 10, advanced: true },
            { flag: '--n-extensions', label: '最大扩展名数', type: 'number', value: 100, advanced: true },
            { flag: '--skip-recon', label: '跳过扩展名探测', type: 'checkbox', value: false, advanced: true },
            { flag: '--detect-all', label: '检测所有执行入口', type: 'checkbox', value: false, advanced: true },
            { flag: '--random-ua', label: '随机 User-Agent', type: 'checkbox', value: false, advanced: true },
            { flag: '--use-advanced-mime', label: '高级 MIME 映射', type: 'checkbox', value: false, advanced: true }
          ]
        },
        {
          id: 'lfi', name: '文件包含漏洞扫描', icon: 'fa-file-code', group: '漏洞检测与利用',
          target: 'url', targetLabel: '带参数 URL', targetPlaceholder: 'http://example.com/page.php?file=index',
          desc: '检测 LFI / RFI / 目录遍历，支持遍历深度、编码、终止字符、伪 Shell 等高级选项。',
          params: [
            { flag: '--lfi-depth', label: '遍历深度', type: 'number', value: 5 },
            { flag: '--lfi-payload', label: 'payload 文件', type: 'text', value: '', placeholder: '/etc/passwd (空=目录遍历)' },
            { flag: '--lfi-keyword', label: '响应关键词', type: 'text', value: '', placeholder: 'root' },
            { flag: '--lfi-tchar', label: '终止字符', type: 'select', value: '', options: [['', '无'], ['%00', '%00'], ['?', '?']], advanced: true },
            { flag: '--lfi-urlencode', label: 'URL编码级别', type: 'select', value: '0', options: [['0', '0 不编码'], ['1', '1 单次'], ['2', '2 双重']], advanced: true },
            { flag: '--lfi-b64', label: 'PHP base64 编码', type: 'checkbox', value: false, advanced: true },
            { flag: '--lfi-cmd', label: '命令执行检测', type: 'text', value: '', placeholder: 'whoami', advanced: true },
            { flag: '--lfi-shell', label: '伪 Shell 类型', type: 'select', value: '', options: [['', '不启用'], ['simple', 'simple'], ['expect', 'expect'], ['input', 'input']], advanced: true },
            { flag: '--command', key: 'command', label: '伪 Shell 单次动作', type: 'text', value: '', placeholder: '文件路径或远程命令；留空仅扫描', advanced: true },
            { flag: '--lfi-param', key: 'lfi-param', label: '伪 Shell 参数名', type: 'text', value: '', placeholder: '如 file', advanced: true },
            { flag: '--cookies', key: 'cookies', label: '请求 Cookie', type: 'text', value: '', placeholder: 'PHPSESSID=xxx', advanced: true },
            { flag: '--lfi-verb', label: '请求方法', type: 'select', value: 'GET', options: [['GET', 'GET'], ['POST', 'POST']], advanced: true },
            { flag: '--lfi-post-params', label: 'POST 参数', type: 'text', value: '', placeholder: 'a=1,b=2', advanced: true }
          ]
        },

        // ---------------- 信息收集 ----------------
        {
          id: 'ip', name: 'IP 信息收集', icon: 'fa-network-wired', group: '信息收集',
          target: 'ip', targetLabel: '目标 IP', targetPlaceholder: '192.168.1.1',
          desc: '在 .NET 进程内收集 IP 基础信息、关联域名、RDAP、Web 服务、地理位置与常见端口。',
          params: [
            { flag: '--ip-mode', key: 'mode', label: '收集模块', type: 'select', value: 'full', options: [['base', 'base 基础信息'], ['domain', 'domain 域名关联'], ['rdap', 'rdap 注册信息'], ['web_discovery', 'web_discovery Web服务'], ['geo', 'geo 地理信息'], ['port_scan', 'port_scan 端口扫描'], ['full', 'full 综合(全部)']] },
            { flag: '--range', key: 'range', label: '扫描范围', type: 'select', value: 'single', options: [['single', 'single 单 IP'], ['cidr', 'cidr C 段（255 个地址）'], ['b', 'b B 段（65025 个地址）'], ['a', 'a A 段（16581375 个地址）']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--rate', key: 'rate', label: '地址速率（个/秒，0 不限）', type: 'number', value: 0, min: 0, max: 5000 },
            { flag: '--timeout', key: 'timeout', label: '网络超时（秒）', type: 'number', value: 5, min: 1, max: 30, advanced: true },
            { flag: '--max-records', key: 'max_records', label: '界面最大记录数', type: 'number', value: 10000, min: 100, max: 100000, advanced: true },
            { flag: '--ports', key: 'ports', label: '端口列表（可选）', type: 'text', value: '', placeholder: '例如 80,443,8080；留空使用常见端口', advanced: true },
            { flag: '--web-ports', key: 'web_ports', label: 'Web 端口（可选）', type: 'text', value: '', placeholder: '留空使用常见 Web 端口', advanced: true }
          ]
        },
        {
          id: 'domain', name: '域名信息查询', icon: 'fa-sitemap', group: '信息收集',
          target: 'domain', targetLabel: '目标域名', targetPlaceholder: 'example.com',
          desc: '在 .NET 进程内查询 WHOIS/RDAP、DNS Wire/DoH、子域名、CDN 与源站候选。',
          params: [
            { flag: '--domain-mode', key: 'mode', label: '查询模块', type: 'select', value: 'all', options: [['whois', 'whois 注册信息'], ['ip', 'ip（含 CDN 检测/绕过）'], ['dns', 'dns 记录'], ['subdomain', 'subdomain 子域名'], ['cert', 'cert 证书详情'], ['port', 'port 端口扫描'], ['icp', 'icp 备案查询'], ['all', 'all 基础全部']] },
            { flag: '-t', key: 't', label: '线程数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--timeout', key: 'timeout', label: '网络超时（秒）', type: 'number', value: 8, min: 1, max: 60, advanced: true },
            { flag: '--bypass', key: 'bypass', label: '检测到 CDN 时查询源站候选', type: 'checkbox', value: true, advanced: true }
          ]
        },
        {
          id: 'track', name: '信息追踪 GhostTracker', icon: 'fa-crosshairs', group: '信息收集',
          target: 'none',
          desc: '在 .NET 进程内查询 IP 归属与 ASN、离线解析电话号码，或检测用户名在各大平台的公开资料页。',
          params: [
            { flag: '--type', key: 'type', label: '追踪类型', type: 'select', value: 'ip', options: [['ip', 'IP 地址'], ['phone', '电话号码（离线解析）'], ['username', '用户名（多平台检测）']] },
            { flag: '--query', key: 'query', label: '查询值', type: 'text', value: '', placeholder: 'IP / +8618811112222 / 用户名；本机查询可留空' },
            { flag: '-t', key: 't', label: '用户名检测线程数', type: 'number', value: 4, min: 1, max: 10, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '网络超时（秒）', type: 'number', value: 5, min: 1, max: 30, advanced: true },
            { flag: '--delay-ms', key: 'delay_ms', label: '平台请求延迟（毫秒）', type: 'number', value: 500, min: 0, max: 5000, advanced: true }
          ]
        },

        {
          id: 'mapkey', name: '地图 Key 验证', icon: 'fa-map-marked-alt', group: '信息收集',
          target: 'none',
          desc: '识别地图 API Key 归属平台（腾讯/高德/百度/天地图）并验证可用性，结果自动脱敏。',
          params: [
            { flag: '--key', key: 'key', label: '地图 API Key', type: 'text', value: '', placeholder: '输入待验证的 Key' },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 8, min: 1, max: 30, advanced: true }
          ]
        },
        // ---------------- Webshell 与内存马 ----------------
        {
          id: 'shellgen', name: 'Webshell 生成', icon: 'fa-terminal', group: 'Webshell 与内存马',
          target: 'none',
          desc: '由 C#/.NET 进程内生成 Webshell，支持 php / php_d / asp / aspx / aspx_d / jsp，不启动外部终端。',
          params: [
            { flag: '-g', key: 'language', label: '语言', type: 'select', value: 'php', options: [['php', 'php'], ['php_d', 'php_d'], ['asp', 'asp'], ['aspx', 'aspx'], ['aspx_d', 'aspx_d'], ['jsp', 'jsp']] }
          ]
        },
        {
          id: 'msmap', name: 'Java 内存马生成', icon: 'fa-microchip', group: 'Webshell 与内存马',
          target: 'none',
          desc: '在 .NET 进程内生成 MSMAP Java 源码、JVM CLASS、Base64、JSP/JSPX 与 SPEL，不调用 javac 或外部终端。',
          params: [
            { flag: '--mem-container', label: '容器', type: 'select', value: 'tomcat', options: [['tomcat', 'tomcat'], ['resin', 'resin'], ['weblogic', 'weblogic'], ['spring', 'spring'], ['jdk', 'jdk']] },
            { flag: '--mem-model', label: '模型', type: 'select', value: 'listener', options: [['valve', 'valve（Tomcat）'], ['listener', 'listener（Tomcat/Resin/WebLogic）'], ['wsfilter', 'wsfilter（Tomcat）'], ['servlet', 'servlet（Tomcat）'], ['interceptor', 'interceptor（Spring）'], ['handler', 'handler（Spring）'], ['javax', 'javax（JDK）']] },
            { flag: '--mem-decoder', label: '解码器', type: 'select', value: 'aes128', options: [['raw', 'raw'], ['base64', 'base64'], ['xor', 'xor'], ['aes128', 'aes128'], ['rc4', 'rc4']] },
            { flag: '--mem-stub', label: '载荷 stub', type: 'select', value: 'antsword', options: [['cmd', 'cmd'], ['antsword', 'antsword 蚁剑'], ['jspjs', 'jspjs'], ['behinder', 'behinder 冰蝎'], ['godzilla', 'godzilla 哥斯拉']] },
            { flag: '--mem-password', label: '连接密码（必填）', type: 'text', value: 'msmap', placeholder: '必填，不再进行终端交互' },
            { flag: '--mem-format', key: 'mem-format', label: '输出格式', type: 'select', value: 'all', options: [['java', 'java 源码'], ['class', 'class 字节码'], ['base64', 'class Base64'], ['jsp', 'JSP 加载器'], ['jspx', 'JSPX 加载器'], ['all', 'all 全部适用格式']] },
            { flag: '--auto-build', key: 'auto-build', label: '进程内生成 JVM CLASS', type: 'checkbox', value: true, advanced: true }
          ]
        },
        // ---------------- 云安全 ----------------
        {
          id: 'oss', name: 'OSS 桶列举', icon: 'fa-database', group: '云安全',
          target: 'url', targetLabel: '桶地址', targetPlaceholder: 'https://bucket.oss-cn-hangzhou.aliyuncs.com',
          desc: '检测对象存储桶是否允许匿名列举，解析 S3/OSS 兼容 XML，分页提取对象并标记敏感文件。',
          params: [
            { flag: '--max-pages', key: 'max-pages', label: '最大页数', type: 'number', value: 10, min: 1, max: 100 },
            { flag: '--prefix', key: 'prefix', label: '对象前缀', type: 'text', value: '', placeholder: '可选，如 backup/', advanced: true },
            { flag: '--max-keys', key: 'max-keys', label: '每页数量', type: 'number', value: 1000, min: 1, max: 1000, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 15, min: 1, max: 120, advanced: true }
          ]
        },
        {
          id: 'cloud', name: '云凭证验证', icon: 'fa-key', group: '云安全',
          target: 'none',
          desc: '验证阿里云 AccessKey 能否扮演指定 RAM 角色，判断云上权限提升风险；凭证仅在内存使用，结果自动脱敏。',
          params: [
            { flag: '--access-key', key: 'access-key', label: 'AccessKey ID', type: 'text', value: '', placeholder: 'LTAI...' },
            { flag: '--access-secret', key: 'access-secret', label: 'AccessKey Secret', type: 'text', value: '', placeholder: '仅内存使用，不写入文件' },
            { flag: '--role-arn', key: 'role-arn', label: '角色 ARN', type: 'text', value: '', placeholder: 'acs:ram::1234567890123456:role/example' },
            { flag: '--confirm', key: 'confirm', label: '我确认已获得该云账号的测试授权', type: 'checkbox', value: false },
            { flag: '--session-name', key: 'session-name', label: '会话名称', type: 'text', value: 'plutox', advanced: true },
            { flag: '--duration', key: 'duration', label: '有效期（秒）', type: 'number', value: 3600, min: 900, max: 43200, advanced: true },
            { flag: '--timeout', key: 'timeout', label: '超时（秒）', type: 'number', value: 15, min: 1, max: 120, advanced: true }
          ]
        },
        // ---------------- 其他工具 ----------------
        {
          id: 'socialdict', name: '社工字典生成', icon: 'fa-book-open', group: '其他工具',
          target: 'none', outputLabel: '字典输出文件', outputPlaceholder: '留空输出到作业目录，或填写自定义 .txt 文件路径',
          desc: '原生集成 pydictor 2.0.5 核心生成规则：社工信息九类组合、字符穷举、Chunk、种子扩展、模板、生日与身份证尾号。支持变形、过滤、编码、去重和流式输出，不调用 Python。',
          params: [
            { flag: '--mode', key: 'mode', label: '生成模式', type: 'select', value: 'sedb', options: [['sedb', '社工信息组合'], ['base', '基础字符穷举'], ['char', '自定义字符穷举'], ['chunk', 'Chunk 全排列'], ['extend', '种子扩展'], ['conf', '模板表达式 / 配置文件'], ['birthday', '生日范围'], ['pid4', '身份证后 4 位'], ['pid6', '身份证后 6 位'], ['pid8', '身份证后 8 位']] },
            { flag: '--base-type', key: 'base-type', label: '基础字符集', type: 'select', value: 'd', options: [['d', 'd 数字'], ['L', 'L 小写字母'], ['c', 'c 大写字母'], ['dL', 'dL 数字+小写'], ['dc', 'dc 数字+大写'], ['Lc', 'Lc 大小写字母'], ['dLc', 'dLc 数字+大小写']], showWhen: { mode: ['base'] } },
            { flag: '--chars', key: 'chars', label: '自定义字符', type: 'text', value: '', placeholder: '例如 abc123!@#', showWhen: { mode: ['char'] } },
            { flag: '--min-length', key: 'min-length', label: '生成最小长度', type: 'number', value: 1, min: 0, max: 32, showWhen: { mode: ['base', 'char'] } },
            { flag: '--max-length', key: 'max-length', label: '生成最大长度', type: 'number', value: 4, min: 0, max: 32, showWhen: { mode: ['base', 'char'] } },
            { flag: '--chunks', key: 'chunks', label: 'Chunk 片段（每行一个）', type: 'textarea', value: 'admin\n123', rows: 4, placeholder: 'admin\n123\n@', showWhen: { mode: ['chunk'] } },
            { flag: '--seeds', key: 'seeds', label: '种子（每行一个或种子文件路径）', type: 'textarea', value: '', rows: 4, placeholder: 'zhangsan\nadmin\nC:\\path\\seeds.txt', showWhen: { mode: ['extend'] } },
            { flag: '--conf', key: 'conf', label: '模板表达式或配置文件路径', type: 'textarea', value: '[bob,b0b,BOB]{1,1}<none>_[0-9]{2,2}<none>@passw0rd', rows: 4, placeholder: 'a[0-9,a-c]{1,2}<none>_；最多 10 段', showWhen: { mode: ['conf'] } },
            { flag: '--start-date', key: 'start-date', label: '开始日期', type: 'text', value: '19900101', placeholder: 'YYYYMMDD', showWhen: { mode: ['birthday'] } },
            { flag: '--end-date', key: 'end-date', label: '结束日期', type: 'text', value: '19900101', placeholder: 'YYYYMMDD', showWhen: { mode: ['birthday'] } },
            { flag: '--sex', key: 'sex', label: '身份证顺序码性别', type: 'select', value: 'all', options: [['all', '全部'], ['m', '男（奇数）'], ['f', '女（偶数）']], showWhen: { mode: ['pid4', 'pid6', 'pid8'] } },
            { flag: '--social', key: 'social', label: '社工信息（可添加多行，同类型也可重复）', type: 'keyvalues', value: '[{"key":"cname","value":""}]', options: socialDictFieldOptions, showWhen: { mode: ['sedb'] } },
            { flag: '--rules', key: 'rules', label: 'SEDB 组合规则', type: 'checkboxes', value: 'all', options: [['all', '全部'], ['single', 'Single 单项派生'], ['sd', 'SD 全拼+日期'], ['eb', 'EB 英文名+日期'], ['mail', 'Mail 邮箱组合'], ['nb', 'NB 昵称+日期'], ['sb', 'SB 简拼+日期'], ['nn', 'NN 数字+数字'], ['sn', 'SN 字符+数字'], ['ss', 'SS 字符+字符']], showWhen: { mode: ['sedb'] } },
            { flag: '--level', key: 'level', label: '变形级别（越小越多）', type: 'select', value: '3', options: [['5', '5 原词'], ['4', '4 常用'], ['3', '3 默认'], ['2', '2 更多猜测'], ['1', '1 全部变形']], showWhen: { mode: ['sedb', 'extend'] } },
            { flag: '--leet', key: 'leet', label: 'leet 替换代码', type: 'text', value: '', placeholder: '留空关闭；如 0,1,11,21', showWhen: { mode: ['sedb', 'extend'] } },
            { flag: '--extend-prefix', key: 'extend-prefix', label: '额外前缀规则', type: 'text', value: '', placeholder: '可选，如 [@,#,!] 或模板表达式', showWhen: { mode: ['sedb', 'extend'] } },
            { flag: '--extend-middle', key: 'extend-middle', label: '额外中缀规则', type: 'text', value: '', placeholder: '可选，仅长度不超过 5 的种子参与', showWhen: { mode: ['sedb', 'extend'] } },
            { flag: '--extend-suffix', key: 'extend-suffix', label: '额外后缀规则', type: 'text', value: '', placeholder: '可选，如 [123,666,888]', showWhen: { mode: ['sedb', 'extend'] } },
            { flag: '--head', key: 'head', label: '统一前缀', type: 'text', value: '', advanced: true },
            { flag: '--tail', key: 'tail', label: '统一后缀', type: 'text', value: '', advanced: true },
            { flag: '--filter-length', key: 'filter-length', label: '启用长度过滤（含统一前后缀）', type: 'checkbox', value: false, advanced: true },
            { flag: '--filter-min', key: 'filter-min', label: '过滤最小长度', type: 'number', value: 0, min: 0, max: 10000, advanced: true },
            { flag: '--filter-max', key: 'filter-max', label: '过滤最大长度', type: 'number', value: 64, min: 0, max: 10000, advanced: true },
            { flag: '--occur-letter', key: 'occur-letter', label: '字母出现次数', type: 'text', value: '<=99', placeholder: '<=6 / >4 / =2', advanced: true },
            { flag: '--occur-digital', key: 'occur-digital', label: '数字出现次数', type: 'text', value: '<=99', advanced: true },
            { flag: '--occur-special', key: 'occur-special', label: '特殊字符出现次数', type: 'text', value: '<=99', advanced: true },
            { flag: '--types-letter', key: 'types-letter', label: '不同字母种类数', type: 'text', value: '>=0', advanced: true },
            { flag: '--types-digital', key: 'types-digital', label: '不同数字种类数', type: 'text', value: '>=0', advanced: true },
            { flag: '--types-special', key: 'types-special', label: '不同特殊字符种类数', type: 'text', value: '>=0', advanced: true },
            { flag: '--regex', key: 'regex', label: '开头匹配正则', type: 'text', value: '.*?', advanced: true },
            { flag: '--encode', key: 'encode', label: '最终编码', type: 'select', value: 'none', options: [['none', 'none 不编码'], ['b64', 'Base64'], ['md5', 'MD5 32 位'], ['md516', 'MD5 16 位'], ['sha1', 'SHA1'], ['sha256', 'SHA256'], ['sha512', 'SHA512'], ['url', 'URL（保留 /）']], advanced: true },
            { flag: '--max-candidates', key: 'max-candidates', label: '最大候选数', type: 'number', value: 1000000, min: 1, max: 10000000, advanced: true },
            { flag: '--max-lines', key: 'max-lines', label: '最大写入行数', type: 'number', value: 100000, min: 1, max: 1000000, advanced: true },
            { flag: '--max-file-mb', key: 'max-file-mb', label: '最大文件大小（MB）', type: 'number', value: 64, min: 1, max: 1024, advanced: true },
            { flag: '--dedup', key: 'dedup', label: '输出去重', type: 'checkbox', value: true, advanced: true }
          ]
        },
      ]
    }
  ]
};

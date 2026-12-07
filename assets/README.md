# xkInfoScan - 多功能网络信息扫描工具 🕵️‍♂️

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-green.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Tool Type](https://img.shields.io/badge/Tool-Network%20Scanner-orange.svg)


## 项目简介 📖
xkInfoScan 是一款集成化的网络信息收集与安全扫描工具，支持 **IP/域名/URL/信息追踪 多维度目标探测**，涵盖目录扫描、CMS识别、漏洞检测、信息泄露挖掘、CDN检测等核心功能，适用于渗透测试前期信息收集、网络资产测绘及安全风险评估场景。

工具设计遵循 **模块化架构**，各功能模块独立可配置，支持自定义扫描参数与结果导出，同时提供友好的命令行交互与彩色输出，降低使用门槛。

**重要许可说明**：本项目基于 **GNU General Public License v3.0 (GPLv3)** 开源。根据协议要求，任何基于本项目的修改、衍生作品或集成到其他项目中的代码，必须以相同许可证（GPLv3）开源，且需保留原作者版权信息。


## 核心功能 🚀
基于代码分析，xkInfoScan 包含以下12大核心模块，覆盖网络信息收集全流程：

| 模块分类 | 具体功能 | 支持参数 |
|---------|---------|---------|
| **信息追踪模块** | IP/手机号/用户名关联信息查询 | `-k`（启用模块） |
| **IP扫描模块** | 基础信息探测、域名关联、RDAP注册信息、地理定位、端口扫描、CDN检测 | `-i <IP>` + `--ip-mode [base/domain/rdap/geo/port_scan/cdn]` |
| **域名扫描模块** | WHOIS查询、DNS解析、子域名爆破、IP绑定检测 | `-d <域名>` + `--domain-mode [whois/dns/subdomain/all]` |
| **目录扫描模块** | 基于字典的Web目录/文件探测，支持HEAD/GET/POST请求方法 | `-u <URL>` + `-s dir` + `-m [head/get/post]` |
| **CMS识别模块** | 多模式CMS类型与版本探测（详细/快速/深度/极速） | `-u <URL>` + `-s cms` + `--cms-mode [json/rapid/holdsword/fast]` |
| **漏洞检测模块** | Web应用漏洞（SQLi/XSS）、框架漏洞（Struts2/Spring）、中间件漏洞（Tomcat/Nginx） | `-u <URL>` + `-s poc` + `--poc-mode [web/framework/middleware/port]` |
| **信息泄露模块** | 基础/深度/全面模式扫描，检测SVN/Git/.DS_Store等敏感文件泄露 | `-u <URL>` + `-s infoleak` + `--info-mode [basic/deep/full]` |
| **Web专项模块** | JS信息提取（JSFinder）、API接口探测（APIFinder）、403禁止访问绕过 | `-u <URL>` + `-s [webscan/403bypass/leakattack]` |
| **文件上传漏洞扫描模块** | 自动检测文件上传表单，尝试扩展名+MIME绕过技术，检测代码执行（集成自 fuxploider） | `-u <URL>` + `-s upload` + 多种交互/命令行参数 |
| **文件包含漏洞扫描模块** | LFI/RFI/目录遍历漏洞自动检测与利用，SHA-256哈希对比，3种LFI伪Shell（集成自 FDsploit） | `-u <URL>` + `-s lfi` + 多种交互/命令行参数 |
| **Webshell生成模块** | 生成PHP/ASP/ASPX/JSP免杀Webshell（含D盾专供变体），随机化类名/函数名，支持蚁剑，无需目标 | `-g [php/php_d/asp/aspx/aspx_d/jsp]` |
| **Java内存马生成模块** | 生成Java内存Webshell（Tomcat/WebLogic/Spring/Resin/JDK），支持RAW/Base64/XOR/AES128/RC4解码与蚁剑/冰蝎/哥斯拉/CMD/JSPJS载荷，无需目标 | `-n [java 容器 模型 解码器 载荷 密码]` |


## 许可协议说明 📜
本项目采用 **GNU General Public License v3.0 (GPLv3)** 授权，使用时需遵守以下核心条款：

1. **开源义务**：任何基于本项目的修改、衍生作品或二次开发成果，必须以 **GPLv3 许可证** 开源，公开完整源代码。
   
2. **商用限制**：允许商业使用，但所有包含本项目代码的商用产品必须开源其完整代码，且不得通过闭源方式限制他人获取源代码。

3. **版权保留**：修改或分发时，必须保留原作者的版权声明和许可证信息，不得移除或修改原始许可条款。

4. **衍生通知**：若对本项目进行修改，需在衍生作品中明确标注修改内容及原项目来源。

完整许可文本请参见 [LICENSE](LICENSE) 文件，或访问 [GPLv3 官方说明](https://www.gnu.org/licenses/gpl-3.0.html)。


## 环境准备 🛠️
### 1. 依赖安装
工具开发时使用 Python 3.12 环境，需先安装第三方库：
```bash
# 安装核心依赖
pip install -r requirements.txt
```
直接下载release压缩包即可，如果你是克隆的需要下载一个dat文件放在data目录里，否则ip地理信息模块不可用  
通过网盘分享的文件：GeoLiteCity.dat
链接: https://pan.baidu.com/s/1_Z-m7vzJGIOOBJ9FIkabXA 提取码: gffx 
--来自百度网盘超级会员v8的分享

### 2. 目录结构
```
xkInfoScan/
├── xkinfoscan.py          # 主程序入口
├── config/                # 功能模块目录
│   ├── dirscan.py         # 目录扫描模块
│   ├── cmsscan.py         # CMS识别模块
│   ├── domaininfo.py      # 域名信息模块
│   ├── ipinfo.py          # IP信息模块（含CDN检测）
│   ├── pocscan.py         # POC漏洞检测模块
│   ├── infoleak.py        # 信息泄露模块
│   ├── ghosttrack.py      # 信息追踪模块
│   ├── vuln/              # 常规漏洞扫描子模块
│   ├── webscan/           # Web专项模块（JSFinder/403Bypass）
│   ├── shellgen/          # Webshell生成模块（php/asp/aspx/jsp免杀马）
│   └── msmap/             # Java内存马生成模块（MSMAP，gist模板+lib依赖）
├── output/                # 扫描结果默认输出目录
├── LICENSE                # GPLv3 许可协议
└── requirements.txt       # 依赖库列表
```


## 使用指南 📝
### 基础语法
```bash
python xkinfoscan.py [目标参数] [功能参数] [通用参数]
```

### 关键参数说明
| 参数分类 | 参数 | 说明 | 示例 |
|---------|------|------|------|
| **目标参数** | `-u <URL>` | 目标URL（需带http/https） | `-u https://example.com` |
| | `-d <域名>` | 目标域名（不含协议头） | `-d example.com` |
| | `-i <IP>` | 目标IP（支持单IP/网段） | `-i 192.168.1.1` |
| | `-k` | 启用信息追踪模块 | `-k` |
| **功能参数** | `-s <扫描类型>` | 指定扫描模块（dir/cms/poc等） | `-s infoleak` |
| | `-g <语言>` | 生成Webshell（免杀马，无需目标），支持php/php_d/asp/aspx/aspx_d/jsp，不带值时交互选择 | `-g php` 或 `-g` |
| | `-n <选项...>` | 生成Java内存马（MSMAP，无需目标），6个参数: 语言/容器/模型/解码器/载荷/密码，不带值时交互菜单 | `-n java tomcat valve aes128 antsword 123456` 或 `-n` |
| | `--ip-mode <模式>` | IP扫描子模式（如cdn/port_scan） | `--ip-mode cdn` |
| | `--cms-mode <模式>` | CMS识别模式（如rapid/fast） | `--cms-mode fast` |
| | `--poc-mode <模式>` | POC检测子模式（如web/framework） | `--poc-mode framework` |
| **通用参数** | `-o <路径>` | 结果导出路径（支持CSV/JSON） | `-o result.csv` |
| | `-t <线程数>` | 扫描线程数（1-100，默认10） | `-t 30` |
| | `--debug` | 开启调试模式（显示请求/响应详情） | `--debug` |


### 常用场景示例
以下是工具高频使用场景的命令示例，覆盖核心功能：

#### 1. ip信息探测
```
python xkinfoscan.py -i 1.1.1.1
```
<img width="338" height="295" alt="ip信息" src="https://github.com/user-attachments/assets/a3918687-609b-4d8a-aba8-863a5b198510" />  


<img width="310" height="374" alt="ip" src="https://github.com/user-attachments/assets/03efb6dd-3c5e-4bd1-8671-1c5fbb3c536a" />


#### 2. 信息追踪（IP/手机号/用户名查询）
```bash
# 启用信息追踪模块，交互输入查询目标
python xkinfoscan.py -k
```
<img width="337" height="222" alt="信息追踪" src="https://github.com/user-attachments/assets/5ac759bb-8f14-4563-a659-ef1944f36453" />



#### 3. 域名信息扫描
```bash
# 扫描域名的WHOIS、DNS、子域名等全部信息，并导出到CSV
python xkinfoscan.py -d example.com
```

<img width="233" height="189" alt="域名" src="https://github.com/user-attachments/assets/125d0979-3494-438c-81f7-abfbcb92590d" />

#### 4. url信息扫描
```bash
# 扫描域名的WHOIS、DNS、子域名等全部信息，并导出到CSV
python xkinfoscan.py -u http://example.com
```


#### 5. Webshell生成
```bash
# 指定语言直接生成（php/php_d/asp/aspx/aspx_d/jsp），结果保存到output/目录
python xkinfoscan.py -g php
python xkinfoscan.py -g jsp

# 不带语言参数，交互式选择生成语言
python xkinfoscan.py -g
```
各语言访问方式：
| 语言 | 访问方式 |
|------|---------|
| `php` | `GET ?pass=pureqh`（访问密码pureqh，载荷内嵌，支持蚁剑） |
| `php_d` | 任意GET请求直接触发（免密码，D盾专供变体，支持蚁剑） |
| `asp` | `GET ?<随机参数名>=命令`（参数名随机生成，见代码中`request("XXXX")`，支持蚁剑） |
| `aspx` | `POST` 参数: `pureqh`（Jscript版，支持蚁剑） |
| `aspx_d` | `POST` 参数: `zero`（Jscript D盾专供变体，支持蚁剑） |
| `jsp` | `GET ?zero=<Base64编码的class字节码>`（ClassLoader版，支持蚁剑） |

> ⚠️ 生成模块仅限在已获得合法授权的系统上使用，禁止用于未授权攻击。

#### 6. Java内存马生成（MSMAP）
```bash
# 直接模式: -n <语言> <容器> <模型> <解码器> <载荷> <密码>（参数大小写不敏感）
python xkinfoscan.py -n java tomcat valve aes128 antsword 123456
python xkinfoscan.py -n java weblogic listener base64 cmd 123456

# 不带参数，进入交互菜单（逐级选择语言/容器/模型/解码器/载荷，最后输入密码）
python xkinfoscan.py -n
```
支持的组合（容器 → 模型）：
| 容器 | 模型 | 说明 |
|------|------|------|
| `Tomcat` | Valve / Listener / WsFilter / Servlet | Tomcat 容器内存马 |
| `Weblogic` | Listener | WebLogic 容器内存马 |
| `Spring` | Interceptor / Handler | Spring 框架内存马 |
| `Resin` | Listener | Resin 容器内存马 |
| `JDK` | JavaX | JDK 级别（HttpServlet 重定义） |

解码器：`RAW` / `Base64` / `XOR` / `AES128` / `RC4`；载荷（Stub）：`CMD` / `AntSword`（蚁剑）/ `JSPJS` / `Behinder`（冰蝎，部分模型）/ `Godzilla`（哥斯拉，部分模型）。

生成结果输出到 `output/msmap/` 目录（Java 源码；默认不编译，可在 `config/msmap/config/environment.py` 中开启 `auto_build` 自动编译并生成 Base64/JSP 加载脚本，需本机安装 JDK）。

> ⚠️ 内存马模块仅限在已获得合法授权的系统上使用，禁止用于未授权攻击。
<img width="226" height="242" alt="url" src="https://github.com/user-attachments/assets/52001cee-6697-4748-966a-14214eea94e6" />


#### 7. 文件上传漏洞扫描（uploadscan）
```bash
# 交互模式（推荐，引导式选择所有参数）
python xkinfoscan.py -u https://example.com/upload.html -s upload

# 完整命令行模式（跳过交互）
python xkinfoscan.py -u https://example.com/upload.html -s upload \
  --not-regex "upload failed" \
  --uploads-path "/uploads/" \
  --legit-extensions "jpg,png" \
  --upload-template phpinfo \
  --threads 10

# 手动模式（手动指定表单参数）
python xkinfoscan.py -u https://example.com/upload.html -s upload \
  --upload-mode manual \
  --input-name avatar \
  --form-action upload.php \
  --not-regex "upload failed" \
  --uploads-path "/uploads/"
```

**参数说明：**
| 参数 | 说明 |
|------|------|
| `--upload-mode` | 表单检测模式：`auto`（自动解析HTML）/ `manual`（手动指定），不指定则交互选择 |
| `--not-regex` | 匹配**上传失败**的正则（如 `upload failed`） |
| `--true-regex` | 匹配**上传成功**的正则（如 `successfully uploaded`） |
| `--uploads-path` | 服务器上传目录路径（如 `/uploads/`），用于代码执行检测 |
| `--legit-extensions` | 已知允许的扩展名（逗号分隔），跳过自动检测 |
| `--upload-template` | 指定 payload 模板：`phpinfo`/`nastygif`/`nastyjpg`/`basicjsp` |
| `--input-name` | 手动模式：文件输入框的 name 属性 |
| `--form-action` | 手动模式：表单 action 路径 |
| `--code-exec-pattern` | 代码执行URL模式，`$captGroup$` 为占位符 |
| `--use-advanced-mime` | 使用高级MIME映射（430+扩展名，默认170+） |
| `--skip-recon` | 跳过扩展名检测（需配合 `--legit-extensions`） |
| `--detect-all` | 检测所有代码执行入口（默认找到第一个即停） |
| `--threads` | 并发线程数，默认4 |

**工作流程：**
1. 自动检测HTML中的文件上传表单
2. 逐个测试常见扩展名，找出服务器允许的扩展名
3. 组合「合法扩展名 × 恶意扩展名 × MIME类型 × Payload模板 × 绕过技术」生成测试用例
4. 上传文件并检测是否可执行代码（phpinfo/JSP数学表达式等）

> ⚠️ 文件上传扫描模块仅限在已获得合法授权的系统上使用，禁止用于未授权攻击。


#### 8. 文件包含漏洞扫描（lfiscan）
```bash
# 交互模式（推荐，引导式选择所有参数）
python xkinfoscan.py -u 'http://example.com/page.php?param=value' -s lfi

# 目录遍历检测
python xkinfoscan.py -u 'http://example.com/page.php?dir=documents' -s lfi --lfi-depth 8

# LFI文件读取检测（搜索关键词 root）
python xkinfoscan.py -u 'http://example.com/page.php?lang=*' -s lfi \
  --lfi-depth 7 --lfi-keyword root --lfi-payload /etc/passwd

# 使用通配符指定测试参数
python xkinfoscan.py -u 'http://example.com/page.php?lang=*&action=go' -s lfi \
  --lfi-payload /etc/passwd --lfi-keyword root

# 使用 Base64 + 终止字符
python xkinfoscan.py -u 'http://example.com/page.php?param=value' -s lfi \
  --lfi-b64 --lfi-tchar '%00' --lfi-payload etc/passwd

# LFI伪Shell利用
python xkinfoscan.py -u 'http://example.com/page.php?param=value' -s lfi \
  --lfi-shell simple     # 文件读取Shell
python xkinfoscan.py -u 'http://example.com/page.php?param=value' -s lfi \
  --lfi-shell expect     # 命令执行Shell (expect://)
python xkinfoscan.py -u 'http://example.com/page.php?param=value' -s lfi \
  --lfi-shell input      # 命令执行Shell (php://input)

# POST请求 + 命令执行检测
python xkinfoscan.py -u 'http://example.com/page.php' -s lfi \
  --lfi-verb POST --lfi-post-params 'param=value' --lfi-cmd whoami
```

**参数说明：**
| 参数 | 说明 |
|------|------|
| `--lfi-depth` | 最大遍历深度（默认5，越大检测越深） |
| `--lfi-payload` | 目标文件路径（如 `/etc/passwd`，不指定则仅检测目录遍历） |
| `--lfi-tchar` | 终止字符：`%00`（空字节）或 `?` |
| `--lfi-b64` | 使用 PHP base64 wrapper (`php://filter/convert.base64-encode`) |
| `--lfi-urlencode` | URL编码：`0`=不编码 `1`=单次 `2`=双重 |
| `--lfi-keyword` | 在响应中搜索关键词（如 `root`、`root:`） |
| `--lfi-cmd` | 检测命令执行（通过 PHP `expect://` 和 `php://input`） |
| `--lfi-shell` | LFI伪Shell：`simple`(文件读取) / `expect`(命令执行) / `input`(命令执行) |
| `--lfi-verb` | 请求方法：`GET` 或 `POST` |
| `--lfi-post-params` | POST参数（格式：`param1=value1,param2=value2`） |

**检测原理：**
通过对比注入 `../` 载荷前后的页面 **SHA-256 哈希** 和 **Content-Length**：
- 如果每次注入不同深度的 `../` 都产生不同的哈希值 → 参数很可能存在目录遍历/LFI漏洞
- 如果响应中包含关键词（如 `root:`） → 确认文件读取成功

**3种LFI伪Shell：**
1. **simple** - 交互式文件读取，输入文件路径直接读取内容
2. **expect** - 通过 PHP `expect://` wrapper 执行系统命令
3. **input** - 通过 PHP `php://input` 流执行系统命令

> ⚠️ 文件包含扫描模块仅限在已获得合法授权的系统上使用，禁止用于未授权攻击。


## 注意事项 ⚠️
1. **合法性声明**：本工具仅用于 **合法授权的网络测试**，禁止用于未授权的攻击行为，使用者需承担相应法律责任。
   
2. **开源合规**：基于本项目进行二次开发、修改或集成到其他项目时，必须遵守 GPLv3 许可证要求，公开所有修改后的代码，并保留原始版权信息。

3. **性能优化**：
   - 大网段扫描（B段/A段）会消耗大量时间与带宽，建议通过 `-t` 限制线程数（默认自动限制为50）。
   - 端口扫描与POC检测可能触发目标防护设备告警，建议提前沟通授权。


## 版本更新 📅
### 当前版本特性（V1.3）
- ✅ 新增文件包含漏洞扫描模块（`-s lfi`），集成自 FDsploit v1.2
  - LFI/RFI/目录遍历漏洞自动检测（SHA-256哈希对比）
  - 3种LFI伪Shell：simple(文件读取) / expect(命令执行) / input(命令执行)
  - 支持 GET/POST、通配符参数、Base64/URL编码、终止字符
  - 交互式参数配置
- ✅ 新增文件上传漏洞扫描模块（`-s upload`），集成自 fuxploider v1.0
  - 自动/手动表单检测模式
  - 支持 basic/advanced MIME 类型映射（170+/430+ 扩展名）
  - 多模板 Payload（phpinfo/nastygif/nastyjpg/basicjsp）
  - 多种扩展名绕过技术 + MIME 绕过
  - 交互式参数配置（无需命令行参数即可使用）
- ✅ 新增Webshell生成模块（`-g [php/php_d/asp/aspx/aspx_d/jsp]`），集成 pureqh/webshell 生成器，随机化混淆、支持蚁剑
- ✅ 新增Java内存马生成模块（`-n [java 容器 模型 解码器 载荷 密码]`），集成 msmap 生成器，支持 Tomcat/WebLogic/Spring/Resin/JDK

### 历史版本特性（V1.0）
- ✅ CDN检测模块（`--ip-mode cdn`）
- ✅ 完善403绕过检测与信息泄露攻击模块
- ✅ 优化IP网段扫描逻辑（支持A/B/C段自动生成）
- ✅ 增加调试模式与错误详情输出
- ✅ 支持多格式结果导出（CSV/JSON）


## 联系方式 📧
若发现BUG或有功能建议，可通过以下方式反馈：
- 项目Issues：[提交问题](https://github.com/xk11z/xkInfoScan/issues)
- 开发者邮箱：xingxkllz@gmail.com

---
## 参考项目
https://github.com/lijiejie/GitHack  
https://github.com/lijiejie/ds_store_exp  
https://github.com/HunxByts/GhostTrack  
https://github.com/pureqh/webshell （Webshell生成模块代码来源，作者: pureqh）
msmap （Java内存马生成模块代码来源）


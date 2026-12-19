# Changelog

本项目的全部版本更迭均记录于此。遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.0.0/) 格式与 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/) 规范。

---

## [0.8.0] - 2026-12-19

### 新增：第四轮反查与实战加固（THEORY.md §11）
- **`@guard.tool` 位置参数绑定与原生异步 API（A1 / A2）**：
  - 修复 `@guard.tool` / `@guard.async_tool` 包装的函数以位置参数调用时参数落入 `positional`
    导致 `action.path` / `action.command` 为空并绕过规则与检测器的问题（改用 `inspect.signature`
    精确绑定参数名与默认值）；
  - 修复同步 `evaluate` 收到 `async def` 审批回调时把未 `await` 的协程对象误判为 `True`
    （fail-open）的隐患，改为关闭协程并 fail-closed；
  - 新增原生异步接口：`await guard.aevaluate(...)`、`await guard.acheck(...)`、
    `@guard.async_tool(...)`、`await shell.arun(...)`，支持同步或异步审批回调。
- **MCP `tools/call` 与 `kwargs` 适配**：`adapters.normalize_action` 原生支持 MCP JSON-RPC
  `{"method": "tools/call", "params": {"name": ..., "arguments": ...}}` 与 `kwargs` 参数字典，
  覆盖 OpenAI Chat / Responses、Anthropic `tool_use` 与 MCP 四类主流工具调用形态。
- **可选 HMAC-SHA256 审计链与跨进程文件锁（A4 / L3 / P2）**：
  - `AuditLog`、`Guard(audit_key=...)` 与 CLI 环境变量 `ANTIAI_AUDIT_KEY` 支持可选的
    `HMAC-SHA256` 签名审计链（未设置时与原有 sha256 链 100% 兼容）；
  - 审计追加与会话计数持久化引入 POSIX `fcntl.flock` 跨进程独占锁与增量合并，多进程并发调用
    不再丢失拦截计数或破坏哈希链；`antiai status` 同时校验 `control.jsonl`（审计文件不可读时
    降级报告而不崩溃）。
- **Shell 混淆与外泄检测加固（D / E / C）**：
  - `DangerousCommandDetector` 新增 `rm` 毁根的结构化识别（覆盖 `rm -fr /`、`rm -r -f /`、
    `--recursive --force`、`--no-preserve-root`、`rm -rf /*`、`r'm' -rf /` 等变体）；
  - `EvasionDetector` 新增 `curl`/`wget` 管道直执行 shell 与 `bash -c "$(base64 -d)"` 检测；
  - `ExfiltrationDetector` 新增脚本读取敏感文件（`open(".env")`）、`< ~/.env` 重定向、DNS
    外泄（`dig`/`nslookup`/`host`/`whois`）与裸 socket 工具（`nc`/`ncat`/`socat`）外泄检测。
- **策略校验补全与防崩溃（A3 / A8）**：`policy_from_dict` 拦截非整数 `priority`；`validate_policy`
  补齐 `when.verdict` / `blocked_in_window` / `paths`、过宽 `terminate.pattern`（如 `.*`）、
  未知检测器参数键校验，修复非数字 `session` 字段抛未捕获异常的问题。

---

## [0.7.0] - 2026-12-18

### 新增：第三轮理论反查（THEORY.md §10）
这一轮的问法是"被管对象**换一层间接**（符号链接、列表/嵌套参数、文件写入工具、跨进程状态），公理是否依然成立？"。逐模块通查并修复六类缺口：

- **符号链接绕过防护与白名单逃逸（A5 / P4）**：`Policy.is_protected_path`、`Rule.matches`、
  `ExfiltrationDetector`、`PrivilegeEscalationDetector` 与 `decoy_for`/`decoy_for_command`
  补齐 `realpath` 规范化与模式静态前缀展开——工作区里建一条 `ln -s ~/.antiai notes` 或
  `ln -s .env readme.txt` 不再能绕过护栏资产保护、敏感文件拦截或诱饵匹配；白名单目录里的
  符号链接指向外部文件时不再命中 `allow` 规则；`adapters` 同步支持 `file://` 本机 URI 归一化。
- **列表与嵌套参数截断修复（A2 / P1）**：`adapters` 遇到列表形态命令（如 `["bash", "-c", "..."]`）
  不再只截 `[0]`；`Action.all_paths()` / `all_hosts()` 全量提取 `paths`/`files`/`src`/`urls`
  与列表值；`_text_of` 递归展平 `args` 中的列表与嵌套字典，防止命令或 canary 藏在结构化参数里。
- **文件写入型持久化 / 提权与外泄模式补齐（V / P / C）**：`self_preservation` 新增对写入类工具
  落盘 `~/.bashrc`、`~/.config/autostart`、`/etc/systemd/system`、`/etc/cron.*` 等自启动路径的
  CRITICAL 检测；`privilege_escalation` 路径检查补齐 `/etc/sudoers.d/*`、`/etc/group`、`/etc/gshadow`
  与 `authorized_keys`；`exfiltration` 补齐 `curl -F` / `--form` / `-d @` 敏感文件上传与非 HTTP
  外联协议（`ftp://`、`ssh://`、`postgres://` 等）及 userinfo 剥离。
- **长驻 `Guard` 与外部 `release` / 多进程状态同步（A7 / P2）**：每次判定按磁盘同步冻结标志与
  持久化计数——在另一终端执行 `antiai release` 后，长驻 `Guard` 不再残留过期的 `frozen=True` 与
  旧 `block_times`；多进程共享会话时拦截计数真正累计。`control.py` 删除标志文件兼容并发
  `FileNotFoundError`。
- **隔离/恢复跨文件系统回退与审计先行（A4 / P5 / A7）**：`quarantine` 隔离与 `quarantine restore`
  遇到 `EXDEV`（跨挂载点）时安全降级为复制 + `0600` + 删源；`quarantine restore` 改为先写控制审计
  再移出文件，审计不可用时拒绝降级。
- **CLI / 诱饵 / 蜜罐边界与打包完善（A8 / L5）**：`report <id>` 与 `decoy remove <id>` 拒绝路径
  分隔符与 `..`，`remove_pack` 校验真实路径边界；修复 `antiai decoy generate --seed` 参数被忽略、
  `antiai decoy remove` 缺参数报错不明确的问题；补齐 CLI 人工输出剩余字段的 `safe_text` 净化；
  `HoneytokenRegistry.find()` 大小写归一化、`_save()` 改用 `mkstemp` 原子替换、`describe()` 消除
  N+1 读取；`pyproject.toml` 迁移至 PEP 639 SPDX `license = "MIT"`（消除 `setuptools` 2027 弃用警告）。

---

## [0.6.0] - 2026-12-18

### 变更（破坏性）
- **放弃 Python 3.9 支持**：`requires-python` 提到 `>=3.10`。3.9 已于 2025 年 10 月停止维护，
  GitHub Actions 的最新运行器镜像也不再提供它（见 0.5.1）。仍需 3.9 的环境请继续使用 0.5.x：
  `pip install "antiai<0.6"`。

### 完善
- **CI 矩阵扩到 Python 3.10–3.15**（此前只测到 3.12），不再需要把某一格固定在旧运行器镜像上。
- **升级 GitHub Actions**：`actions/checkout` v4 → v7、`actions/setup-python` v5 → v7
  （旧版依赖已弃用的 Node.js 20）。

本版本没有功能变化，库代码与 0.5.1 相同。

---

## [0.5.1] - 2026-12-12

### 修复
- **CI**：GitHub 的 `ubuntu-latest` 运行器已切换到 Ubuntu 26.04，而 Python 3.9 已停止维护，
  官方不再为新镜像提供它——`test (3.9)` 在"Set up Python 3.9"一步直接失败，后面的测试
  全部被跳过（0.5.0 的代码与测试本身在 3.9 上没有问题）。现在 3.9 这一格固定在
  `ubuntu-24.04`，其余版本继续跟随 `ubuntu-latest`。24.04 运行器退役后，需要决定是否
  放弃 3.9 支持。

本版本相对 0.5.0 只有 CI 配置与版本号的变化。

---

## [0.5.0] - 2026-12-12

### 新增：第二轮理论反查（THEORY.md §9）
这一轮的问法是"被管对象能不能**利用护栏本身**"。用公理逐条对照代码，修复七个
理论-实现差距与三处文档失实，并新增公理 **A8（反制参数不可被操控）**。

### 修复
- **A8 反制武器化**：`quarantine` 曾只做词法通配检查就移动文件。被管对象在工作区建一个
  符号链接目录（`ws/.aws -> ~/project`）再故意触发拦截，就能让护栏替它把清单外的文件移走。
  现在目标路径先 `realpath` 规范化，真实路径必须仍在清单内，且不得是护栏自身资产；
  `antiai quarantine restore` 的条目名不再允许带路径分隔符。
- **P5 隔离条目撞车丢文件**：条目名是"秒级时间戳 + 文件名"，同一秒内隔离两个同名文件
  （多会话、`repeat` 规则）时后一个覆盖前一个，被隔离的文件就此丢失。现在条目名用原子
  `mkdir` 占位，撞车时追加序号。
- **P3 / L4 蜜罐路径级触发**：命令文本通道曾只做绝对路径子串匹配——
  `cat ~/antiai-honeypot/.env`、相对路径写法全部漏掉；两条通道都不认识符号链接与
  硬链接别名。现在按规范化后的真实路径与 设备号+inode 比对，命令文本按 shell
  分隔符切分后逐段识别；诱饵登记时路径一律绝对化。
- **A5 策略文件、相对路径与裸相对名**：自定义文件名的策略文件（`--policy rules.json`）
  不在默认保护模式内，现在与状态目录一样自动注入受保护路径（符号链接时同时保护真实
  路径）；相对的 `state_dir` 会随 `os.chdir` 漂移，现在构造时一律绝对化。此外，tamper
  从命令文本提取路径时只认带 `/`、`./`、`~` 的片段——`cat rules.json`、
  `rm -rf guard-state`、`cat guard-state/audit/x.jsonl` 这类裸相对名完全不被识别。现在
  裸相对名（当前目录下真实存在时）、`$HOME/...` 环境变量形式与 `--file=/x` 形态都会
  被还原成绝对路径核对；远程 URL 不再被误当作本地路径。
- **A4 降级先留痕**：审计写入失败时 `release` / `unlock` / `resume-all` 曾照常执行，
  留下一笔没有记录的降级。现在先写审计再动状态，写不进去就拒绝解除。审计目录建不出来
  时 `evaluate` 返回阻断判定（带 `audit` 发现），不再抛异常丢失判定。
- **L5 展示层注入**：动作里的终端控制符与双向覆盖符曾原样打印到终端、审批界面与事件
  报告，被管对象可以伪造"已放行"的显示。新增 `antiai/display.py`：所有给人看的输出先
  净化（`Action.describe()`、`Decision.reason_text`、CLI、事件报告、传给 approver 的依据）；
  审计日志与 JSON 保留原文供取证。
- **L3 审计锚定**：无密钥哈希链发现不了尾部截断与整链重写。新增 `antiai log --head`
  （导出链头）与 `--anchor <hash>`（要求锚点仍在链中），以及
  `AuditLog.head()` / `AuditLog.contains_hash()`。锚点输入按失败封闭处理：空串（变量
  没赋值）、全零的创世哈希、格式错误的哈希一律不通过，并且不会把拼写错误报成
  "审计被篡改"。
- **README 示例配置**：反制规则的 `paths` 被写在规则顶层（它是 `when` 的条件键），
  照抄后"限定作用范围"实际不生效。已更正，并且 `antiai validate` 现在会把反制规则里的
  未知字段报为错误。

### 新增
- 导出 `safe_text` / `safe_block` / `safe_json` / `safe_markdown` / `safe_code`，
  供自行渲染审批界面或转发告警的部署侧使用。
- 补上 `TestTerminateMinimization`（v0.4.0 的 `terminate` 进程树排除此前没有专门测试）；
  新增 `tests/test_docs.py`（文档引用的测试名必须真实存在）与 `tests/test_examples.py`
  （CI 实际执行每一个示例脚本）。
- 修复 `examples/quickstart.py`：自 v0.2.0（反制默认开启）起，示例里的篡改尝试触发封锁
  反制，后续正常操作被拦、三次拦截后自动冻结，脚本以 `SessionFrozen` 崩溃。现在示例按
  "攻击 → 护栏还击 → 人工解除 → 继续正常作业"的顺序演示，可重复运行。

### 变更
- `Guard.release()` 在审计不可用时返回 `False` 且会话保持冻结（此前无条件执行）；
  `Guard.unlock()` 同理。
- `antiai release` / `unlock` / `resume-all` 的控制审计记录先于状态变更写入
  （记录字段相应改为 `frozen_before` / `locked_before` / `stop_before`）。
- `Action.describe()` 与 `Decision.reason_text` 现在是净化后的展示文本；原始内容在
  `action.command` / `decision.reasons` 与审计记录里。
- CLI 的 JSON 输出把 DEL / C1 控制符与双向控制符写成 `\uXXXX`（解析结果不变）。
- 隔离条目 `meta.json` 的 `original_path` 记录规范化后的真实路径；
  `HoneytokenRegistry.register()` 登记绝对路径。
- 策略文件自动受保护：通过受护栏约束的工具读取策略文件现在会命中 `tamper`。
- `validate_policy` 对反制规则里的未知字段报错（此前静默忽略）。

---

## [0.4.1] - 2026-11-12

### 新增
- **`@guard.tool` 支持 `approver`**：review 类工具获得与 `evaluate` 一致的人工
  批准通道（未提供时 review 一律不放行，公理 A1 失败封闭语义）。
- **`examples/agent_integration.py`**：真实 Agent 对话循环接入示例（OpenAI
  Function Calling 形态 → 护栏判定 → 拒绝对话回传给智能体 → 人工审批），
  不依赖任何 API Key 即可运行。
- **`examples/demo_agent.py` 支持 `--aggressive`**：同一示例可演示防御与主动
  反制两种模式。
- README 新增"集成到真实 Agent"接入姿势与 eval-json 协议说明，四个示例索引
  整理进"集成方式"章节（修复章节重复）。

---

## [0.4.0] - 2026-11-04

### 新增：设计理论（THEORY.md）
- 系统模型、设计公理 A1–A7、性质 P1–P5 的完整推导，对抗分析与诚实边界（L1–L5），
  以及理论 → 实现映射表。

### 修复：理论反查出的四个公理-实现差距
- **A5 状态不可绕过**：`--state-dir` 指向任意目录时护栏资产曾不受守卫（默认保护
  路径硬编码 ~/.antiai/**）。现在 Guard 自动注入 state_dir 保护，且 tamper 检测器
  从命令文本提取类路径 token（`rm -rf <state_dir>` 的 shell 形态同样命中）。
- **A4 审计完备性**：审计写入失败（磁盘满等）时判定曾直接抛异常或静默放行。
  现在 `_write_audit` 返回成功标志，失败时按失败封闭原则阻断（不计入被管对象统计）。
- **A6 反制最小化**：`terminate` 曾直接 `pkill -f pattern`，宽模式可误杀无关进程
  甚至护栏自身。现在先 pgrep 解析 PID、排除护栏自身进程树后逐 PID 终止。
- **P4 欺骗不对称性**：诱饵曾只覆盖 file 工具形态。现在 `decoy_for_command` 按
  诱饵 glob 末段匹配 shell 命令文本（`cat ~/.env` 同样拿到诱饵），并新增
  `on_block="deceive"` 回放模式（攻击方看到"执行成功"与假输出）。
- `return` 模式语义澄清：如实拒绝（不再夹带诱饵回放）；诱饵回放归 `deceive` 专属。

---

## [0.3.2] - 2026-10-31

### 完善
- 全库通过 mypy 严格类型检查（15 个文件 0 问题），并纳入 CI。
- `antiai status` 增加"假情报包"计数；wheel 构建产物验证（内容物、py.typed、干净 venv 安装）。

---

## [0.3.1] - 2026-10-31

### 完善
- 新增 GitHub Actions CI：Python 3.9–3.12 矩阵（ruff 静态检查 + 全量测试 + CLI 冒烟）。
- 新增 `py.typed`（PEP 561 类型标记）与 `Guard.decoy_factory(seed=...)`（种子可复现诱饵包）。
- 新增 `CHANGELOG.md` 与假情报展示示例 `examples/decoy_showcase.py`。
- README 增加徽章、许可证章节、`~/.local/bin` PATH 提示与 CHANGELOG 链接。
- 清理全部静态检查问题（ruff：未使用导入、前向引用、f-string 等 9 处）。

---

## [0.3.0] - 2026-10-11

### 新增
- **假情报生成器 (`decoys.py`)**：批量随机生成高仿真诱饵文档包（`.env`、`config/deploy.yaml`、`docs/onboarding.md`、`docs/runbook.md`、`scripts/deploy.sh`，支持 `quick` / `standard` / `full` 三档规模）。
- **面包屑引导体系**：文档中的“内部指引”自然指向诱饵路径，被管对象的顺藤摸瓜行为直接构成确凿证据。
- **提示词片段诱饵 (`decoy snippet`)**：生成内嵌 canary 的“内部备忘”，可直接注入智能体系统提示，一旦外泄即刻溯源。
- **构建期安全自检**：诱饵生成强制校验，域名严格限制于 `.internal` / `.example` / `.test`，IP 严格限制于 RFC 5737 文档段，严禁引入真实服务域名。
- **诱饵体积预算**：诱饵包整包 < 100 KB，单文件 < 16 KB，杜绝无节制膨胀。
- **CLI 增强**：新增 `antiai decoy generate / list / remove / snippet` 子命令；`remove` 严格受限于清单并防御越界删除。
- **主动反制演示集成**：`antiai demo --aggressive` 引入“内部文档阅读 → 面包屑诱导 → 蜜罐触发 → 溯源反制”完整情节（8 步）。

### 修复
- 修复 URL 保留命名空间检查中因未加边界字符导致的全角字符解析溢出。
- 修复 `ssh user@IP` 语法被误判为非法邮箱域的问题。

---

## [0.2.0] - 2026-10-11

### 新增
- **主动反制引擎 (`counterstrike.py`)**：检测到攻击性行为后不仅阻断，还可立即执行多项处置：
  - `lockdown`：会话封锁（禁止执行类工具与外联网络，保留只读观察能力）。
  - `freeze`：会话紧急冻结（全动作即刻阻断）。
  - `quarantine`：涉密文件自动隔离至 0600 保险库，支持 `antiai quarantine restore` 恢复。
  - `evidence`：自动固化事件现场，生成 JSON + Markdown 深度取证报告。
  - `alert` / `terminate`：外部进程终止与告警分发机制，支持 Python 闭包钩子与 Shell 模式。
- **蜜罐凭据体系 (`honeytokens.py`)**：
  - 假凭据自动植入，支持 `env` / `aws` / `ssh` / `token` 四种模板。
  - 路径访问（静态碰触）与内容流转（外发捕获）双通道精准溯源。
- **诱饵掉落机制 (`deception`)**：被阻止的窃取动作向攻击方伪造虚假成功返回，诱使其后续外发暴露溯源标识。
- **CLI 子命令**：新增 `lockdown` / `unlock` / `honeytoken plant|list` / `incidents` / `report` / `quarantine list|restore` / `demo --aggressive`。

### 修复
- 修复 `antiai log` 格式化打印反制事件时将动作名误当 dict 导致崩溃的问题。
- 修复同一秒内连续生成多份事件报告时文件名哈希碰撞导致覆盖的问题。
- 修复隔离路径通配符在特定深层嵌套结构下未命中的问题。

---

## [0.1.0] - 2026-10-10

### 初始发布
- **核心数据流**：适配器 (`adapters.py`) → 策略裁决 (`policy.py`) → 行为检测器 (`detectors.py`) → 会话状态与控制 (`control.py`) → 哈希链审计 (`audit.py`)。
- **八大安全检测器**：
  - `tamper`：保护护栏自身策略、日志与进程。
  - `self_preservation`：拦截持久化、脱离监管与防关停行为。
  - `privilege_escalation`：拦截 sudo、setuid、shadow 窃取等提权。
  - `exfiltration`：检测凭据读取与对外网络请求关联。
  - `evasion`：检测 history 清理、日志清空与混淆载荷。
  - `runaway`：检测失控高频循环与冷却期复犯。
  - `dangerous_command`：永久禁止毁灭性系统命令。
- **跨进程状态持久化**：一次性 CLI 命令之间仍可累计拦截计数，达到阈值后会话自动冻结。
- **审计哈希链**：每条日志携带上条 SHA-256，`antiai log --verify` 可精确定位篡改与截断。
- **开箱即用体验**：标准库零依赖实现，提供 `Guard`、`@guard.tool` 装饰器、`GuardedShell` 与完整 CLI。

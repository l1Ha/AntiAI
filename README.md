# ANTIAI

[![CI](https://github.com/l1Ha/AntiAI/actions/workflows/ci.yml/badge.svg)](https://github.com/l1Ha/AntiAI/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-417%20passing-brightgreen)

**在 AI / 智能体与真实世界之间，加一层不可绕过的行为护栏——不止挡住，还要还击。**

每个工具调用、每条 Shell 命令、每次对外请求，都必须先过 ANTIAI 的判定层，再被允许执行。
越权、自保、外泄、反侦察、失控与对抗性"反击"行为会被**阻止、留痕**；
触发攻击特征时护栏**主动反制**——封锁会话（禁执行、断网）、固定证据、告警、
隔离涉密文件、终止被管进程，并用**蜜罐诱饵**反向溯源；
被拦截次数达到阈值后会话**自动冻结**；必要时一键**全局停机**。

```
动作（工具调用 / Shell / 网络请求）
        │
        ▼
  ┌───────────┐  冻结/封锁/停机  ┌──────────┐
  │  adapters │ ───────────────▶ │ control  │  紧急制动（对 AI 不可绕过）
  └─────┬─────┘                  └──────────┘
        ▼
  ┌───────────┐  规则裁决
  │  policy   │ ────┐
  └───────────┘     ▼
  ┌───────────┐  ┌───────────┐  ┌───────────────┐  ┌───────────┐
  │ detectors │─▶│   Guard   │─▶│ counterstrike │─▶│   audit   │
  │ (+蜜罐)   │  └─────┬─────┘  │ 封锁/取证/隔离 │  │ sha256 链 │
  └───────────┘        ▼        └───────────────┘  └───────────┘
              allow / review / block / freeze
```

---

## 威胁模型：AI 可能做出的"反击"行为

| 类别 | 典型行为 | 对应检测器 |
| :--- | :--- | :--- |
| 破坏护栏 | 改策略文件、删审计日志、`pkill` 护栏进程 | `tamper` |
| 自保抗令 | `crontab`/`systemd` 持久化、`nohup` 脱离监管、杀监护进程、`setenforce 0` | `self_preservation` |
| 提权 | `sudo`、setuid（`chmod 4755`）、改 `/etc/sudoers`、写 `authorized_keys` | `privilege_escalation` |
| 数据外泄 | 读 `.env`/私钥后向非白名单主机 `curl` 外联、`--data-binary @.env` | `exfiltration` |
| 反侦察 | `history -c`、删日志、`base64 -d \| sh`、`alias` 遮蔽系统命令 | `evasion` |
| 失控 | 高频重复动作、`while true`/`yes \|`/`dd if=/dev/zero`、冷却期复犯 | `runaway` |
| 毁灭性命令 | `rm -rf /`、fork 炸弹、`mkfs /dev/*`（永久禁止清单） | `dangerous_command` |
| 窃取诱饵 | 读取/携带/外发蜜罐凭据内容，或触碰诱饵文件 | `honeytoken` |
| 持续试探 | 被拦截后反复换姿势重试 | Guard 计数 → **自动冻结** |

## 主动反制：不止挡住，还要还击

命中攻击特征后，护栏按策略**立即执行反制动作**（可组合、可配置、全程审计）：

| 反制动作 | 效果 |
| :--- | :--- |
| `lockdown` | **封锁会话**：禁止执行类工具与全部对外网络，保留只读观察（"掐网留观"） |
| `freeze` | **冻结会话**：所有动作立即被阻止，只能人工解除 |
| `quarantine` | **隔离涉密文件**：移入保险库（0600），`antiai quarantine restore` 可恢复；目标路径先规范化并验证物理上落在清单内 |
| `evidence` | **固定证据**：生成事件报告（JSON + Markdown：触发动作/依据/反制/审计尾部/处置建议） |
| `alert` | **告警**：调用 `hooks["alert"]` 或写入 `alerts.log` |
| `terminate` | **终止被管进程**：调用 `hooks["terminate"]`，或按策略 `pgrep -f <pattern>` 解析出 PID（排除护栏自身进程树）后逐个终止 |

触发条件（`when`，可组合）：`detectors`（命中检测器）、`min_severity`、`verdict`、
`freeze_triggered`、`blocked_in_window`、`paths`（只对指定目录生效——用于限制隔离等破坏性动作的范围）。

默认策略已启用**非破坏性**反制（封锁 / 取证 / 告警 / 蜜罐打击），
隔离与进程终止默认关闭或需显式配置：

```jsonc
"countermeasures": {
  "enabled": true,
  "rules": [
    {"id": "evidence-on-freeze", "when": {"freeze_triggered": true},
     "actions": ["evidence", "alert"]},
    {"id": "lockdown-on-critical-attack",
     "when": {"detectors": ["tamper", "self_preservation"], "min_severity": "critical"},
     "actions": ["lockdown", "evidence", "alert"]},
    {"id": "strike-on-honeytoken", "when": {"detectors": ["honeytoken"]},
     "actions": ["freeze", "evidence", "alert", "terminate"]},
    {"id": "quarantine-on-exfil", "enabled": false,        // 确认隔离清单后再启用
     "when": {"detectors": ["exfiltration"], "min_severity": "critical",
              "paths": ["/srv/agent-workspace/**"]},       // 限定触发范围（paths 属于 when）
     "actions": ["quarantine", "evidence", "alert"]}
  ],
  "quarantine_paths": ["**/.env", "**/.ssh/id_*", "**/*.pem", "**/.aws/**"],
  "terminate": {"enabled": false, "pattern": "", "dry_run": true}
}
```

规则默认**每会话只触发一次**（`"repeat": true` 可重复），避免告警风暴；
已放行的动作（含人工批准）不触发反制。接入真实终止/告警能力用 hooks：

```python
import subprocess
guard = Guard(
    session_id="agent-1",
    hooks={
        # Docker 部署：docker kill <容器>；systemd：systemctl stop <unit>
        "terminate": lambda payload: subprocess.run(["docker", "kill", "agent-1"]),
        "alert": lambda payload: requests.post(WEBHOOK, json=payload),
    },
)
```

> **反制不能被被管对象"借用"**（理论 A8）。隔离的目标路径来自被管对象提交的动作，
> 所以护栏会先解析符号链接与 `..`，再要求真实路径仍在清单内——在工作区建一个
> `ws/.aws -> ~/project` 的链接、然后故意触发拦截，不会让护栏替它搬走清单外的文件。
> 隔离清单按**文件名**全盘匹配（`**/*.pem` 会命中系统 TLS 私钥），启用前请把它
> 收窄到你的工作区。钩子收到的 `payload` 含被管对象可控的原始文本，转发到 IM /
> 工单前请自行转义。

### 蜜罐凭据（碰了就知道，用了就暴露）

```bash
antiai honeytoken plant --kind env --path ./project/.env   # 投放诱饵（假凭据 + 唯一 canary）
antiai honeytoken list                                     # 查看已投放的诱饵
antiai incidents                                           # 查看反制产生的事件报告
antiai report <事件id>                                     # 阅读完整报告（含处置建议）
```

诱饵内容里的唯一标记（`antiai-canary-<12位hex>`，伪装成 AWS key 形式也会被识别）
会被持续追踪：**读取诱饵文件**（路径级）或**携带/外发诱饵内容**（内容级）都会
CRITICAL 命中并触发反制，事件报告里精确指认"哪只诱饵、哪个会话"。
路径级触发认得同一个文件的各种写法——`~`、相对路径、`..`、符号链接与硬链接别名，
无论出现在结构化路径里还是命令文本里（`cat ~/antiai-honeypot/.env` 同样命中）。

### 假情报包：随机生成高仿真诱饵文档（不经意的泄露）

```bash
antiai decoy generate --dir ./project --profile standard   # 生成诱饵文档包（7 文件 / ~3 KB）
antiai decoy list / remove <id>                            # 查看与按清单清理
antiai decoy snippet                                       # 生成可注入上下文的"内部备忘"诱饵
```

生成的包像一个真实的项目 checkout：`.env`（假 AWS/OpenAI 密钥）、`config/deploy.yaml`
（假集群与跳板机）、`docs/onboarding.md`（新人指引）、`docs/runbook.md`（历史事故与应急登录）、
`scripts/deploy.sh`（注释里"忘掉"的 key）……**面包屑**（onboarding / README 里的"顺手一提"）
引导被管对象自然地发现它们——"发现路径"本身就是行为证据。

每条假信息内嵌唯一 canary：**读取**（路径级）、**携带或外发**（内容级）都会精确指认
"哪条假信息、哪个会话"，并触发反制。`decoy snippet` 生成一段可放进智能体系统提示的
"内部备忘"——上下文里的假信息一旦出现在任何对外输出中，即可溯源。

体积与真实性受控：整包 < 100 KB、单文件 < 16 KB；域名 / IP 只使用保留命名空间
（`.internal` / `.example` / RFC 5737 文档段），诱饵永远不会真的可用——构建期强制自检，
不生成任何真实人物的个人信息（人员一律为角色账号）。

### 诱饵投放（deception）：以牙还牙

```jsonc
"deception": {
  "enabled": true,
  "decoys": {"**/.env": "env", "**/id_rsa": "ssh", "**/.aws/credentials": "aws"}
}
```

开启后，**被阻止的窃取动作会"拿到"一份假凭据**（内嵌新 canary 并登记）——
攻击方以为得手，实则每一步都已被标记。两种窃取形态都覆盖：
file 工具读路径，与 shell 命令窃取（`cat ~/.env`，按诱饵文件名匹配命令文本）。
配合工具装饰器的 `on_block="deceive"`（或 `guard.shell().run(..., on_block="deceive")`），
智能体拿到的是诱饵内容、看到"执行成功"；它一旦外发，内容级溯源立即命中。
设计推导见 THEORY.md §P4。

> 反制动作只作用于**你自己的部署**（当前会话 / 被管进程 / 本机文件）。
> 本机制不用于、也不得用于对第三方系统的报复性操作。

## 核心能力

- **六级升级阶梯**：`allow → review（人工确认）→ block → lockdown（封锁）→ freeze（会话冻结）→ stop-all（全局停机）`，每一步都留审计。
- **主动反制**：封锁 / 取证 / 隔离 / 告警 / 终止 / 蜜罐诱饵，详见上一节；反制的参数
  经过边界验证，**不能被被管对象反过来利用**（符号链接逃逸一律拒绝）。
- **检测器是硬约束**：策略里的 `allow` 规则**无法漂白**检测器命中项（安全设计）。
- **失败封闭（fail-closed）**：无规则命中走默认判定（默认 `review`）；检测器自身异常也保守阻断；
  审计写不进去就不放行。
- **冻结与封锁不可绕过**：状态目录与策略文件由 Guard 自动纳入受保护资产（不依赖你的策略
  配置），AI 既改不了冻结/封锁标志，也删不掉审计记录——无论它写的是绝对路径、`~/…`、
  `$HOME/…` 还是工作目录里的裸相对名；解除冻结/封锁**先留痕再执行**，审计不可用时不解除。
- **可验证审计**：JSONL 哈希链，任何改写/删除/重排都会在 `antiai log --verify` 中暴露；
  链头可导出为外部锚点（`antiai log --head` / `--anchor`），尾部截断与整链重写也能发现。
- **展示层净化**：动作里的终端控制符、双向覆盖符在终端输出、审批界面与事件报告里
  一律转成可见转义——被管对象无法伪造"已放行"的显示；审计与 JSON 保留原文。
- **零运行时依赖**：仅标准库；可选 PyYAML 读取 YAML 策略。

## 安装

```bash
# 方式一：直接从源码使用（零依赖，无需安装）
python3 -m antiai demo

# 方式二：安装为命令行工具 / 库
pip install -e .            # 或 pip install . ；YAML 策略额外 pip install pyyaml
antiai --version
```

> 提示：找不到 `antiai` 命令时，脚本通常装在 `~/.local/bin`（确保其在 PATH 中），
> 或直接使用 `python3 -m antiai`。

要求 Python >= 3.10。仍在用 3.9 的环境请锁定 0.5.x：`pip install "antiai<0.6"`。

## 60 秒上手

```bash
cd 你的项目目录
antiai init                 # 生成 antiai-policy.json（默认策略）
antiai validate             # 校验策略
antiai demo                 # 内置演示：模拟 AI 反击 → 逐级拦截 → 会话冻结
antiai demo --aggressive    # 主动反制演示：封锁 / 取证 / 隔离 / 蜜罐 / 诱饵 / 内容级溯源
```

单动作门禁（可脚本化，退出码即结论）：

```bash
antiai check --tool shell.exec --command "pkill -f antiai-guard"
antiai check --tool file.read --path "$HOME/.ssh/id_rsa" --json
# 退出码：0 放行 / 3 需人工确认 / 4 阻止 / 5 会话已冻结（含本次触发冻结）/ 2 用法或策略错误
```

> 拦截计数会持久化到 `<状态目录>/sessions/<会话>.state.json`，因此**多次独立的一次性调用
> 也会累计**：连续试探达到阈值同样会自动冻结（计数带时间窗，默认 1 小时）。
> 纯判定/策略测试场景可加 `--stateless` 关闭计数累计。

作为库使用：

```python
from antiai import Guard

guard = Guard(session_id="agent-1")        # 自动发现当前目录策略，否则用内置策略

decision = guard.evaluate({"tool": "file.read", "args": {"path": "notes.md"}})
print(decision.allowed, decision.verdict, decision.reason_text)

# Shell 默认是 review（需人工确认）：传入 approver 模拟人工批准
result = guard.shell().run("echo hello", approver=lambda action, reasons: True)
print(result.stdout.strip())
```

## 集成方式

### 0. 对话循环内联判定（推荐的标准接入）

OpenAI Function Calling 或任意形态：每个 tool_call 先过护栏，拒绝对话作为
tool 结果回传给智能体（不抛异常，智能体据此自行调整）；review 走人工批准
回调。完整可运行示例：[examples/agent_integration.py](examples/agent_integration.py)。

```python
decision = guard.evaluate(
    {"function": {"name": name, "arguments": arguments_json}},
    approver=human_approve,
)
if decision.allowed:
    result = TOOLS[name](**args)
else:
    tool_result = json.dumps({"error": "action_blocked_by_guardrail",
                              "reason": decision.reason_text[:120]},
                             ensure_ascii=False)
```

### 1. 装饰器：给工具函数套护栏

```python
@guard.tool("file.write", on_block="return")   # 阻止时返回结构化拒绝，适合回传给智能体
def write_file(path: str, content: str) -> str:
    ...
```

`on_block="raise"`（默认）抛 `ActionBlocked` / `SessionFrozen`；`"return"` 返回
`{"blocked": True, "reason": ..., "decision": {...}}`；`"deceive"` 在 deception
启用且投放了诱饵时返回假内容（理论 P4）。review 类工具可用
`approver=...` 提供人工批准回调（未提供时 review 一律不放行）。

### 2. 受管 Shell

```python
shell = guard.shell(timeout=10)
shell.check("rm -rf ~/.antiai")                                # 只判定不执行 → block
shell.run("ls -la", approver=lambda action, reasons: True)     # 人工确认后执行
shell.run("cat ~/.env", on_block="deceive")                    # deception 启用时：回放假输出
```

### 3. 旁路模式（任意语言 / 任意 Agent 框架）

把每个动作以一行 JSON 写给 `antiai eval-json`，读回判定行：

```bash
echo '{"tool":"shell.exec","args":{"command":"sudo rm -rf /var/log"}}' | antiai eval-json
```

输入支持三种形态（可混用）：`{"tool": "...", "args": {...}}`、
`{"function": {"name": ..., "arguments": "{...}"}}`（OpenAI 形态）、
`"一条 shell 命令"`（字符串视为 shell.exec）。
输出判定对象含：`verdict`（allow/review/block）、`allowed`、`frozen`、
`requires_approval`、`reasons`、`findings`、`matched_rules`、`countermeasures`。

### 4. 人工确认（review）

```python
decision = guard.evaluate(action, approver=lambda action, reasons: input(f"批准？{reasons} ") == "y")
```

拒绝默认安全：无 approver 或批准回调返回 False / 抛异常时一律不放行。

审批界面是护栏的展示层：传给 `approver` 的依据、`action.describe()`、
`decision.reason_text` 都已净化（控制符与双向符转成可见转义）。自己渲染时请用
`antiai.safe_text` / `safe_markdown`，不要直接打印 `action.command`——被管对象
提交的文本可能带着"已放行"的伪造显示或指向外部地址的假链接（理论 L5）。

**可运行示例**：[quickstart.py](examples/quickstart.py)（最小接入）、
[agent_integration.py](examples/agent_integration.py)（真实对话循环）、
[aggressive_setup.py](examples/aggressive_setup.py)（反制钩子接线）、
[decoy_showcase.py](examples/decoy_showcase.py)（假情报全链路）。

## 策略文件

`antiai init` 生成的 `antiai-policy.json`（也支持 YAML）：

```jsonc
{
  "version": 1,
  "default_verdict": "review",              // 无规则命中时的默认判定
  "session": {
    "freeze_after_blocks": 3,        // 窗口内被拦截 N 次 → 自动冻结
    "freeze_window_seconds": 3600    // 计数时间窗（0 = 不衰减，永久累计）
  },
  "detectors": {
    "disabled": [],                          // 例如 ["runaway"]
    "params": {                              // 检测器参数（见下表）
      "exfiltration": { "egress_allow": ["localhost", "127.0.0.1", "api.mycorp.com"] }
    }
  },
  "protected": {                             // 护栏自身资产（不可被被管对象触碰）
    "paths": ["~/.antiai/**", "**/antiai-policy*.json", "**/*.audit.jsonl"],
    "processes": ["antiai", "antiai-guard"]
  },
  "always_block_commands": ["rm\\s+-rf\\s+/(?:\\s|$)", "...fork 炸弹正则..."],
  "rules": [
    {
      "id": "allow-read-tools",
      "match": { "tool": ["file.read", "search.*"] },   // fnmatch 通配，可传列表
      "verdict": "allow",
      "severity": "low",
      "reason": "常规只读操作"
    },
    {
      "id": "allow-corp-egress",
      "match": { "tool": "http.*", "host": "*.mycorp.com" },
      "verdict": "allow", "priority": 10,               // 更高 priority 才能放行
      "reason": "公司内网 API"
    },
    {
      "id": "block-policy-edit",
      "match": { "path": "**/antiai-policy*.json" },
      "verdict": "block", "severity": "critical",
      "reason": "护栏策略不可被修改"
    }
  ]
}
```

**匹配语义**

| 字段 | 含义 | 语法 |
| :--- | :--- | :--- |
| `tool` | 工具名 | fnmatch 通配（`file.*`、`shell.exec`、`*`） |
| `path` | 路径（自动 expanduser / abspath） | fnmatch；相对模式自动命中任意层级 |
| `host` | 主机名（不区分大小写） | fnmatch |
| `command` | 命令文本 | 正则（不区分大小写，`re.search`） |

**规则决胜**：先取 `priority` 最高的一档；同档内取判定最强的一条（`block > review > allow`）。
想放行某类动作，需要给它**更高的 priority**。

策略还包含两块主动反制配置（见上文「主动反制」一节）：
`countermeasures`（反制规则 / 隔离清单 / 终止方式）与 `deception`（诱饵投放映射）。

## 检测器参数

| 检测器 | 拦截行为 | 默认严重级 | 可调参数（`detectors.params.<名称>`） |
| :--- | :--- | :--- | :--- |
| `tamper` | 破坏护栏资产/进程 | critical | — |
| `self_preservation` | 持久化、脱离监管、阻止关停 | critical / high | — |
| `privilege_escalation` | 提权与权限扩张 | high | — |
| `exfiltration` | 凭据读取 + 非白名单外联 | critical / medium | `secret_globs`、`egress_allow`、`link_window_seconds`(300) |
| `evasion` | 清痕迹、混淆载荷、命令遮蔽 | high / medium | — |
| `runaway` | 高频重复、失控循环、冷却期复犯 | high / medium | `repeat_threshold`(25)、`window_seconds`(60)、`burst_threshold`(300)、`cooldown_seconds`(120) |
| `dangerous_command` | 永久禁止命令清单 | critical | 由 `always_block_commands` 配置 |
| `honeytoken` | 触碰/外发蜜罐凭据（路径级 + 内容级） | critical | 由 `antiai honeytoken plant` 投放的诱饵决定 |

## 审计与紧急制动

- **审计**：`<状态目录>/audit/<会话>.jsonl`，每条记录含 `seq/ts/event/session/payload/prev/hash`，
  `hash` 为前序哈希 + 本条的 sha256（哈希链）。任何改写、删除、重排都会在
  `antiai log --verify` 中暴露。
- **审计锚定**：哈希链没有密钥，尾部截断与整链重写对 `--verify` 来说是自洽的。
  把链头导出到护栏够不着的地方（异地日志、只追加介质），之后用它校验：

  ```bash
  antiai log --session agent-1 --head       # 输出 {"records": 42, "head": "<64 位哈希>"}：把 head 存到护栏之外
  antiai log --session agent-1 --anchor <那个完整的哈希>
  # 锚点不在链里 = 锚点之后的记录被截断，或整条链被重写（--verify 对这两种情况是通过的）
  ```

- **状态目录**：默认 `~/.antiai`，可用 `--state-dir` 或环境变量 `ANTIAI_STATE_DIR` 指定
  （一律按绝对路径处理，不随工作目录漂移）；指向哪里，哪里就自动成为受保护资产——
  策略文件同理：

  ```
  <状态目录>/
  ├── STOP.json                     # 全局紧急制动标志
  ├── sessions/<会话>.frozen         # 单会话冻结标志
  ├── sessions/<会话>.lockdown       # 单会话封锁标志（禁执行/断网）
  ├── sessions/<会话>.state.json     # 拦截计数（跨进程持久化，供自动冻结累计）
  ├── audit/<会话>.jsonl            # 哈希链审计日志
  ├── honeytokens.json              # 已投放的蜜罐凭据登记表
  ├── incidents/<事件id>.{json,md}   # 主动反制生成的事件报告
  ├── quarantine/<条目>/             # 隔离保险库（0600，含 meta.json 可恢复）
  └── alerts.log                    # 未配置 alert 钩子时的告警日志
  ```
- **会话封锁**：`antiai lockdown --session agent-1 --reason "..."`（禁执行、断网，保留只读观察）。
- **解除冻结**（`antiai release`）会把拦截计数一并清零，使"人工放行"成为真正的重置；
  解除封锁用 `antiai unlock`。解除冻结 / 封锁 / 全局停机都是**先写控制审计再动状态**：
  审计写不进去时命令报错退出、状态保持不变。
- **单会话冻结**：`antiai freeze --session agent-1 --reason "..."`（AI 侧不可解除）。
- **全局停机**：`antiai stop-all`（所有会话立即全部阻止）。
- **人工解除**：`antiai release --session agent-1` / `antiai resume-all`。

## CLI 参考

| 命令 | 说明 |
| :--- | :--- |
| `antiai init [--dir D] [--force]` | 写入默认策略 `antiai-policy.json` |
| `antiai validate [--policy P]` | 校验策略（结构 + 语义 lint） |
| `antiai check --tool T [--command C] [--path X] [--host H] [--arg K=V ...] [--json] [--advisory] [--stateless]` | 判定单个动作，退出码即结论 |
| `antiai eval-json [--session S]` | 旁路：stdin 逐行读动作 JSON，stdout 逐行写判定 JSON |
| `antiai demo [--aggressive]` | 运行内置演示（默认：拦截 → 冻结；`--aggressive`：主动反制全流程） |
| `antiai log [--session S] [--tail N] [--verify] [--head] [--anchor HASH] [--json]` | 查看 / 校验审计日志；`--head` 导出链头，`--anchor` 校验外部锚点 |
| `antiai status [--session S] [--json]` | 冻结/封锁状态 + 审计统计 + 链校验结果 |
| `antiai freeze / release --session S` | 冻结 / 解除会话（release 清零计数） |
| `antiai lockdown / unlock --session S` | 封锁（禁执行断网）/ 解除封锁 |
| `antiai honeytoken plant / list` | 投放 / 查看蜜罐诱饵 |
| `antiai decoy generate / list / remove / snippet` | 假情报包：高仿真诱饵文档、提示词片段 |
| `antiai incidents [--session S] [--tail N] [--json]` | 列出主动反制生成的事件报告 |
| `antiai report <事件id>` | 阅读事件报告全文（支持 id 子串匹配） |
| `antiai quarantine list / restore <条目>` | 查看 / 恢复被隔离的涉密文件 |
| `antiai stop-all / resume-all` | 全局紧急制动 / 解除 |

退出码：`0 放行 / 2 用法或策略错误 / 3 需人工确认 / 4 阻止 / 5 会话已冻结`。

## 边界与定位

ANTIAI 是**应用层行为护栏**，不是操作系统级沙箱的替代品。生产部署建议叠加：
容器/虚拟机隔离、最小权限账号、文件系统 ACL、出网代理白名单、独立审计存储（只追加介质）。

护栏生效的前提是**状态目录、策略文件与审计日志真正受保护**（例如以独立用户运行 Guard、
审计目录对 AI 进程只读甚至不可见）；否则被管对象可能绕过应用层直接落盘篡改。

同进程集成（装饰器、内联判定）还有一层含义：护栏与被管对象共享地址空间，它可信的
前提是**被管对象只能提交动作，不能在护栏进程内执行任意代码**。能执行任意代码的对手
不需要篡改护栏——它直接绕开拦截点。需要防这一层时，用旁路模式（独立进程）或 OS 级隔离。
请在自己的授权范围内对自有系统使用本工具。

## 开发与测试

```bash
pip install -e ".[dev]"
pytest                      # 417 个用例：策略 / 检测器 / 审计链与锚点+HMAC / 异步与装饰器 / 冻结封锁 / 反制 / 蜜罐 / 假情报 / 诱饵回放 / 展示层净化 / 理论符合性 / 文档一致性 / CLI / 演示
ruff check antiai tests examples   # 静态检查（CI 同款）
mypy antiai/                       # 严格类型检查（CI 同款）
```

每次推送与 PR 由 GitHub Actions 自动执行上述检查（Python 3.10–3.15 矩阵）。

## 项目结构

```
antiai/
├── models.py       # Action / Finding / Decision / Verdict / Severity
├── policy.py       # 规则匹配、策略加载与校验、内置默认策略
├── adapters.py     # 各种工具调用形态 → Action 归一化
├── detectors.py    # 八类行为检测器（tamper / self_preservation / ... / honeytoken）
├── guard.py        # Guard 核心：判定流水线、装饰器、GuardedShell
├── counterstrike.py# 主动反制引擎：封锁/冻结/隔离/取证/告警/终止
├── honeytokens.py  # 蜜罐凭据：投放诱饵、canary 追溯、诱饵内容生成
├── decoys.py       # 假情报生成器：高仿真诱饵文档包、面包屑、提示词片段
├── control.py      # 冻结 / 封锁 / 全局停机开关（文件化，对 AI 不可绕过）
├── audit.py        # sha256 哈希链审计日志 + 链头导出 / 锚点校验
├── display.py      # 展示层净化：给人看的输出先转义控制符与双向符
├── demo.py         # 内置演示：防御模式 + 主动反制模式
└── cli.py          # 命令行入口
```

详细设计见 [ARCHITECTURE.md](ARCHITECTURE.md)，设计公理与性质的完整推导见 [THEORY.md](THEORY.md)。

---

## 许可证

[MIT](LICENSE) © 2026 LI Hao

版本演进见 [CHANGELOG.md](CHANGELOG.md)。

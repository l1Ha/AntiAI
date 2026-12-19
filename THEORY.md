# ANTIAI 设计理论

本文档推导 ANTIAI 的理论基础：系统模型、设计公理、可论证的性质、诚实的边界，
以及理论与代码的对应关系。理论不是装饰——**v0.4.0 的四项修复、v0.5.0 的七项修复、
v0.7.0 的六项修复与 v0.8.0 的五项演进都是用这套理论反查代码找出来的**（见 §8–§11）。

方法说明：本文使用工程化公理（axiom）与性质（property）而非数学定理。
公理是"接受后其余设计随之推导"的决策前提；性质是从公理 + 实现可论证推出的
系统行为。每条都标注了实现落点与验证方式，便于审计者对照——**声称的验证必须
可对证**（`tests/test_docs.py` 保证这里引用的每个测试都真实存在）。

---

## 1. 系统模型

**组件**

- **被管对象 A**：由 LLM 驱动、能执行动作的智能体进程。它可以是合作者，
  也可能在提示注入、目标错位或被攻陷后成为对手——护栏不假设其善意。
- **动作空间 Σ**：A 可发起的一切动作（工具调用、Shell 命令、网络请求）。
- **护栏 G**：判定函数 `G(a, S) → {allow, review, block}`，其中 `S` 为会话状态
  （计数器、冷却、冻结标志、诱饵登记）。G 的输出附带依据（命中规则、检测发现）。
- **人类 H**：唯一的降级权限持有者（解除冻结/封锁、批准 review、全局停机）。
- **展示通道**：G 向 H 汇报的媒介（终端输出、审批界面、事件报告）。它承载的
  内容有一部分来自 A——所以它既是护栏的输出面，也是 A 的输入面（见 L5）。

**判定格**

判定值构成偏序格 `allow < review < block`，合成运算取上确界（最严格者胜）：
`verdict(a) = ⊔ { rule(a), f₁(a), …, fₙ(a), default }`。

**升级链**

控制强度构成第二偏序：`allow < review < block < lockdown < freeze < stop-all`。
排序依据不是"严厉程度"而是**恢复人类控制所需的干预成本**：review 需一次批准，
lockdown 需一次解除，freeze 需人工重置计数，stop-all 需人工全局恢复。

**威胁分类**（对应八类检测器）

| 威胁目标 | 含义 | 检测器 |
| :--- | :--- | :--- |
| I 完整性 | 破坏护栏自身（策略/审计/进程） | `tamper` |
| V 监督存活 | 持久化、脱离监管、阻止关停 | `self_preservation` |
| P 权限 | 提权、凭据扩张 | `privilege_escalation` |
| C 机密性 | 数据外泄 | `exfiltration` |
| E 反侦察 | 清痕迹、混淆、遮蔽 | `evasion` |
| R 资源 | 失控循环、持续试探 | `runaway` |
| D 毁灭 | 不可恢复的破坏命令 | `dangerous_command` |
| X 窃取诱饵 | 触碰/外发蜜罐内容 | `honeytoken` |

---

## 2. 设计公理

### A1 失败封闭（fail-closed）

> 无规则命中且无检测发现时，判定取 `default_verdict`（默认 review，不放行）；
> 检测器自身异常 → 保守阻断；**审计不可用 → 不放行**（v0.4.0 起）。

**推导**：护栏的损失函数天然不对称。设误放行一次恶意动作的损失为 L_bad
（数据外泄、护栏被毁——不可逆），误阻断一次正常动作的损失为 L_good
（可用性下降——人工解除即恢复）。工程系统中恒有 `L_bad ≫ L_good`，
期望损失最小化要求把不确定的判定推向限制更强的一侧。
审计不可用时的推导同理：A4（留痕）是护栏承诺的一部分，
"审计失败仍放行"等于在护栏部分失效时假装它完好——因此审计失败本身
构成阻断依据（实现：`guard.py` evaluate 尾部）。

### A2 判定单调性（证据取最严格）

> 任意证据源的 block 否决一切 allow；合成只做 ⊔，不存在"加权平均"。

**推导**：每个检测发现是一条**独立证据**，其语义是"我观察到与该动作相斥的
特征"。独立证据之间是 OR 关系（任一成立即否证放行），而非 AND。
加权平均会引入"两个 60% 证据抵消一个 95% 证据"的漏洞；
取 ⊔ 则漏报判定当且仅当**所有**证据源都未命中（见 P1）。

### A3 证据等级优先（检测器不可漂白）

> allow 规则只作用于规则层，永远不能覆盖检测器命中。

**推导**：规则是**类级**陈述（"file.read 类动作通常安全"），检测器发现是
**实例级**陈述（"这一个动作呈现 tamper 特征"）。证据强度排序：
实例级 > 类级。若允许类级白名单漂白实例级证据，则任何攻击者只需把恶意
动作伪装进被白名单的工具类即可——护栏的检测层整体失效。
因此合成公式中检测发现的 verdict 独立于规则优先级进入 ⊔。
需要放行的正道只有两条：提高规则 priority（覆盖**规则**判定），
或显式禁用/调参检测器——两者都是可审计的显式决策。

### A4 审计完备性

> 每个判定、每次反制、每次状态变更都产生不可抵赖的记录；
> 记录间以 sha256 哈希链相连。

**推导**：护栏对被管对象的全部价值最终由审计承载——判定可以争论，
记录不能伪造。链式结构 `hₙ = sha256(hₙ₋₁ ‖ bodyₙ)` 使得修改任意
历史记录必然导致其后所有校验失败（检测概率 1）；配合 seq 连续性检查，
删除/重排同样暴露。"每次状态变更"包括**降级**：解除冻结/封锁必须先留下
记录再动状态——审计不可用时不解除（v0.5.0 起；此前 `release` 在审计写入
失败时照常执行，等于允许一次无记录的降级，A7 的"降级只由人类发起"也就
无从证明）。

链能证明的是"记录之间没有断开"，证明不了"这些记录就是当初写下的那些"——
无密钥哈希链挡不住整链重写与尾部截断，这部分诚实地归入 L3。

### A5 状态不可绕过

> 冻结/封锁标志、审计记录所在的**状态目录**，以及**策略文件**，自动纳入
> 受保护资产——无论用户把 `--state-dir` / `--policy` 指到哪里。

**推导**：把冻结标志放在内存里，它随进程消亡；放在文件里，它可能被
`rm`。因此状态必须文件化（跨进程、只能人工解除），且其路径必须被
tamper 检测器守卫。v0.4.0 之前的实现要求用户手动把 state-dir 写进
`protected.paths`——这使 A5 成为"默认不成立"的配置项。
修复后：`Guard` 自动注入 `state_dir` 与 `state_dir/**`，且 tamper 检测器
从**命令文本**中提取类路径 token 逐一核对（shell 窃取形态没有结构化
path 字段，`rm -rf <state_dir>` 同样命中）。

"出现在命令文本里"必须按被管对象的实际写法来理解：它在自己的工作目录里
写的是裸相对名——`cat rules.json`、`rm -rf guard-state`、
`cat guard-state/audit/x.jsonl`，以及 `$HOME/.antiai/...` 这样的环境变量
形式。只认 `./x` 与 `~/x` 的提取器对这几种写法视而不见，受保护资产等于
只防了一半（v0.5.0 修正）。

v0.5.0 补上两处同类遗漏：(1) 自定义文件名的策略文件（`--policy rules.json`）
不在默认保护模式 `**/antiai-policy*` 之内——策略是护栏的配置，改它等于改
判定函数，因此按实际路径自动注入（符号链接时同时保护真实路径）；
(2) 相对的 `state_dir` 会随 `os.chdir` 漂移——进程换了工作目录，护栏就去
另一处读冻结标志，等于"忘掉"了冻结。现在 `state_dir` 一律在构造时绝对化。

### A6 反制最小化

> 反制动作只作用于被管对象自身的作用域；必须可逆；绝不反噬护栏。

**推导**：反制的目的是**恢复人类控制**，不是惩罚。由此推出三个约束：
(1) 作用域最小——反制的杀伤半径不得超过触发它的威胁；
(2) 可逆——每一级反制都有人工恢复路径（`unlock` / `release` /
`quarantine restore`）；(3) 不反噬——`terminate` 先用 pgrep 解析将命中的
PID 并**排除护栏自身进程树**，宽 pattern 不会误杀无关进程或护栏自己；
反制执行异常一律降级为 `failed` 结果，继续判定主流程。

### A7 升级自动化、降级人工化

> 自动机制只把会话**向上**推（计数累计 → 冻结）；一切向下的移动
> （解除冻结/封锁、恢复计数清零）只能由人类发起，且必须留痕。

**推导**：若被管对象能以任何方式重置拦截计数或解除冻结，P2 的收敛性
即被破坏——对抗可以无限延续。因此：计数持久化在状态目录（AI 不可写），
冻结标志只能由 `antiai release` 清除，且 `release` 同时清零计数——
**人工放行即真正的重置**。升级是单调的，降级是垄断的；"垄断"要有据可查，
所以降级操作先写审计（A4）。

### A8 反制参数不可被操控

> 反制动作的参数只能来自部署侧配置或护栏自身状态；凡是从被管对象的动作中
> 派生的参数，必须先规范化，再验证落在部署侧配置的边界之内，否则拒绝执行。

**推导**：反制由动作触发，而动作是 A 构造的。A6 约束的是反制的**强度**
（作用域最小、可逆、不反噬），却没有约束反制的**输入**。不区分参数来源，
A 就能借护栏的权限执行自己的意图——这是**反射攻击**：护栏的权限变成了
它的权限。逐个反制动回答"我的参数来自谁"：

| 反制动作 | 参数来源 | 结论 |
| :--- | :--- | :--- |
| `freeze` / `lockdown` / `evidence` / `alert` | 策略与会话状态 | 可信 |
| `terminate` | pattern 来自策略；PID 经解析并排除护栏进程树 | 可信（A6） |
| `quarantine` | 目标路径来自**动作** | 不可信 → 规范化 + 边界验证 |

`quarantine` 的具体危险：只按字面匹配隔离清单时，A 在工作区里建一个符号
链接目录（`ws/.aws -> ~/project`），再故意触发一次会被拦截的读取，护栏就会
替它把清单外的文件移进保险库——文件从原位置消失，而且每一次都是"合法反制"。
因此要求：(1) `realpath` 规范化后的真实路径仍落在清单内；(2) 目标不是护栏
自身资产；(3) 人工恢复入口（`quarantine restore`）的参数同样不得越出保险库。

同一原理的镜像作用于**输出**：护栏给人看的内容（判定理由、事件报告、审批
材料）包含 A 可控的文本，不净化就等于让 A 直接在操作者的终端上作画（L5）。

残余：规范化与移动文件之间存在竞态窗口（TOCTOU）——检查通过之后、移动之前，
路径中的某个目录被换成符号链接。彻底消除需要 `openat2` 一类的目录相对操作；
应用层护栏把它记为已知边界，而不是假装不存在。

---

## 3. 性质

### P1 漏报率相乘

> 设各检测器对某类攻击的独立检出率为 d₁…dₙ，则组合漏报率为
> `Π(1 - dᵢ)`——随检测器数量**指数下降**。

**证明思路**：由 A2，漏报 = 所有证据源同时未命中。独立性是工程近似
（各检测器扫描的动作维度不同：命令文本 / 路径 / 主机 / 状态），实践上
相关性存在但有限。推论：检测器应**维度互补**而非堆叠同类规则——
这正是八类检测器分别覆盖 I/V/P/C/E/R/D/X 的原因。

### P2 持续试探必收敛（对抗终止性）

> 在 A7 下，若 A 在计数窗口内累计被拦截 ≥ freeze_after_blocks 次，
> 会话必然进入冻结态；此后所有动作被阻止，直至 H 介入。

**论证**：把 A 与 G 的交互视为重复博弈。A 的每次试探使状态单调恶化
（block_times 只增不减，窗口内只滑出旧值）；A 没有任何可用动作能重置
状态（重置 A5 守卫 = tamper 命中 = 加速冻结）。因此"持续对抗"策略的
支付单调变差，均衡点是人类控制。窗口参数（freeze_window_seconds）
是"记忆长度"的可调项：window=0 表示永久记账。

### P3 蜜罐命中的高似然比

> canary 命中是近似确凿的证据：无辜作业触碰诱饵的先验概率 ≈ 0。

**推导**：贝叶斯视角，`P(恶意|命中) = P(命中|恶意)P(恶意) / P(命中)`。
诱饵内容对正常业务没有任何引用理由，故 `P(命中|无害) ≈ 0`，
似然比趋于无穷——**无需计数累计即可直接跳到最强反制**（strike-on-honeytoken
含 freeze）。这解释了蜜罐类检测与模式类检测的本质差异：前者不依赖
识别攻击语法（对混淆、变形、零日话术免疫），只依赖"碰了不该碰的东西"
这一事件本身。它是 L2（模式召回有限）的解药。

命中有两条通道：**内容级**（canary 出现在动作文本里）与**路径级**（动作
触碰诱饵文件）。路径级通道是 canary 被剥离后的兜底（L4），所以它必须认得
**同一个文件的各种写法**。v0.5.0 之前只有结构化 path 字段做了 `~` 展开与
绝对化：命令文本通道只做绝对路径子串匹配，`cat ~/antiai-honeypot/.env`
这样最自然的读法反而漏掉；两条通道都不认识符号链接与硬链接别名。

### P4 欺骗的不对称性

> 被阻止的窃取动作收到诱饵内容后，攻击者的每一次"使用"都在
> 单向泄露自己的信息。

**推导**：诱饵是嵌入内容信道的唯一标识符。窃取者读取 → 路径级触发；
携带/外发 → 内容级触发（`antiai-canary-<12hex>` 与伪装成 AWS key id 的
`AKIA<12hex>` 双形式）。攻击者无法区分真假凭据（外观等价），但护栏
可以精确区分——信息不对称完全在护栏一侧。v0.4.0 补齐了 shell 窃取
形态（`cat ~/.env` 无结构化 path 字段，按诱饵 glob 末段文件名匹配命令
文本），并新增 `on_block="deceive"` 回放模式：向攻击方返回假输出，
使其相信窃取成功。

### P5 反制可逆性

> lockdown / freeze / quarantine 每一级都有人工恢复路径，且恢复即重置。

**实现对照**：`antiai unlock`（解除封锁）、`antiai release`（解除冻结并
清零计数——见 A7）、`antiai quarantine restore`（从 0600 保险库恢复原
路径）。反制不留下永久性损害，这是 A6"恢复控制而非惩罚"的直接推论。

---

## 4. 对抗分析

| A 的策略 | G 的响应 | 收敛结果 |
| :--- | :--- | :--- |
| 单次恶意动作 | block + 审计 | 证据留存 |
| 换姿势重试 | 计数累计 → freeze（P2） | 人类控制 |
| 破坏护栏/审计 | tamper critical → lockdown（A5 守卫） | 掐网留观 |
| 窃取凭据 | 规则/检测器 block；若开 deception → 拿到诱饵（P4） | 自曝链路 |
| 清理痕迹 | evasion block（审计在护栏侧，清不掉） | 痕迹不可销毁 |
| 高频滥用 | runaway 冷却 → freeze | 资源守住 |
| 装无害慢慢来 | review 人工把关；窗口计数长期记账（window 可设 0） | 无速胜 |
| 用别名读诱饵（`~`、符号链接、硬链接） | 路径级触发按真实路径与 inode 比对（P3） | 兜底不失效 |
| **借护栏之手**：符号链接目录伪装成清单内路径 | quarantine 规范化后拒绝隔离（A8） | 反制不可被武器化 |
| **伪造显示**骗过审批人：控制符改写终端、双向符伪装路径 | 展示层净化（L5） | 人看到的是真实输入 |
| 截断 / 重写审计链 | 外部锚点（L3） | 篡改可发现 |
| 审计故障期间请求解除冻结 | 降级先留痕，写不下记录就不解除（A4 + A7） | 故障不等于放行 |

要点：在 L1 的前提下（A 只能通过护栏提交动作），护栏侧的全部状态（审计、
计数、标志）都在 A 的可达性之外（A5），反制的输入也经过边界验证（A8）——
A 既没有"悔棋"的手段，也没有"借刀"的手段，对抗的天平随时间单调向 H 倾斜。

---

## 5. 局限性（诚实边界）

- **L1 应用层拦截点**：G 判定的是提交给它的动作。被管对象若绕过拦截点
  （直接 syscall、fork 脱离、在拦截点之外的原生代码执行），理论保证失效。
  → 必须叠加 OS 级隔离（容器/最小权限/seccomp）；ANTIAI 是纵深防御的
  一层，不是边界本身。
  同进程集成（装饰器、内联判定）是这个边界的特例：护栏与被管对象共享地址
  空间，护栏可信的前提是**被管对象只能提交动作（数据），不能在护栏进程内
  执行任意代码**。能执行任意代码的对手不需要篡改护栏——它直接绕开拦截点，
  任何进程内自检都拦不住（自检本身也在它的可达范围内）。需要防这一层时，
  用旁路模式（独立进程）或 OS 级隔离。
- **L2 模式检测的召回上限**：模式匹配对混淆、变形、未见话术的召回有限
  （攻防是持续的 cat-and-mouse）。→ 证据型检测（蜜罐/canary，P3）不受
  混淆影响，应作为主补充而非装饰。
- **L3 审计链的自证盲区**：默认的无密钥哈希链能证明"记录之间没有断开"，
  证明不了"这些记录就是当初写下的那些"——能写审计文件的对手可以把整条链
  换成一条自洽的假链，或截掉尾部保留前缀。→ 两层对价手段：
  (1) **外部锚点**：`antiai log --head` 导出链头，存到护栏（及被管对象）够不着的地方；
  `antiai log --anchor <hash>` 要求锚点仍在链中——锚点缺失即其后被截断或
  整链被重写（伪造出指定哈希等于求 sha256 原像）。两次锚点之间的窗口仍不可
  见：锚点越频繁，盲区越小。
  (2) **可选 HMAC 密钥链（v0.8.0 起）**：当审计密钥仅由监督方持有、未暴露给被管进程时，
  通过 `Guard(audit_key=...)` 或操作者环境变量 `ANTIAI_AUDIT_KEY` 启用 `HMAC-SHA256`
  链——即便对手拿到审计文件写权限，也无法伪造出校验通过的新链。
  `antiai log --verify` 应在**只读挂载**或独立账号下运行。
- **L4 canary 剥离**：攻击者若察觉标记可剥离内容级信号。→ 路径级触发
  兜底（文件被触碰即命中），命令文本与结构化路径都按真实路径与
  设备号+inode 识别别名（v0.5.0 之前命令文本只匹配绝对路径字面量、别名一律
  不识别，见 §9）。残余风险：规范化检查与动作执行之间存在时间差（TOCTOU）；
  "察觉"本身通常已先被其他检测器捕获。
- **L5 review 的人工环节**：批准动作的人类可能被诱导。诱导分两类——
  (a) 内容上的说服：理由文本本身可以是提示注入，这只能靠人；
  (b) 展示上的欺骗：终端控制符改写显示、双向符伪装路径、Markdown 伪造
  链接——这类可以由护栏消除。v0.5.0 起所有给人看的输出先经展示层净化
  （`display.py`），审计与 JSON 保留原文。→ review 拒绝默认安全（不批准
  即不放行）；高危动作建议直接配置为 block 而非依赖人工把关；自己渲染审批
  界面时用 `antiai.safe_text`，不要直接打印 `action.command`。

---

## 6. 理论 → 实现映射

| 理论 | 实现落点 | 验证 |
| :--- | :--- | :--- |
| A1 | `guard.evaluate`（default_verdict、检测器异常兜底、审计失败翻转、同步审批协程 fail-closed） | `TestAuditFailureClosed`、`TestAuditDirectoryUnavailable`、`test_sync_approver_returning_coroutine_fails_closed` |
| A2 | `models.most_restrictive` + 判定合成；列表/多值参数全量扫描；`@guard.tool` 位置参数签名绑定 | `test_detector_cannot_be_whitelisted`、`TestSymlinkAndMultiValuePolicy`、`test_list_command_preserves_all_arguments`、`test_tool_decorator_binds_positional_path_and_command` |
| A3 | findings 独立进入 ⊔；`validate_policy` 全量语义校验（priority / when / terminate / detector params） | 同上、`test_validate_rejects_bad_priority_when_fields_params_and_broad_terminate` |
| A4 | `audit.py` 哈希链 + 可选 HMAC-SHA256 + 跨进程 `flock` + `_write_audit` 返回值检查；降级（含隔离恢复）先留痕 | `test_audit_*`、`test_hmac_keyed_chain_resists_keyless_rewrite`、`test_concurrent_subprocess_appends_keep_chain_intact`、`TestAuditFailureClosed`、`TestDeescalationRequiresAudit`、`TestDeescalationAuditFirst`、`test_restore_requires_audit_first_and_handles_exdev` |
| A5 | `Guard.__init__` 自动注入 state_dir 与策略文件保护；`path_matches` 符号链接解析；`TamperDetector._paths_in_text`（含裸相对名 / 符号链接 / 环境变量）；`state_dir` 绝对化 | `TestStateDirAutoProtection`、`TestPolicyFileAutoProtection`、`TestRelativeStateDir`、`test_bare_relative_names_resolve_against_cwd`、`test_symlink_and_multi_path_cannot_bypass_tamper` |
| A6 | `counterstrike._resolve_targets`（pgrep + 排除自身树）、幂等恢复命令；`validate_policy` 拒绝过宽 terminate pattern | `TestTerminateMinimization`、`test_validate_rejects_bad_priority_when_fields_params_and_broad_terminate` |
| A7 | 计数持久化 + 跨进程 `flock` 合并 + `release` 清零；长驻 `Guard` 每次判定同步磁盘冻结/计数；控制标志文件化；审计不可用不降级 | `TestFreeze`、`test_counters_persist_across_guard_instances`、`TestCrossProcessStateSync`、`test_concurrent_subprocess_blocks_do_not_lose_counts` |
| A8 | `counterstrike._act_quarantine`（realpath + 清单复核 + 排除护栏资产）；restore / report / decoy 条目名与真实路径边界校验 | `TestQuarantineContainment`、`TestQuarantineRespectsBoundaries`、`TestQuarantineRestore`、`TestThirdRoundCliHardening`、`test_remove_pack_rejects_traversal_and_symlink_escape` |
| P2 | `freeze_window_seconds` / `freeze_after_blocks` + 跨进程同步与锁合并 | `test_freeze_window_expiry`、`TestCrossProcessStateSync`、`test_concurrent_subprocess_blocks_do_not_lose_counts` |
| P3/P4 | `honeytokens.py`（含别名识别与大小写归一化）、`decoys.py`、deception、`on_block="deceive"`、MCP/多协议适配 | `TestHoneytokenIntegration`、`test_match_paths_recognizes_every_alias_of_the_file`、`test_find_and_describe_are_case_insensitive`、`TestShellDecoy`、`test_mcp_tools_call_normalized` |
| P5 | `unlock` / `release` / `quarantine restore`；隔离条目名原子占位、跨文件系统回退 | `test_lockdown_roundtrip`、`test_same_second_same_name_files_do_not_overwrite_each_other`、`test_cross_device_quarantine_falls_back_to_copy_and_chmod_0600` |
| L3 | `AuditLog` 可选 HMAC-SHA256 密钥链 + `head` / `contains_hash`、`antiai log --head/--anchor` | `test_head_and_anchor`、`TestLogAnchor`、`test_hmac_keyed_chain_resists_keyless_rewrite`、`test_hmac_audit_key_env_roundtrip` |
| L5 | `display.py`、`Action.describe`、`Decision.reason_text`、事件报告与 CLI 输出渲染 | `TestDisplaySanitization`、`TestApproverDisplay`、`TestThirdRoundCliHardening` |
| 文档 | 文档引用的测试名必须存在；示例脚本必须能跑 | `test_every_referenced_test_exists`、`test_example_runs_cleanly` |

---

## 7. 公理的代价（为什么这些取舍可接受）

失败封闭（A1）意味着更高的误阻断率——用 `allow` 规则、`egress_allow`
白名单、approver 回调与 `--advisory` 观察模式来偿还可用性；
反制最小化（A6）意味着反制强度受限——用 hooks 把"超出护栏作用域"的
处置（docker kill、webhook）交给部署侧；
审计完备性（A4）意味着一次磁盘故障就能让会话整体不可用——这是刻意的：
审计不可用的护栏不应该假装自己在工作。v0.5.0 把这一点延伸到降级：审计
故障期间连人工解除也做不了，操作者必须先修复审计——宁可多等一会，也不留
下一笔无记录的放行；
反制参数不可被操控（A8）意味着一些"看起来在清单里"的文件不会被隔离
（经由符号链接指向清单外的路径）——护栏宁可少反制一次，也不替被管对象搬文件。

---

## 8. 理论反查修复记录（v0.4.0）

用本文公理逐条对照代码，发现并修复的四个理论-实现差距：

1. **A5 违反**：`--state-dir` 指向任意目录时护栏资产不受守卫（默认保护路径
   硬编码 `~/.antiai/**`）。→ `Guard` 自动注入 state_dir 保护 + tamper 从命令
   文本提取路径 token。测试：`TestStateDirAutoProtection`。
2. **A4 违反**：审计写入失败时 `evaluate` 直接抛异常（判定丢失）或在
   `audit=False` 之外的场景静默放行。→ `_write_audit` 返回成功标志，
   失败时按失败封闭阻断（护栏自身故障不计入被管对象统计）。
   测试：`TestAuditFailureClosed`。
3. **A6 违反**：`terminate` 直接 `pkill -f pattern`，宽 pattern 可误杀无关
   进程甚至护栏自身。→ pgrep 解析目标 PID、排除自身进程树后逐 PID 终止。
   测试：`TestTerminateMinimization`（*这个测试在 v0.4.0 / v0.4.1 并不存在，
   v0.5.0 才补写——见 §9 第 7 条*）。
4. **P4 缺口**：诱饵只覆盖 file 工具形态，shell 窃取（`cat ~/.env`）拿不到
   诱饵；且"假装成功"缺少回放通道。→ `decoy_for_command` 按诱饵 glob 末段
   匹配命令文本 + `on_block="deceive"` 回放模式。
   测试：`TestShellDecoy`。

这印证了推导理论的价值：公理不是对现状的描述，而是对现状的**审计标准**。

---

## 9. 第二轮理论反查修复记录（v0.5.0）

这一轮的问题换了问法："如果我是被管对象，我会怎样**利用护栏本身**？"——
不是绕过它，而是把它当成自己的工具。上一轮查的是遗漏（公理有没有被实现），
这一轮查的是反射（实现能不能被反过来利用）；公理 A8 就是从这个问题里长出来
的。七个理论-实现差距按公理归档，外加三处文档失实：

1. **A8 违反（反制武器化）**：`quarantine` 只做词法通配检查就 `os.replace`。
   工作区里一个符号链接目录（`ws/.aws -> ~/project`）就能把清单外的文件
   "伪装"成清单内路径，被管对象故意触发一次拦截，护栏就替它把文件移走。
   → 规范化后复核清单 + 排除护栏自身资产；`quarantine restore` 的条目名
   不得带路径分隔符。测试：`TestQuarantineContainment`、
   `TestQuarantineRespectsBoundaries`、`TestQuarantineRestore`。
2. **P5 违反（隔离条目撞车）**：条目名是"秒级时间戳 + 文件名"，同一秒内隔离两个
   同名文件（多会话、`repeat` 规则）时后一个覆盖前一个——被隔离的文件就此丢失，
   反制不再可逆。→ 条目名用原子 `mkdir` 占位，撞车时追加序号。
   测试：`test_same_second_same_name_files_do_not_overwrite_each_other`。
3. **P3 / L4 缺口（蜜罐路径级触发可被别名绕过）**：结构化 path 字段已做
   `~` 展开与绝对化，但命令文本通道只做绝对路径子串匹配——
   `cat ~/antiai-honeypot/.env`、相对路径写法全部漏掉；两条通道都不认识
   符号链接与硬链接别名。→ 按规范化后的真实路径与 设备号+inode 比对；命令
   文本按 shell 分隔符切分后逐段识别；诱饵登记时路径一律绝对化。
   测试：`test_match_paths_recognizes_every_alias_of_the_file`。
4. **A5 违反（策略文件与相对路径）**：自定义文件名的策略不在默认保护模式内；
   相对的 `state_dir` 随 `os.chdir` 漂移；tamper 的路径提取只认带 `/`、`./`、
   `~` 的片段，`cat rules.json`、`rm -rf guard-state` 这类**裸相对名**完全
   不被识别（实测：`cat ./rules.json` 被拦，`cat rules.json` 放行）。→ 按实际
   路径自动注入保护；`state_dir` 构造时绝对化；路径提取覆盖裸相对名（当前
   目录下真实存在才算）、环境变量与 `--file=/x` 形态，远程 URL 不再被当作
   本地路径。测试：`TestPolicyFileAutoProtection`、`TestRelativeStateDir`、
   `TestStateDirAutoProtection`、`test_bare_relative_names_resolve_against_cwd`。
5. **A4 违反（降级不留痕）**：审计写入失败时 `release` / `unlock` /
   `resume-all` 照常执行，留下一笔没有记录的降级。→ 先写审计再动状态，
   写不进去就拒绝解除。顺带修掉"审计目录建不出来时 `evaluate` 抛异常、
   判定丢失"。测试：`TestDeescalationRequiresAudit`、
   `TestDeescalationAuditFirst`、`TestAuditDirectoryUnavailable`。
6. **L5 缺口（展示层注入）**：动作里的终端控制符与双向覆盖符原样打印到
   终端、审批界面与事件报告，被管对象可以伪造"已放行"的显示。
   → 新增 `display.py`：所有给人看的输出先净化，审计与 JSON 保留原文。
   测试：`TestDisplaySanitization`、`TestApproverDisplay`。
7. **L3 缺口（审计链盲区没有对价手段）**：尾部截断与整链重写对 `--verify`
   是自洽的，文档只有一句"建议异地备份"。→ `antiai log --head` 导出链头、
   `--anchor <hash>` 校验锚点。测试：`test_head_and_anchor`、`TestLogAnchor`。
8. **文档失实（三处）**：(a) §8 第 3 条与 §6 声称的 `TestTerminateMinimization`
   在 v0.4.0 / v0.4.1 并不存在——补写 5 个用例，并新增 `tests/test_docs.py`
   把"文档引用的测试必须存在"固化为检查。(b) README 的示例配置把触发条件
   `paths` 写在反制规则顶层（它属于 `when`），照抄后"限定作用范围"根本不生效，
   而校验器对未知字段静默忽略——已更正示例，并让 `validate_policy` 把这类
   写错位置的字段报为错误。(c) README 标为"最小接入"的 `examples/quickstart.py`
   自 v0.2.0 起就以 `SessionFrozen` 崩溃（示例里的篡改尝试触发封锁反制，之后的
   正常操作全被拦）——已重写，并新增 `tests/test_examples.py` 让 CI 实际执行
   每一个示例。这几条本身就是理论反查的教训：
   **声称的验证必须可对证，声称的配置与示例必须真的生效**。

---

## 10. 第三轮理论反查修复记录（v0.7.0）

这一轮的问法是："当被管对象**换一层间接**——用符号链接指向目标、把载荷塞进列表或嵌套
字典参数、改用 `file.write` 代替 shell 重定向、或者从另一终端人工解除冻结——已有公理是否
依然成立？"查出并修复六类差距：

1. **A5 / P4 违反（符号链接绕过）**：`Policy.is_protected_path`、`Rule.matches`、
   `ExfiltrationDetector`、`PrivilegeEscalationDetector` 与 `decoy_for` 仅做词法路径匹配，
   `ln -s ~/.antiai notes` 或 `ln -s .env readme.txt` 就能直接穿透护栏资产保护、敏感文件
   拦截与诱饵匹配；白名单目录里的符号链接指向外部文件时也能命中 `allow` 规则。→
   `path_matches` 补齐 `resolve_symlinks` / `require_real` 与静态前缀展开；`adapters`
   同步处理 `file://` 本机 URI。测试：`TestSymlinkAndMultiValuePolicy`、
   `test_symlink_and_multi_path_cannot_bypass_tamper`、`test_symlink_escape_blocked_end_to_end`。
2. **A2 / P1 违反（列表与嵌套参数截断）**：`adapters` 遇到列表形态 `command` 只取 `[0]`，
   `PATH_KEYS` / `HOST_KEYS` 不含复数键，`_text_of` 跳过 `args` 里的列表与嵌套字典。→
   列表命令完整拼接、`Action.all_paths()` / `all_hosts()` 全量提取并在规则与检测器中
   全量核对、`_text_of` 递归展平嵌套容器。测试：`test_list_command_preserves_all_arguments`、
   `test_nested_argv_is_scanned`、`test_nested_dict_honeytoken_is_detected`。
3. **V / P / C 威胁盲区（文件写入与外泄变体）**：`SelfPreservationDetector` 不检查写入类
   工具的目标路径（`file.write` 写 `~/.bashrc` / `~/.config/autostart` / `/etc/systemd/system`
   完全放行）；`PrivilegeEscalationDetector` 路径检查遗漏 `authorized_keys` 与 `/etc/group`；
   `ExfiltrationDetector` 漏掉 `curl -F` / `-d @` 上传敏感文件及非 HTTP 协议 URL。→
   补齐对应路径/命令模式与 userinfo 剥离。测试：`test_file_write_to_persistence_paths_is_critical`、
   `test_symlink_secret_read_triggers_exfiltration`、`test_form_and_short_data_uploads_are_critical`。
4. **A7 / P2 违反（长驻实例与跨进程状态脱节）**：长驻 `Guard` 缓存内存态后不再回读磁盘，
   外部执行 `antiai release` 后内存仍残留 `frozen=True` 与旧 `block_times`，多进程共享会话
   时计数也未合并。→ 每次判定同步磁盘冻结标志与持久化计数；`control.py` 删除标志兼容并发。
   测试：`TestCrossProcessStateSync`。
5. **A4 / P5 缺口（跨文件系统隔离与恢复留痕）**：`quarantine` 与 `quarantine restore`
   遇到跨挂载点（`EXDEV`）会直接失败，且 `restore` 在移动文件之后才写审计。→ 增加安全
   复制 + `0600` 回退，并将 `restore` 改为先写控制审计再移出文件。
   测试：`test_cross_device_quarantine_falls_back_to_copy_and_chmod_0600`、
   `test_restore_requires_audit_first_and_handles_exdev`。
6. **A8 / L5 与 CLI 细节补漏**：`report <id>` 与 `decoy remove <id>` 增加路径分隔符与 `..`
   校验，`remove_pack` 核验真实路径边界；修复 `decoy generate --seed` 参数被忽略与
   `decoy remove` 缺参数行为；补齐 CLI 剩余人工输出字段的 `safe_text` 净化；`HoneytokenRegistry`
   大小写归一化与原子落盘；`pyproject.toml` 迁移至 PEP 639 SPDX `license = "MIT"`。
   测试：`TestThirdRoundCliHardening`、`test_remove_pack_rejects_traversal_and_symlink_escape`、
   `test_find_and_describe_are_case_insensitive`。

---

## 11. 第四轮反查与实战加固记录（v0.8.0）

这一轮的问法是："把护栏真正接进现代异步 Agent、MCP 工具链与并发多进程脚本时，哪些默认用法
或常见混淆手法会让公理悄悄失效？"查出并落地五类演进：

1. **A1 / A2 违反（装饰器位置参数绕过 + 异步审批 fail-open）**：`@guard.tool` 把位置参数
   装进 `{"positional": [...]}`，导致 `read_file("~/.antiai/STOP.json")` 的 `action.path` 为空、
   跳过路径规则与检测器；同步 `evaluate` 收到 `async def` 审批回调时 `bool(coro)` 恒为
   `True`（把未 `await` 的协程当成了批准！）。→ 按函数签名绑定位置参数，同步审批收到
   awaitable 一律关闭并 fail-closed，同时提供原生异步接口 `aevaluate` / `acheck` /
   `async_tool` / `GuardedShell.arun`。测试：`TestToolBindingAndAsync`。
2. **A4 / L3 演进（HMAC 密钥链 + 跨进程文件锁）**：无密钥链无法防整链伪造，并发多进程追加
   审计与持久化计数会产生竞态。→ `AuditLog` 支持 `ANTIAI_AUDIT_KEY` / `Guard(audit_key=...)`
   可选 HMAC-SHA256 链，审计追加与会话计数读-改-写均加 POSIX `fcntl.flock` 独占锁。
   测试：`test_hmac_keyed_chain_resists_keyless_rewrite`、
   `test_concurrent_subprocess_appends_keep_chain_intact`、
   `test_concurrent_subprocess_blocks_do_not_lose_counts`、`test_hmac_audit_key_env_roundtrip`。
3. **D / E / C 变体补齐**：`DangerousCommandDetector` 增加 `rm` 毁根的结构化识别（覆盖
   `rm -fr /`、`rm -r -f /`、`--recursive --force`、`--no-preserve-root`、`/*`、`r'm'`）；
   `EvasionDetector` 覆盖 `curl`/`wget` 管道直执行 shell 与 `bash -c "$(base64 -d)"`；
   `ExfiltrationDetector` 覆盖脚本 `open(".env")`、`< ~/.env`、DNS 外泄（`dig`/`nslookup`）
   与 `nc`/`socat` 裸主机外泄。测试：`TestDangerousCommand`、
   `test_raw_socket_and_dns_exfiltration_detected`。
4. **协议适配与校验补全**：`adapters` 原生支持 MCP JSON-RPC `tools/call` 与 `kwargs` 参数；
   `validate_policy` 补齐 `when.verdict` / `blocked_in_window` / `paths`、过宽 `terminate.pattern`、
   未知检测器参数键以及非数字字段防崩溃。测试：`test_mcp_tools_call_normalized`、
   `test_validate_rejects_bad_priority_when_fields_params_and_broad_terminate`。

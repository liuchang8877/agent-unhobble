# agent-unhobble

**通用、模型无关的 Agent Prompt & Harness 审计与修复 Skill。**

适用于 **Claude Code、Codex、Antigravity、Cursor** 以及任意自研 **Python / TypeScript / Go** Agent 项目（OpenAI / Anthropic / Gemini / DeepSeek / Qwen 通用）。

> **核心理念**：给 Agent 松绑不是「无脑砍字数」，而是把**过期的旧模型拐杖**与**真实业务背景 / 代码级安全边界**彻底拆开。

---

## 为什么需要它？

过去一年为了给旧模型兜底，大多数团队都在 `AGENTS.md`、`CLAUDE.md`、Skills 和 Agent 循环代码里堆满了一堆「好习惯」：
- 每步套审查模型、强制委派子 Agent、做完再复查一遍 → **强模型上准确率 0 提升，账单却涨 23%～89%**；
- 同文件规则左右互搏、旧文件暗中覆盖新模板、引用早已删掉的本地路径；
- 半路改写系统提示词/工具列表砸碎思考链与缓存、压缩开启时塞虚假倒计时逼出提前交卷、往 `tool_result` 拼提醒被误判为提示词注入。

但一刀切删提示词同样危险——最值钱的业务语境、工具契约和安全红线往往一起被误杀。

`agent-unhobble` 把这套松绑流程沉淀为可直接运行的 **Agent Skill + 零依赖只读扫描脚本**：

1. **安全隔离版 `git blame` 清账**：自动跳过 `.env` / 凭据文件、禁用仓库 Git hooks，查清每条规则的来历；
2. **四张牌决策分流**：`① 直接拆 (remove)` / `② 换代重调 (re-set)` / `③ 先测再定 (measure)` / `④ 必须死守 (keep)`；
3. **Keep List 自动防误杀**：自动识别凭据安全红线与外部平台物理限制，标注 `KEEP` 防止机械删错；
4. **只提案不静默改写 + Eval 门禁**：一改动一 Hunk，先审再改，附带真实长任务验收清单。

---

## 快速安装与使用

### 方式 1：安装为 Agent Skill（Antigravity / Claude Code / Codex / Cursor）

```bash
# 克隆到本地统一 skills 目录
git clone https://github.com/liuchang8877/agent-unhobble.git ~/.agents/skills/agent-unhobble

# 如使用 Claude Code，软链一份到 ~/.claude/skills/
ln -s ~/.agents/skills/agent-unhobble ~/.claude/skills/agent-unhobble
```

安装后直接在对话里说：
- 「用 `agent-unhobble` 审计一下当前仓库的提示词和 Agent 代码」
- 「帮我给这个项目的 `AGENTS.md` / Skills 做一次松绑体检，先出报告和 Diff」

### 方式 2：直接独立跑扫描脚本（零依赖，macOS / Linux 通用）

```bash
# 对任意仓库跑只读体检（输出 Markdown 报告）
bash ~/.agents/skills/agent-unhobble/scripts/audit-scan.sh /path/to/your-repo

# 输出 JSON（方便接入 CI）
bash ~/.agents/skills/agent-unhobble/scripts/audit-scan.sh /path/to/your-repo --format json
```

---

## 目录结构

```text
agent-unhobble/
├── SKILL.md                        # Agent 技能主入口（4 步审计与修复协议）
├── scripts/
│   └── audit-scan.sh               # 只读静态扫描 + 隔离 git blame 溯源脚本（纯 Bash + Python3 标准库）
├── references/
│   └── four-cards-rubric.md        # 四张牌决策矩阵 + 10 条 Keep List + 强弱模型避坑表
├── LICENSE                         # MIT
└── README.md
```

---

## 重要提醒：强模型与小模型别一刀切

- **前沿强推理模型**：优先拆除冗余复查、固定流程脚本与思考脚手架，保留目标、验收标准与硬边界。
- **中小模型 / 本地开源模型（7B–35B）**：**谨慎拆脚手架**，优先用本工具清理规则自相矛盾、失效路径与代码层暗坑。

---

## 参考与致谢

方法论受 Anthropic 工程文章 [Unhobbling agent harnesses](https://claude.dev/blog/unhobbling-agent-harnesses/) 启发，并面向多模型、多 Agent 工程栈做了通用化与脚本化沉淀。

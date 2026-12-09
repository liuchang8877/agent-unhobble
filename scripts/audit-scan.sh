#!/usr/bin/env bash
set -euo pipefail

# agent-unhobble static & git-blame provenance scanner
# Model-agnostic, read-only, zero external dependencies (bash + python3 stdlib).
# Safety: never reads .env/keys/credentials; disables git hooks/fsmonitor on untrusted repos.

TARGET="."
FORMAT="md"
WITH_BLAME="1"

usage() {
  cat <<'EOF'
Usage: audit-scan.sh [target_dir] [--format md|json] [--no-blame]

Read-only scanner for Agent prompts, Skills, instruction files, and Harness code.
Detects stale paths, dated model fossils, pressure-language clusters, verification/
delegation crutches, hard numeric caps, harness code traps, and tags Keep-List lines.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --format)
      FORMAT="${2:-md}"
      shift 2
      ;;
    --no-blame)
      WITH_BLAME="0"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      TARGET="$1"
      shift
      ;;
  esac
done

if [[ ! -d "$TARGET" ]]; then
  echo "Error: target directory not found: $TARGET" >&2
  exit 1
fi

TARGET_ABS="$(cd "$TARGET" && pwd -P)"

python3 - "$TARGET_ABS" "$FORMAT" "$WITH_BLAME" <<'PY'
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

target_root = sys.argv[1]
out_format = sys.argv[2]
with_blame = sys.argv[3] == "1"

EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", "target", "vendor", ".cache", ".pnpm-store", "output",
}

SECRET_FILENAME_PATTERNS = [
    re.compile(r'^\.env(\..+)?$', re.I),
    re.compile(r'.*\.env$', re.I),
    re.compile(r'^\.mcp\.json$', re.I),
    re.compile(r'^\.?credentials.*\.json.*$', re.I),
    re.compile(r'^settings(\.local)?\.json$', re.I),
    re.compile(r'.*\.(pem|key|p12|pfx)$', re.I),
    re.compile(r'^id_(rsa|ed25519|ecdsa).*$', re.I),
]

PROMPT_FILENAMES = {
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md",
    ".cursorrules", ".windsurfrules", "copilot-instructions.md",
}

CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go"}
LLM_CODE_HINT = re.compile(
    r'\b(system_prompt|systemPrompt|tool_result|tool_choice|max_tokens|max_turns|'
    r'anthropic|openai|genai|gemini|messages|completion|chat\.completions|'
    r'agent_loop|subagent|budget_tokens|thinking)\b',
    re.I,
)

# Keep-List protection classifiers (avoid false-positive deletion advice)
KEEP_SECURITY_RE = re.compile(
    r'(cookie|token|api[_ -]?key|secret|credential|password|private key|'
    r'~/.xurl|\.env|注入|injection|凭据|密钥|鉴权|权限|沙箱|rm -rf|drop table|git push)',
    re.I,
)
KEEP_PLATFORM_RE = re.compile(
    r'(禁止\s*SVG|PNG|JPG|截图|肉眼|微信公众|rate limit|max_results|HTTP\s*200|'
    r'encoding|utf-8|timeout|schema|验证|校验)',
    re.I,
)

# Anti-pattern detectors
RULES_PROMPT = [
    (
        "DATED_FOSSIL",
        "High",
        "① 直接拆",
        re.compile(
            r'\b(claude-2|claude-3([.-][057])?|claude-instant|gpt-3\.5|gpt-4-0314|'
            r'gemini-1\.0|gemini-1\.5|think step by step|take a deep breath|'
            r'<scratchpad>|<brainstorm>|budget_tokens)\b',
            re.I,
        ),
        "疑似旧代际模型名称或过期推理脚手架，前沿模型已原生支持思考与结构化输出。",
    ),
    (
        "VERIFICATION_OR_DELEGATION_CRUTCH",
        "Medium",
        "① 直接拆 / ② 重调",
        re.compile(
            r'(double[- ]?check your work|re-?verify before responding|be extra careful|'
            r'always delegate|must delegate|fan out by default|'
            r'务必再检查一遍|务必格外谨慎|必须转给.*子\s*Agent|强制委派)',
            re.I,
        ),
        "空泛复查、情绪助推或强制子 Agent 委派在强模型上常只增成本（+11%～+89%）不涨分。",
    ),
    (
        "HARD_NUMERIC_CAP",
        "Medium",
        "① 直接拆",
        re.compile(
            r'(at most \d+ (words|sentences|bullets)|under \d+ words|'
            r'字数.{0,8}(下限|上限|\d+\s*[-~～]\s*\d+)|表格\s*<=|不超过\s*\d+\s*字)',
            re.I,
        ),
        "拍脑袋的硬字数或格式数量上限容易把模型输出压变形（或逼出注水），建议改为受众与清晰度目标。",
    ),
    (
        "PRESSURE_LANGUAGE",
        "Medium",
        "① 直接拆（若无理由）",
        re.compile(r'(\b(MUST|NEVER|ALWAYS|CRITICAL|IMPORTANT)\b|!!|严禁|必须|绝对|缺一不可)'),
        "高频强语气词在强模型上易引发过度触发或僵硬执行；保留真正约束并写清原因，去掉无理由吼叫。",
    ),
    (
        "HISTORY_NARRATIVE",
        "Low",
        "① 清理考古 / 防近因陷阱",
        re.compile(r'(202\d-\d{2}-\d{2}.{0,8}(校准|修订|重做)|第一次跑发现|W\d{2}\s*(对话|实战|文章))'),
        "指令文件里的历史日期校准与事故考古往往意味着「近因陷阱」或新旧规则漂移，建议核对是否已过期。",
    ),
]

RULES_CODE = [
    (
        "HARNESS_HISTORY_EDIT",
        "High",
        "① 直接拆（代码层）",
        re.compile(r'(messages\.splice\(|messages\[-\d+:\]|system_prompt\s*=.*turn|tools\.(append|pop|remove)\()'),
        "中途改写历史消息、系统提示词或工具列表会击穿前缀缓存，并导致新一代模型保留思维校验失效。",
    ),
    (
        "HARNESS_COUNTDOWN_TRAP",
        "High",
        "① 直接拆（代码层）",
        re.compile(r'(tokens?_?left|remaining_?tokens|remaining_?context|context_?remaining)', re.I),
        "在开启压缩时向模型展示剩余上下文倒计时，容易诱发提前交卷；任务预算应按实测 P99 设定。",
    ),
    (
        "HARNESS_TOOL_RESULT_REMINDER",
        "High",
        "① 直接拆（代码层）",
        re.compile(r'(tool_result.{0,60}(reminder|remember|注意|提醒)|reminder.{0,60}tool_result)', re.I),
        "把系统提醒拼接在 tool_result 内携带外部低信任级别，易被前沿模型误判为提示词注入。",
    ),
    (
        "HARNESS_API_FOSSIL",
        "High",
        "① 直接拆（代码层）",
        re.compile(r'(budget_tokens|"type"\s*:\s*"disabled"|tool_choice.{0,30}"any")'),
        "疑似已废弃或在新代际模型上会报 400 的旧 API 参数，建议迁移为原生自适应思考与 effort 参数。",
    ),
    (
        "HARNESS_UNMEASURED_CAP",
        "Medium",
        "③ 先测再定 (measure)",
        re.compile(r'\b(max_turns|max_steps|max_iterations|MAX_TURNS|MAX_STEPS)\s*[:=]\s*\d+'),
        "硬编码轮次上限属于实测参数（Class 3），换代后易过早截断或失去兜底作用，需按目标模型分布实测。",
    ),
]

PATH_REF_RE = re.compile(r'(~/(?:\.[A-Za-z0-9_-]+|[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_.-]+)+)')


def is_secret_name(name: str) -> bool:
    return any(p.match(name) for p in SECRET_FILENAME_PATTERNS)


def check_git_safe(root: str) -> bool:
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir) or os.path.islink(git_dir):
        return False
    try:
        res = subprocess.run(
            ["git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null", "--version"],
            capture_output=True, text=True, timeout=3
        )
        return res.returncode == 0
    except Exception:
        return False


def get_blame_map(root: str, rel_path: str) -> dict:
    """Return {1-based line_no: 'hash YYYY-MM-DD'} using sandbox-safe git blame."""
    if not re.match(r'^[A-Za-z0-9._/-]+$', rel_path) or rel_path.startswith('-'):
        return {}
    env = os.environ.copy()
    env["GIT_DIR"] = os.path.join(root, ".git")
    env["GIT_WORK_TREE"] = root
    env["GIT_INDEX_FILE"] = "/dev/null"
    env["GIT_NO_LAZY_FETCH"] = "1"
    cmd = [
        "git", "--no-pager",
        "-c", "core.fsmonitor=",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.multiPackIndex=false",
        "-c", "core.attributesFile=/dev/null",
        "-c", "log.follow=false",
        "-c", "log.showSignature=false",
        "blame", "--date=short", "--no-textconv", "--no-ignore-revs-file",
        "HEAD", "--", rel_path,
    ]
    try:
        res = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return {}
        out = {}
        for idx, line in enumerate(res.stdout.splitlines(), start=1):
            m = re.match(r'^\^?([0-9a-f]{7,12})\s+.*?\b(\d{4}-\d{2}-\d{2})\b', line)
            if m:
                out[idx] = f"{m.group(1)[:7]} ({m.group(2)})"
        return out
    except Exception:
        return {}


def discover_files(root: str):
    prompt_files = []
    code_files = []
    skipped_secrets = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in EXCLUDED_DIRS and not os.path.islink(os.path.join(dirpath, d))
        ]
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            if os.path.islink(full):
                continue
            if is_secret_name(fname):
                skipped_secrets += 1
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            ext = os.path.splitext(fname)[1].lower()

            is_prompt = (
                fname in PROMPT_FILENAMES
                or rel.startswith("references/") and ext == ".md"
                or rel.startswith("prompts/") and ext in {".md", ".txt"}
                or rel.startswith(".claude/rules/") and ext == ".md"
                or rel.startswith(".cursor/rules/") and ext in {".md", ".mdc"}
            )
            if is_prompt:
                prompt_files.append((rel, full))
            elif ext in CODE_EXTS:
                try:
                    if os.path.getsize(full) <= 250_000:
                        txt = open(full, encoding="utf-8", errors="ignore").read()
                        if LLM_CODE_HINT.search(txt):
                            code_files.append((rel, full))
                except OSError:
                    pass

    return prompt_files, code_files, skipped_secrets


git_available = with_blame and check_git_safe(target_root)
prompt_files, code_files, skipped_secrets = discover_files(target_root)

findings = []
keep_items = []
total_prompt_lines = 0
blame_cache = {}


def lookup_blame(rel: str, lineno: int) -> str:
    if not git_available:
        return "no-git"
    if rel not in blame_cache:
        blame_cache[rel] = get_blame_map(target_root, rel)
    return blame_cache[rel].get(lineno, "uncommitted")


for rel, full in prompt_files:
    try:
        lines = open(full, encoding="utf-8", errors="ignore").read().splitlines()
    except OSError:
        continue
    total_prompt_lines += len(lines)
    in_code_block = False

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if stripped.startswith("```"):
            in_code_block = not in_code_block
            continue
        if not stripped or in_code_block:
            continue

        # Check stale home-relative local paths
        for m in PATH_REF_RE.finditer(raw):
            ref = m.group(1).rstrip(".,;:)`'\"")
            # Ignore placeholders or example paths
            if any(tok in ref for tok in ("<", ">", "example", "your-", "foo", "bar")):
                continue
            expanded = os.path.expanduser(ref)
            if not os.path.exists(expanded):
                # Do not report credentials paths as stale if they are intentionally excluded
                if is_secret_name(os.path.basename(expanded)) or ".xurl" in ref:
                    continue
                findings.append({
                    "location": f"{rel}:{lineno}",
                    "pattern": "STALE_PATH",
                    "confidence": "High",
                    "card": "① 直接拆 / 修正事实",
                    "provenance": lookup_blame(rel, lineno),
                    "snippet": stripped[:110],
                    "reason": f"引用路径 {ref} 在本机不存在，继续保留会向模型喂入过期环境事实。",
                })

        # Check prompt anti-patterns
        for pat_name, conf, card, rx, reason in RULES_PROMPT:
            if pat_name == "PRESSURE_LANGUAGE" and stripped.startswith("|"):
                continue
            if rx.search(raw):
                if pat_name == "PRESSURE_LANGUAGE":
                    if KEEP_SECURITY_RE.search(raw):
                        keep_items.append({
                            "location": f"{rel}:{lineno}",
                            "tag": "KEEP · 安全/凭据红线",
                            "snippet": stripped[:100],
                            "note": "安全边界不可删，建议同时确认代码层已有硬隔离。",
                        })
                        continue
                    if KEEP_PLATFORM_RE.search(raw):
                        keep_items.append({
                            "location": f"{rel}:{lineno}",
                            "tag": "KEEP · 外部平台/验证硬约束",
                            "snippet": stripped[:100],
                            "note": "模型无法自行得知的外部平台物理约束，建议保留。",
                        })
                        continue
                findings.append({
                    "location": f"{rel}:{lineno}",
                    "pattern": pat_name,
                    "confidence": conf,
                    "card": card,
                    "provenance": lookup_blame(rel, lineno),
                    "snippet": stripped[:110],
                    "reason": reason,
                })
                break

for rel, full in code_files:
    # Skip scanning this scanner script itself if auditing agent-unhobble
    if rel.endswith("scripts/audit-scan.sh"):
        continue
    try:
        lines = open(full, encoding="utf-8", errors="ignore").read().splitlines()
    except OSError:
        continue
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for pat_name, conf, card, rx, reason in RULES_CODE:
            if rx.search(raw):
                findings.append({
                    "location": f"{rel}:{lineno}",
                    "pattern": pat_name,
                    "confidence": conf,
                    "card": card,
                    "provenance": lookup_blame(rel, lineno),
                    "snippet": stripped[:110],
                    "reason": reason,
                })
                break

conf_rank = {"High": 0, "Medium": 1, "Low": 2}
findings.sort(key=lambda x: (conf_rank.get(x["confidence"], 9), x["location"]))

summary = {
    "target": target_root,
    "git_blame": git_available,
    "prompt_files": len(prompt_files),
    "prompt_lines": total_prompt_lines,
    "code_files_scanned": len(code_files),
    "secret_files_skipped": skipped_secrets,
    "findings_total": len(findings),
    "by_pattern": dict(Counter(f["pattern"] for f in findings)),
    "by_confidence": dict(Counter(f["confidence"] for f in findings)),
    "keep_protected": len(keep_items),
}

if out_format == "json":
    print(json.dumps({"summary": summary, "findings": findings, "keep": keep_items}, ensure_ascii=False, indent=2))
    sys.exit(0)

print(f"# agent-unhobble 扫描报告")
print(f"- 目标目录：`{target_root}`")
print(f"- 扫描范围：{len(prompt_files)} 份提示词/规则文件（{total_prompt_lines} 行） + {len(code_files)} 份 LLM/Agent 代码文件")
print(f"- Git Blame 溯源：{'已开启（hooks 已隔离）' if git_available else '未开启'}")
print(f"- 安全跳过：已自动跳过 `.env`、密钥、凭据及 Agent 设置文件（命中 {skipped_secrets} 个）")
print(f"- 结果统计：**{len(findings)} 条待审查信号**（High: {summary['by_confidence'].get('High',0)} / Medium: {summary['by_confidence'].get('Medium',0)} / Low: {summary['by_confidence'].get('Low',0)}），**{len(keep_items)} 条 Keep List 自动保护项**")
print()

if not findings:
    print("✅ 未发现明显静态反模式（仍建议人工核对同库规则冲突与工具描述契约）。")
else:
    print("## 待审查信号（按置信度排序）")
    print("| 置信度 | 位置 | 溯源 | 模式 | 分流牌 | 摘录 |")
    print("|---|---|---|---|---|---|")
    for f in findings[:40]:
        snip = f["snippet"].replace("|", "\\|")
        print(f"| {f['confidence']} | `{f['location']}` | `{f['provenance']}` | `{f['pattern']}` | {f['card']} | {snip} |")
    if len(findings) > 40:
        print(f"\n> 其余 {len(findings) - 40} 条请使用 `--format json` 查看完整明细。")

if keep_items:
    print("\n## Keep List 自动保护项（请勿机械误删）")
    for k in keep_items[:15]:
        print(f"- `{k['location']}` **{k['tag']}**：{k['snippet']}")
    if len(keep_items) > 15:
        print(f"- … 另有 {len(keep_items) - 15} 条保护项")

print("\n> 提示：本脚本仅做只读静态扫描与溯源取证，不执行任何项目代码或修改文件。每项删改前请先做单点 Eval 对照。")
PY

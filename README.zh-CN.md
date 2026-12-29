# cross-family-review-gate

**别再让 AI 模型给自己改作业。**

`cross-family-review-gate` 是一个 **零第三方依赖（纯 Python 3.11+ 标准库）、Fail-Closed 的服务端 CI 合并门禁**，强制校验 Pull Request 必须经过**跨模型家族独立评审**，并基于信任基线策略与真实 Git Diff 做确定性复算。

开箱即用支持 **GitHub Actions** 与 **Forgejo / Gitea Actions**。[English README](README.md)

![架构图](docs/architecture.svg)

---

## 核心解决什么问题？

绝大多数 AI 编程流水线都会掉进 **「自评陷阱（Self-Grading Trap）」**：同一个模型家族写完代码自己审自己，顺手回复 LGTM，把隐蔽的边界与安全缺陷直接合进主线。

靠提示词劝 AI「严格审查」会随上下文变长迅速失效；真正可靠的是**零 Token、服务端确定性门禁**：

1. **强制跨家族隔离**：`author_family != reviewer_family`（如 `openai`、`anthropic`、`google`、`deepseek`、`zhipu`、`qwen`、`meta`、`human` 严格回避自审）；`reviewer`、`author_id`、`reviewer_id` 均为必填，`reviewer_id` 不得等于 `author_id`，终审不得与一审或作者同席。
2. **禁止自签回执（`strict` 严格模式，默认）**：PR 正文里的回执只是未签名文本，门禁只接受 `attestation_sig` 为**全字段规范 JSON 载荷**的 HMAC-SHA256 签名——载荷绑定回执全部 17 个字段（`head_sha`、`author_family`、`author_id`、`reviewer`、`reviewer_id`、`reviewer_family`、`verdict`、`p0`、`p1`、豁免与终审字段、`approval_id`）以及仓库、PR 编号与策略摘要，密钥存于 `REVIEW_GATE_HMAC_KEY`，恒定时间比对；签名后改动任意一个字段都会被拒（`attestation_invalid`）。
   `advisory` 模式（`--trust-mode advisory` 或策略 `"trust_mode": "advisory"`）仅信任未签名 PR 正文，只供本地试跑，输出恒为 `"attested": false`。
3. **禁止复用过期回执**：回执中的 `head_sha` 必须是 PR 当前提交的**完整 40 位十六进制 id**，任何新提交、rebase 或短前缀都会立刻令旧回执失效。
4. **抗篡改策略与真实 Diff 复算**：
   - 从受信任基线 `base_sha` 读取策略（`git show <base>:<path>`），阻止 PR 在同一变更中削弱自身门禁，策略摘要还参与签名载荷；
   - 使用 `GIT_ATTR_SOURCE=<base_sha>`、`GIT_ATTR_NOSYSTEM=1` 与 `--text` 计算三点真实 diff，彻底堵死 PR 侧提交 `.gitattributes`（`* binary`）清零行数的绕过手法；
   - 使用 `-z` 解析重命名，对新旧两条路径同时做红线匹配，但改名文件的行数只计一次。
5. **风险分级与体积熔断**：
   - 常规 PR（`<= 400` 行且无红线路径）：1 次跨家族 `PASS`（`p0: 0, p1: 0`）即放行；
   - **红线路径**（`.github/`、`auth/`、`security/`、`migrations/`、`deploy/`、`pyproject.toml` 等，可自定义）：强制要求跨家族一审 + 白名单**终审角色**（`final_reviewer`）+ 审批单号（`approval_id`）；
   - **超大 PR 熔断**（超过 `max_unapproved_lines`，默认 `400` 行）：强制要求 `approval_id`，防止不可审计的巨型 AI 代码倾倒。

---

## 5 分钟接入（GitHub Actions）

1. 将 [`review-policy.example.json`](review-policy.example.json) 复制到默认分支 `main` 的 `.github/review-policy.json` 并按需调整家族与红线目录。
2. 在仓库 Secrets 中保存共享密钥 `REVIEW_GATE_HMAC_KEY`，并添加 `.github/workflows/review-policy-gate.yml`：

```yaml
name: Cross-Family Review Gate

on:
  pull_request_target:
    branches: [main]
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  pull-requests: read

jobs:
  review-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: fish-work/cross-family-review-gate@v0.1.0
        env:
          REVIEW_GATE_HMAC_KEY: ${{ secrets.REVIEW_GATE_HMAC_KEY }}
        with:
          policy-from-base: ".github/review-policy.json"
          format: "text"
```

3. 运行 `cross-family-review-gate --print-receipt-template` 获取回执模板；评审机器人用同一密钥通过 `--sign-receipt` 签出 `attestation_sig`：

```bash
cross-family-review-gate --sign-receipt --repo owner/name --pr-number 42 \
  --head-sha 0123456789abcdef0123456789abcdef01234567 \
  --author-family openai --author-id alice \
  --reviewer claude-opus --reviewer-id review-bot --reviewer-family anthropic \
  --verdict PASS --p0 0 --p1 0 \
  --repo-dir . --base-sha "$BASE_SHA" --policy-from-base .github/review-policy.json
```

签好的回执贴入 PR 正文即可。

---

## 本地 CLI

```bash
pip install -e .
cross-family-review-gate --print-receipt-template
cross-family-review-gate --repo-dir . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --event-path event.json --policy-from-base .github/review-policy.json \
  --format json --summary-out gate-summary.json
# 无密钥的本地试跑（严禁用于 CI）：
cross-family-review-gate ... --trust-mode advisory
```

退出码：`0` PASS，`1` BLOCK（`violations` 列出全部违规码），`2` 参数错误。`--summary-out` 无论 `--format` 为何都会写出单行紧凑 JSON；文本与 JSON 输出都会中和控制字符、`::` 与 `##[`，文件名或回执字段无法注入 Workflow 命令（JSON 中的 `\u003a` / `\u0023` 转义无损可还原）。

---

## 路线图（`v0.2.0`）

计划在 `v0.2.0` 引入平台原生 **GitHub / Forgejo Reviews API 核验**（免密钥模式：由非作者账号在精确 head 提交上发布的评审，由门禁自行核验）。

---

## 许可证

MIT © 2026 `fish-work`

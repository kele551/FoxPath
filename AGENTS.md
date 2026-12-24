# AGENTS.md —— 给 AI 编程助手的协作说明（狐径 FoxPath）

> 这份文件面向用 AI 助手（Claude Code / Codex / Cursor / DSH 等）改这个仓库的人。
> **动手前先读 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**（结构、改哪儿、怎么验）；人类贡献流程见 [CONTRIBUTING.md](docs/CONTRIBUTING.md)。

## 这是什么

**单文件程序**：`github_direct.py`（约 9000 行）打包成 `FoxPath.exe`。
在本机开一个小代理，只接管 GitHub 相关域名并直连"实测可用"的官方 IP；退出时还原系统设置。

**功能边界（合规底线，改代码也不能越过）**：不改 `hosts`、不改系统 DNS、不需要管理员权限、
不提供通用代理服务、不转发他人流量。

## 环境与命令

```powershell
python github_direct.py            # 跑起来（会改系统代理，退出时自动还原）
python github_direct.py --restore  # 只做还原
python -m py_compile github_direct.py
python build_exe.py                # 打包（产物固定 FoxPath.exe）
python tools/preflight_release.py  # 发版前自检（发布前必须全绿）
```

⚠ `tools/preflight_release.py` 的完整模式会**结束正在运行的 FoxPath.exe** 并改系统代理/注册表；
请在自己机器上、心里有数时跑，跑完确认系统代理与注册表已还原。

## 禁区（先看这里，再改）

- **不要引入任何"改 hosts / 改系统 DNS / 要管理员权限"的功能或脚本文案** —— 这是与本项目承诺冲突的红线
  （2026-10 就因此把仓库里的历史 hosts 脚本移除了）。
- **所有写进系统的设置都必须有退出还原路径**；新增任何注册表/代理写入，先想清楚怎么还原、怎么验证。
- **对外文案红线词**：绕过 / 翻墙 / 梯子 / 科学上网 / 墙 / 破解 / 屏蔽 —— 一个都不要出现
  （Gitee 曾因这类措辞把仓库判为违规）。
- **行尾**：本仓库入库/检出**一律 LF**（`.gitattributes` 固定 `* text=auto eol=lf`，2026-10-16 归一）；不要整文件重写行尾。
- **`.ps1` 若新增，必须 UTF-8 带 BOM**。
- **署名不要改**：`海风（kele551）` / `HaiFeng (kele551)` / `Copyright (C) 2026 HaiFeng (kele551)`。
- **仓库里不许出现本机路径、私人邮箱、令牌**（自检会拦，改动前先自查）。

## 提交与验收

- 提交信息：中文，`类型: 说明`（`fix:` / `feat:` / `docs:` / `chore:`），**一次一件事**；
- **版本号只在发版时改**（`tools/publish.py release <版本> --github`）；
- PR / 回复里写清**你怎么验证的**：什么网络环境、测了哪些域名、退出后系统代理与注册表是否还原；
- 涉及挑线路/体检逻辑的改动，请附上实测数据（连通率、吞吐），别只讲原理。

## 平台（只发 GitHub；GitCode/AtomGit 纯 Pull 被动镜像）

代码主线、Release、附件、升级源与下载直链**一律只走 GitHub**（`tools/publish.py` 一条命令做完，含附件回读验真）。
**GitCode（=AtomGit）是纯 Pull 被动镜像**：不建版、不传附件、不验真、不主动 push。AtomGit 与 GitCode 是同一平台的两个域名入口，
本机 `atomgit` 远端已删除、不要再添加；Gitee 全项目禁推（451），本机也没有 `gitee` / `origin` 指向它。

```powershell
# 远端名字按本机 config 实测为准（git remote -v）：github=主源（本机 remote 名叫 github）
# 本仓库**没有 origin**，也没有 atomgit / gitee 远端（2026-11-13 实测），别照着老文档乱加。
git push github main --tags                     # GitHub（唯一可推目标）
# GitCode 镜像由其侧自行 Pull 跟随，本机不对它做任何写入。
```

只推 GitHub；GitCode 镜像由其侧自行 Pull 跟随，本机不对它做任何写入。

## 任务从哪来

GitHub Issues 里带 `good first issue` / `help wanted` 标签的条目，每条都写了**验收标准**。
仓库里还有一份机器可读的任务清单 [TASKS.md](TASKS.md)。

---

## English summary (for AI agents)

- **What it is**: a **single-file** Windows app — `github_direct.py` (~9000 lines) packaged as `FoxPath.exe`.
  It runs a small local proxy for GitHub-related domains only, connects to GitHub IPs verified by a real TLS
  handshake plus a throughput measurement, and restores system settings on exit.
- **Run / verify**: `python github_direct.py` (use `--restore` to undo) · `python -m py_compile github_direct.py` ·
  `python tools/preflight_release.py` (the release gate — must be all green before publishing).
- **Never**:
  - add anything that modifies `hosts` / system DNS or requires admin rights — that contradicts the project's
    compliance statement (a legacy script doing exactly that was removed in Oct 2026);
  - add a system setting without a matching restore path;
  - rewrite line endings wholesale (this repo stores **LF**, pinned by `.gitattributes`); new `.ps1` files must be **UTF-8 with BOM**;
  - introduce local machine paths, private emails or tokens into the repo;
  - banned wording anywhere: 绕过 / 翻墙 / 梯子 / 科学上网 / 墙 / 破解 / 屏蔽 (Gitee once flagged the repo over this);
  - don't change the author strings (`海风（kele551）` / `HaiFeng (kele551)`).
- **Commits**: one change per commit, Chinese conventional prefixes (`fix:` / `feat:` / `docs:` / `chore:`),
  and state how you verified it (which network, which domains, whether the system proxy was restored).
- **Backlog**: [TASKS.md](TASKS.md) and issues labelled `good first issue`.

<!-- UI:TOKENS:START sha256=5512b1a50a967c73 page=fb257b36f68e -->
## 设计令牌索引（`tools/ui_index.py` 生成，别手改）

- 出处：`github_direct.py` 里的 `:root`（暗色档）与 `[data-theme="light"]`（亮色档），**只改这里**
- 镜像（代码里取色用的副本）必须逐字跟随页面。改完跑 `init` 刷本块，再跑 `check` 过闸
- **别在页面或代码里写死色号**：要新色就加令牌，要改色就改令牌
- 自检：`python tools\ui_index.py check`（块过期 / 跨副本漂移都会报出来并退 1）

| 令牌 | github_direct.py·暗 | github_direct.py·亮 |
|---|---|---|
| `--bg` | `#171a20` | `#f3f5f9` |
| `--card` | `#20252d` | `#ffffff` |
| `--accent` | `#f0883e` | `#c2620f` |
| `--accent-ink` | `#241103` | `#fff` |
| `--bg-1` | `#1c2027` | `#e9edf4` |
| `--card-2` | `#262d37` | `#f7f9fc` |
| `--danger` | `#ff6b70` | `#d13438` |
| `--font` | `"Manrope","Geist","Microsoft YaHei UI","Microsoft YaHei","PingFang SC",system-ui,sans-serif` | - |
| `--fs-body` | `13px` | - |
| `--fs-h` | `14px` | - |
| `--fs-meta` | `12px` | - |
| `--fs-micro` | `11px` | - |
| `--fs-title` | `20px` | - |
| `--info` | `#4f8cff` | `#1a5fd0` |
| `--line` | `#303844` | `#e2e7ef` |
| `--line-2` | `#3e4856` | `#d3dae5` |
| `--mono` | `"Cascadia Mono",Consolas,"Courier New",monospace` | - |
| `--ok` | `#3ecf8e` | `#12a150` |
| `--r-btn` | `8px` | - |
| `--r-card` | `10px` | - |
| `--r-pill` | `999px` | - |
| `--shadow-1` | `0 1px 0 rgba(0,0,0,.18)` | `0 1px 0 rgba(16,30,54,.04)` |
| `--shadow-2` | `0 14px 40px rgba(0,0,0,.45)` | `0 18px 40px rgba(20,34,60,.14)` |
| `--txt` | `#e7ebf1` | `#17202b` |
| `--txt-2` | `#a3aebe` | `#5b6675` |
| `--txt-3` | `#8b95a3` | `#8a96a5` |
| `--warn` | `#f0b429` | `#a86f00` |
<!-- UI:TOKENS:END -->

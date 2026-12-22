# 热更补丁（狐径 FoxPath）

exe 里只放启动壳，主程序 github_direct.py 是"可替换文件"：改主程序不用重发整包，只出签名补丁。

## 客户端怎么用
- `app.py` → `hotpatch_foxpath.boot()` 先装补丁，再加载 `github_direct.py`（优先 exe 同级，其次包内）。
- 启动探活 `/api/status` 成功才认补丁；连续两次起不来自动回滚到上一份。
- 补丁源顺序：raw.githubusercontent.com → GitHub Pages → jsDelivr；自测可用环境变量 `FOXPATH_PATCH_BASE` 顶掉。
- 状态/日志在 exe 同级：`.hotpatch-foxpath\\`、`hotpatch-foxpath.log`；`/api/status` 的 `patchSeq` 是当前生效序号。

## 出一份补丁
```bat
python F:\AgentWorkspace\projects\热点新闻\tools\热更原型.py pack ^
  --app foxpath --seq 2 ^
  --src  <改了文件的暂存目录> ^
  --files github_direct.py ^
  --out  F:\AgentWorkspace\projects\狐径\repo\patches ^
  --min-launcher 1.3.0 --key F:\AgentWorkspace\secrets\raw\foxpath-ed25519.key
```
然后把三件套（patch.json / patch.sig / foxpath-patch-<seq>.zip）**原样复制**到 `docs\\patches\\`，不要重新 pack（时间戳变了签名就变）。
**seq=7（2026-12-18）· 补丁源补前缀代理 + zip 下载重试**
- 现象：云端 3 条 `补丁装不上(TimeoutError)` / `补丁装不上(URLError)`（12-18 14:21/14:28/14:35，两台机各一条）。清单能读到（有新补丁才报），补丁包却拉不下来。
- 根因：`_bases()` 只有 raw → Pages → jsDelivr 三条，**没有前缀代理**。清单是几百字节能过，补丁包 100KB+ 在国内裸连 raw 容易 Timeout/RST。直播源那边早已配 gh-proxy/ghfast，狐径一直缺。
- 改动：`PROXY_BASES=(https://gh-proxy.com/<RAW>, https://ghfast.top/<RAW>)`，源顺序改为 raw → gh-proxy → ghfast → Pages → jsDelivr；zip 下载超时 30s→45s，同一源失败后 1 秒重试一次再换源。
- 实测：`测狐径补丁源.py` 九项全 PASS（源顺序、代理 URL 结构、zip 首失败重试即成、两次都失败不炸且说明带原因、全断时 5 源×2 次）。

**seq=8（2026-12-18）· 连接类断线不再当 fatal 上报**
- 现象：云端一条 fatal「线程未捕获异常」OSError，栈落在 `http.server` 的 `handle_one_request` / `socketserver` 的 `finish_request`，版本 1.3.0。
- 根因：浏览器取消请求、用户关页面、代理重置连接都会让本地服务的线程抛 ConnectionReset/Aborted/BrokenPipe，内核 `_thread_hook` 一律记 fatal —— 不可复现、没有修复价值，却把真崩溃挤下去。
- 改动：内核新增 `_is_conn_noise()`（`ConnectionError` 全判噪声；`OSError` 的 errno/winerror 命中 32/33/104/10053/10054/10058/10061 也算），命中就不置 `_crashed`、不上报，原处理器照跑、控制台照打 traceback。主线程 `_excepthook` 不动（主线程被断线打崩就是真挂了）。
- 实测：`测连接噪声.py` 七项全 PASS（四种连接异常不上报；ValueError、FileNotFoundError 照报 fatal）。

**seq=10（2026-12-20）· 累计补丁带齐主程序与补丁器**
- 现象/根因：seq=9 的清单与 zip 只带 `错误上报.py`，而客户端只下载最新一份补丁、不会逐级叠加；从 1.3.0 或旧 seq 直接升到最新会漏掉 seq=4~8 的主程序与补丁器修复（注册表写入被拒崩溃、补丁源前缀代理、连接断线噪声）。
- 改动：seq=10 同时打包当前 `github_direct.py`、`hotpatch_foxpath.py`、`错误上报.py`，后续补丁也应保持累计。
- 实测：签名自验、zip 成员 sha256、用 `FOXPATH_PATCH_BASE` 从旧文件模拟安装 seq=10 后三文件与仓库逐字节一致。

**seq=11（2026-12-20）· 补丁失败回执不再逐源误报**
- 现象：12-19 云端多条 `补丁装不上(URLError/TimeoutError/RemoteDisconnected)` 警告都发生在 raw 等前序源失败时；后续代理源实际安装成功，但每个源失败都单独发了一条回执。
- 根因：`check_once()` 在单源异常且 `saw_new=True` 时立即 `_beacon`；即使后面源下载成功也会留下「装不上」假告警，且后来源的旧缓存可能把返回值覆盖成「已是最新」。
- 改动：单源失败只写本地日志并汇总，只有整轮所有源都没装成才最终发一条 `补丁装不上(各源都不可用)`；同时返回真正的失败原因，不再被后来源的旧清单覆盖。
- 实测：本地模拟三项全 PASS（首源失败后来源成功不告警；首源失败且后来源旧清单仅一条最终回执并返回错误；全部旧清单不告警），并验证累计打包三文件 sha256 与验签。

**seq=12（2026-12-21）· 打包后错误上报静默缺失**
- 现象：装好的 exe 跑多久都不往云上报错，本地 data\上报\foxpath 也不生成；但包里确实能看到模块。
- 根因两条：① 主程序 `github_direct.py` 里根本没有调用上报接入（只有入口壳 app.py 调，而壳编在 PYZ 里、热更换不到，壳里那句 `sys.path.insert(F:\AgentWorkspace\tools)` 在用户机上必然失败）；② frozen 下 `sys.path` 最前是包内 `_MEIPASS`，里面那份 `错误上报.py` 是打包时的旧副本（2026-12-03），会把补丁落在 exe 同级的新版（2026-12-19）顶掉。
- 改动：带 `上报接入.py` + `github_direct.py` 两个文件，**故意不动 `错误上报.py`**——该文件在多程序共用的安装目录里被不同程序改写过（本机实测 12-03 / 12-19 / 12-20 三个版本共存），三版都已支持 `provider` 参数，换掉只会互相顶掉；`github_direct.py` 顶部（docstring 后）插 6 行「程序目录压到 sys.path 最前 → import 上报接入 → setup("foxpath")」；`上报接入.py` 在 frozen 分支里把 exe 同级目录压到 sys.path 最前，保证补丁版内核优先于包内 12-03 旧副本。
- 实测：模拟 frozen（sys.frozen/_MEIPASS/exe 路径）跑 install，`错误上报` 解析到 exe 同级那份、DATA 落在 exe\data\上报\foxpath、配置写入 `{"启用": true, "项目名": "foxpath"}`；签名、zip 成员 sha256、清单字段与客户端判定顺序全部自验通过。

**seq=13（2026-12-22）· 「清单能取、包取不下来」→ 补丁装不上**
- 现象：12-18～12-21 持续 `补丁装不上(URLError / TimeoutError / RemoteDisconnected / 各源都不可用)`，共 16 条、5 个指纹，breadcrumbs 都是 `boot>proxy:start`。
- 根因：补丁源只有 raw / GitHub Pages / jsDelivr 三条，国内三边一起不通就整包失败；更常见的是**清单（几百字节）取到了、一百多 KB 的 zip 取不下来**，而 zip 只从「刚拿到清单的那个源」下，没有第二个来源可退——回执就只剩一句 URLError。
- 改动：①`hotpatch_foxpath.py` 的 `_bases()` 加两个前缀代理（`gh-proxy.com` / `ghfast.top`，与 LIVE直播源 同一组）；②zip 单独再轮一遍候选（当前源 → raw → 两个代理），20 秒/个，谁先下来用谁，日志写清每个源各自的错，全部失败才抛最后一条；sha 校验不变。
- 实测：本地仓库副本跑真实 `check_once()`，从线上装到 seq=12（zip 183 KB），`current.json` 落盘、两文件 sha 与清单一致；代理直取 zip 实测 200 / 183542 字节；`py_compile` 通过。

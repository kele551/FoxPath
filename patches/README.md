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

# 热更补丁（狐径 FoxPath）

exe 里只放启动壳，主程序 github_direct.py 是"可替换文件"：改主程序不用重发整包，只出签名补丁。

## 客户端怎么用
- `app.py` → `hotpatch_foxpath.boot()` 先装补丁，再加载 `github_direct.py`（优先 exe 同级，其次包内）。
- 启动探活 `/api/status` 成功才认补丁；连续两次起不来自动回滚到上一份。
- 补丁源顺序：raw.githubusercontent.com → GitHub Pages → jsDelivr；自测可用环境变量 `FOXPATH_PATCH_BASE` 顶掉。
- 状态/日志在 exe 同级：`.hotpatch-foxpath\\`、`hotpatch-foxpath.log`；`/api/status` 的 `patchSeq` 是当前生效序号。

## 出一份补丁
```bat
python F:\Harness\projects\热点新闻\tools\热更原型.py pack ^
  --app foxpath --seq 2 ^
  --src  <改了文件的暂存目录> ^
  --files github_direct.py ^
  --out  F:\Harness\projects\狐径\repo\patches ^
  --min-launcher 1.3.0 --key F:\Harness\secrets\raw\foxpath-ed25519.key
```
然后把三件套（patch.json / patch.sig / foxpath-patch-<seq>.zip）**原样复制**到 `docs\\patches\\`，不要重新 pack（时间戳变了签名就变）。
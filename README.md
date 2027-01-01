# 狐径 FoxPath

![release](https://img.shields.io/github/v/release/kele551/FoxPath?label=release&color=f0883e)
![downloads](https://img.shields.io/github/downloads/kele551/FoxPath/total?label=downloads&color=3ecf8e)
![updated](https://img.shields.io/github/last-commit/kele551/FoxPath?label=updated&color=8b95a3)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-4f8cff)

## 公告（2027-01-01）

- 狐径已进入 **Rust 重写**阶段，新版版本号自 **1.1.1** 起。旧 Python 版（1.3.0 及更早）自即日起**停止更新与维护**，不再提供补丁与在线升级。

- 本仓库**不再公开任何源代码**，只保留可下载的安装包与升级文件。

- Rust 新版已发布（v1.1.1）：两个 exe 放在同一目录即用，程序自带 update.json 清单 + sha256 校验的在线升级与同版本热更。旧版用户直接下载新版覆盖即可，无需卸载。

## 下载

| 版本 | 状态 | 下载 |
| --- | --- | --- |
| Rust 新版 v1.1.1 | 当前版本 | [FoxPath.exe](https://github.com/kele551/FoxPath/releases/download/v1.1.1/FoxPath.exe)（面板） · [foxpathd.exe](https://github.com/kele551/FoxPath/releases/download/v1.1.1/foxpathd.exe)（后台） |
| 升级清单 | 供程序自查 | [update.json](https://github.com/kele551/FoxPath/releases/latest/download/update.json) |
| 旧版 v1.3.0 | 已停止维护 | [FoxPath.exe](https://github.com/kele551/FoxPath/releases/download/v1.3.0-legacy/FoxPath.exe) |

## 狐径是做什么的

在本机开一个轻量代理，只接管 GitHub 相关域名，把访问直连到经过**真实 TLS 握手与吞吐实测**的官方 IP；程序退出即还原系统设置。

- 不改 hosts、不改系统 DNS、不需要管理员权限。
- 只处理 GitHub 相关域名，不提供通用代理服务，不转发他人流量。
- 系统设置里每一处写入都留有还原路径，退出或异常中断都会还原。

## 说明

- 免安装：把 FoxPath.exe 与 foxpathd.exe 放在同一目录，双击 FoxPath.exe 即用（面板会自动拉起后台），首次运行在程序目录生成配置与日志。

- 运行日志与配置都在程序目录内，卸载只需删除程序目录。

- 维护：海风（kele551）

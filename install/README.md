# 一键安装脚本（如流适配版）

这两份脚本改自官方安装脚本 [install.sh](https://docs.astrbot.app/install.sh) 和 [install.ps1](https://docs.astrbot.app/install.ps1)，唯一区别是把安装源从 PyPI 上的 `astrbot` 换成了本仓库：

```
git+https://github.com/Chris95743/AstrBot-InfoFlow.git
```

这样装出来的 AstrBot 自带 `infoflow`（如流应用机器人）和 `infoflow_webhook`（如流自定义群机器人）两个适配器。uv 的安装（含镜像、校验）、Python 解释器、PyPI 镜像等逻辑与官方脚本完全一致。

## macOS / Linux / WSL

```bash
curl -fsSL https://raw.githubusercontent.com/Chris95743/AstrBot-InfoFlow/master/install/install.sh | bash
```

## Windows（PowerShell）

```powershell
irm https://raw.githubusercontent.com/Chris95743/AstrBot-InfoFlow/master/install/install.ps1 | iex
```

## 安装后

```bash
astrbot init
astrbot run
```

## 升级

```bash
uv tool upgrade astrbot --python 3.12
```

`uv tool upgrade` 对 Git 源可能不会主动拉取新提交；如果没有更新到最新代码，重新跑一遍上面的安装脚本，或者手动执行：

```bash
uv tool install --python 3.12 --force "git+https://github.com/Chris95743/AstrBot-InfoFlow.git"
```

## 与本仓库代码同步的前提

- 脚本通过 `git` 拉取源码，因此机器上需要先安装 [git](https://git-scm.com/downloads)（脚本会检测并提示）。
- 仓库里已提交预构建的 WebUI（`astrbot/dashboard/dist`，含 `infoflow` 图标与平台配置），安装后启动即可直接用，不需要联网下载 WebUI、也不需要 Node.js。


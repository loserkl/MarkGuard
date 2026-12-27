<div align="center">

<img src="./src-tauri/icons/128x128@2x.png" alt="MarkGuard 图标" width="84" />

# MarkGuard

**纯本地电脑透明化与后台掌控台 · 进程端口雷达 · 合盖息屏长任务 · 可撤销隔离清理**

macOS / Windows 原生桌面客户端 · 零遥测 · 纯 Rust + Tauri 2 · ~470 KB 签名热更新

[![Release](https://img.shields.io/badge/Release-v0.1.0-10b981.svg)](#下载安装)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-blue.svg)](./LICENSE-MIT)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-lightgrey.svg)](#下载安装)
[![Gitee Stars](https://gitee.com/losertangxuesong/mavlt-guard/badge/star.svg?theme=dark)](https://gitee.com/losertangxuesong/mavlt-guard/stargazers)
[![GitHub Stars](https://img.shields.io/github/stars/loserkl/MarkGuard?style=flat&logo=github)](https://github.com/loserkl/MarkGuard/stargazers)
[![CI](https://github.com/loserkl/MarkGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/loserkl/MarkGuard/actions/workflows/ci.yml)

[核心特性](#核心特性) · [下载安装](#下载安装) · [在线热更新](#在线热更新) · [安全边界](#权限分层与安全边界) · [本地开发](#本地开发与打包) · [Mark 家族](#mark-家族三件套)

</div>

---

## 核心特性

MarkGuard 面向开发者与重度桌面用户，把**后台进程与端口洞察、电池功耗与合盖息屏保活、零驱动联网观测、开机自启哨兵与可撤销隔离清理**收敛到一个纯本地、零遥测的轻量桌面应用中：

| 模块 | 核心功能 |
| --- | --- |
| **概览与安全体检** | 一屏汇总内存压力、磁盘余量、电池功耗与本机安全分（0–100）；实时走势与内存排行联动，针对 `0.0.0.0` 暴露端口、失效/未签名自启与系统防火墙状态给出直达处理入口 |
| **进程与端口雷达** | 按应用归组晦涩的后台 Helper 进程，显示真实物理内存与内置中文说明；标注阻止休眠进程，集中展示监听端口并高亮对外暴露风险 |
| **电池与合盖息屏** | 实时观测电池健康度、充放电功率与防休眠状态；支持一键**合盖息屏后台运行**（跑 AI / 长任务不断网不中断，外接显示器自动避让）及立即息屏控制 |
| **零驱动联网监控** | 无需内核驱动即可按应用观测外连目标、上下行速率与累计流量，内置离线归属地与 `198.18.0.0/15` 代理识别，支持按应用一键阻断 |
| **开机自启与哨兵** | 清晰展示用户级与第三方系统级自启守护项，标红“软件已删但仍在空转”的孤儿项；后台低功耗哨兵自动发现新增自启项并提醒 |
| **空间残留与隔离箱** | 扫描应用关联目录与已卸载软件残骸；**绝不静默 `rm -rf`**，所有禁用自启与清理动作先移入本地隔离箱并记入 SQLite 回滚账本，随时一键恢复 |
| **本机工具箱与键盘流** | 收录常用电脑管理与快捷维护动作；全局支持 `⌘K / Ctrl+K` 指令面板、浅色 / 深色 / 自动三态主题与 **Ed25519 签名轻量热更新** |

---

## 下载安装

> **当前版本：`v0.1.0`**
>
> 直接点击下表对应安装包即可下载安装（无需点击仓库「克隆/下载源码」）。已安装客户端的用户可在应用内「设置 → 存储与关于 → 检查更新」一键在线热更新。

| 平台 | 适用设备 | 国内直连：Gitee 码云 | 镜像与多平台：GitHub Releases |
| --- | --- | --- | --- |
| **macOS Apple Silicon** | M1 / M2 / M3 / M4 Mac | [MarkGuard-0.1.0-macos-aarch64.dmg](https://gitee.com/losertangxuesong/mavlt-guard/releases/download/v0.1.0/MarkGuard-0.1.0-macos-aarch64.dmg) | [MarkGuard-0.1.0-macos-aarch64.dmg](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/MarkGuard-0.1.0-macos-aarch64.dmg) |
| **macOS Intel** | Intel 芯片 Mac | —（见 GitHub Releases） | [MarkGuard-0.1.0-macos-x64.dmg](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/MarkGuard-0.1.0-macos-x64.dmg) |
| **Windows 64 位 (x64)** | 主流 Windows 10/11 | —（见 GitHub Releases） | [安装版 setup.exe](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/MarkGuard-0.1.0-windows-x64-setup.exe) · [MSI 安装包](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/MarkGuard-0.1.0-windows-x64.msi) · [免安装 zip](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/MarkGuard-0.1.0-windows-x64-portable.zip) |
| **在线热更新包** | 已安装旧版客户端 | [markguard-update.json](https://gitee.com/losertangxuesong/mavlt-guard/releases/download/v0.1.0/markguard-update.json) · [markguard-hot-0.1.0.tar.gz](https://gitee.com/losertangxuesong/mavlt-guard/releases/download/v0.1.0/markguard-hot-0.1.0.tar.gz) | [markguard-update.json](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/markguard-update.json) · [markguard-hot-0.1.0.tar.gz](https://github.com/loserkl/MarkGuard/releases/download/v0.1.0/markguard-hot-0.1.0.tar.gz) |

发行版详情与校验文件 `SHA256SUMS.txt`：[Gitee Releases v0.1.0](https://gitee.com/losertangxuesong/mavlt-guard/releases/tag/v0.1.0) · [GitHub Releases v0.1.0](https://github.com/loserkl/MarkGuard/releases/tag/v0.1.0) · [CHANGELOG.md](./CHANGELOG.md)

<details>
<summary><b>首次打开提示安全拦截 / 完整性校验</b></summary>

- **macOS**：拖入「应用程序」后如提示无法验证开发者或已损坏，终端执行一次 `xattr -cr /Applications/MarkGuard.app` 即可正常启动。
- **Windows**：如遇 SmartScreen 提示，点击「更多信息」→「仍要运行」。
- **SHA-256 校验**：
  ```bash
  shasum -a 256 -c SHA256SUMS.txt --ignore-missing
  ```

</details>

---

## 在线热更新

前端界面更新无需每次重新下载完整安装包：

- **轻量体积**：单次热更新包约 **470 KB**（确定性 `.tar.gz` 归档）。
- **严格验签**：内置 **Ed25519 公钥** + **SHA-256** 双重校验，严格限制 HTTPS 下载域名并防降级、防路径穿越；支持 GitHub Releases 主源 + Gitee Releases 备用源。
- **安全回滚**：仅在用户打开「设置 → 存储与关于 → 检查更新」时手动触发；若原生内核版本升级则自动跳过旧包，随时支持一键回滚内置界面。

---

## 权限分层与安全边界

| 层级 | 范围 | 说明 |
| --- | --- | --- |
| **L0 零特权（默认）** | ~85% 核心能力 | 进程/端口/流量观测、防休眠状态、自启审计、用户级自启开关、残留扫描与隔离移动全部在普通用户态运行 |
| **L1 按需单次提权** | ~15% 高敏动作 | 仅在主动禁用系统级守护项、调整合盖息屏电源策略或启用系统防火墙阻断时按固定参数白名单触发授权 |
| **L2 永久不做** | 明确禁止 | 不安装内核防火墙驱动、不触碰 macOS SIP `/System/Library/**` 或系统核心服务、不做云端遥测 |

---

## 本地开发与打包

```bash
# 安装依赖
npm install

# 启动 Tauri 2 开发模式
npm run tauri:dev

# 运行全量质量门禁（TypeScript + AST UI 门禁 + 构建 + Rust fmt/clippy/test）
npm run check:all

# 构建原生安装包（.app / .dmg / .exe / .msi）
npm run tauri:build

# 生成 Ed25519 签名的轻量热更新包与 manifest
npm run release:hot -- --version 0.1.0 --min-native 0.1.0

# 本地打包并重装到 /Applications/MarkGuard.app（macOS）
npm run deploy:local
```

---

## Mark 家族三件套

| 产品 | 定位 | 平台 |
| --- | --- | --- |
| **[MarkVault](https://github.com/loserkl/MarkVault)** | 本地 Markdown 笔记、桌面悬浮球、密码文档与 100+ 效率工具箱 | macOS / Windows |
| **[MavltBackup](https://github.com/loserkl/MavltBackup)** | 跨平台定时备份、服务器实时监控与内置网页远程桌面 | macOS / Windows / Linux |
| **MarkGuard** | 纯本地电脑透明化、后台掌控、合盖息屏保活与可撤销清理 | macOS / Windows |

---

## 开源协议

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE). · [架构说明](./docs/ARCHITECTURE.md) · [发布安全](./docs/RELEASE_SECURITY.md)

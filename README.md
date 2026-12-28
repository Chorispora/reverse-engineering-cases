# Reverse Engineering Cases

**中文** | [English](README.en.md)

[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)
![License](https://img.shields.io/badge/license-MIT-blue)

逆向分析案例合集，按平台分目录，包含分析文章（[DecryptHub](https://decrypthub.com/)）与可复现的代码和样本。

## 平台与工具

- [`web/`](web/)：网页、JS/JSVMP、WebAssembly 与接口逆向（[WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)）
- [`android/`](android/)：Android 应用 / SO / 系统逆向（[AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub)）
- [`ios/`](ios/)：iOS 应用 / 动态库 / 系统逆向（[IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub)）

## 案例目录

| 平台 | 日期 | 案例 | 类型 | 文章 | 代码 |
|---|---|---|---|---|---|
| Web | 2026-12-21 | 某航司网站 Shape `ee30zvqlwf-*` 纯算还原 | JSVMP / WebAssembly | [DecryptHub](https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8) | [`web/airline-shape-ee30`](web/airline-shape-ee30/) |
| iOS | 2026-12-21 | 某购物 App `jdgs` 签名还原（iOS） | JDGuard VM / 请求签名 | [DecryptHub](https://decrypthub.com/p/app-jdgs-545150) | [`ios/shopping-jdgs`](ios/shopping-jdgs/) |
| Android | 2026-12-21 | 某短视频 App `sig` / `__NS_sig3` / `__NS_xfalcon` 签名还原 | 请求签名 / Native 算法 | [DecryptHub](https://decrypthub.com/p/ai-app-sig-ns-sig3-2ede00) | [`android/shortvideo-sign-sig3`](android/shortvideo-sign-sig3/) |
| Android | 2026-12-24 | 某本地生活 App `mtgsig` v3.0 与 DFP `fingerPrintData` 还原 | 请求签名 / DFP 指纹 | [DecryptHub](https://decrypthub.com/p/ai-app-mtgsig-dfp-3e842e) | [`android/locallife-mtgsig-dfp`](android/locallife-mtgsig-dfp/) |
| Android | 2026-12-26 | 某购物 App 10.70.20 `libsgmainso.so` 签名（`x-sign`/`x-mini-wua`/`x-sgext`/`wua`）与设备注册还原 | 请求签名 / 自建 VM / 设备注册 | [DecryptHub](https://decrypthub.com/p/app-10-70-20-66c51a) | [`android/shopping-xsign-wua`](android/shopping-xsign-wua/) |
| iOS | 2026-12-28 | 某购物 App（iOS 8.37.0）`anti-token` / DFP 信封 / `rctk-sign` 还原与边界分析 | 请求签名 / DFP 信封 / 协议分析 | [DecryptHub](https://decrypthub.com/p/ai-app-anti-token-dfp-1b40f1) | [`ios/shopping-antitoken-dfp`](ios/shopping-antitoken-dfp/) |

## 目录结构

```text
<web|android|ios>/<case-slug>/
├── README.md     # 案例说明、运行方式、验证与限制
├── *.py          # 可运行入口
├── tools/        # 分析与构建脚本
└── samples/      # 脱敏输入示例（不含凭据/会话）
```

新增案例时放到对应平台目录下，并在上表补一行。请勿提交代理配置、Cookie、私钥、账号密码或真实会话样本。

## 声明与许可证

仅用于安全研究与学习。本仓库仅展示逆向分析学习过程，如有侵权请邮件联系 `decrypthubsupport@gmail.com` 删除。代码采用 [MIT](LICENSE) 许可证。

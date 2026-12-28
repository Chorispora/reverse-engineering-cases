# Reverse Engineering Cases

[中文](README.md) | **English**

[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)
![License](https://img.shields.io/badge/license-MIT-blue)

A curated collection of reverse-engineering case studies organized by platform, each linking to a full write-up on [DecryptHub](https://decrypthub.com/) alongside reproducible code and sanitized samples.

## Platforms & Tooling

- [`web/`](web/) — Web, JS/JSVMP, WebAssembly, and API reversing ([WebDecryptHub](https://github.com/decrypthub/WebDecryptHub))
- [`android/`](android/) — Android apps, native `.so`, and system reversing ([AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub))
- [`ios/`](ios/) — iOS apps, dylibs, and system reversing ([IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub))

## Case Index

| Platform | Date | Case | Topic | Write-up | Code |
|---|---|---|---|---|---|
| Web | 2026-12-21 | Airline Shape `ee30zvqlwf-*` pure algorithm recovery | JSVMP / WebAssembly | [DecryptHub](https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8) | [`web/airline-shape-ee30`](web/airline-shape-ee30/) |
| iOS | 2026-12-21 | Shopping app `jdgs` signature recovery (iOS) | JDGuard VM / Request signing | [DecryptHub](https://decrypthub.com/p/app-jdgs-545150) | [`ios/shopping-jdgs`](ios/shopping-jdgs/) |
| Android | 2026-12-21 | Short-video app `sig` / `__NS_sig3` / `__NS_xfalcon` recovery | Request signing / Native crypto | [DecryptHub](https://decrypthub.com/p/ai-app-sig-ns-sig3-2ede00) | [`android/shortvideo-sign-sig3`](android/shortvideo-sign-sig3/) |
| Android | 2026-12-24 | Local-life app `mtgsig` v3.0 & DFP `fingerPrintData` recovery | Request signing / Device fingerprint | [DecryptHub](https://decrypthub.com/p/ai-app-mtgsig-dfp-3e842e) | [`android/locallife-mtgsig-dfp`](android/locallife-mtgsig-dfp/) |
| Android | 2026-12-26 | Shopping app 10.70.20 `libsgmainso.so` (`x-sign`/`x-mini-wua`/`x-sgext`/`wua`) & device registration | Request signing / Custom VM / Registration | [DecryptHub](https://decrypthub.com/p/app-10-70-20-66c51a) | [`android/shopping-xsign-wua`](android/shopping-xsign-wua/) |
| iOS | 2026-12-28 | Shopping app (iOS 8.37.0) `anti-token` / DFP envelope / `rctk-sign` recovery & boundaries | Request signing / DFP envelope / Protocol | [DecryptHub](https://decrypthub.com/p/ai-app-anti-token-dfp-1b40f1) | [`ios/shopping-antitoken-dfp`](ios/shopping-antitoken-dfp/) |

## Layout

```text
<web|android|ios>/<case-slug>/
├── README.md     # Overview, usage, verification, and limits
├── *.py          # Runnable entrypoints
├── tools/        # Extraction, analysis, and build scripts
└── samples/      # Sanitized input samples (no credentials/sessions)
```

When adding a case, place it under the matching platform folder and add a row to the table above. Never commit proxy configs, cookies, private keys, passwords, or real session data.

## Disclaimer & License

For security research and educational purposes only. This repository documents reverse-engineering study workflows; for takedown requests, email `decrypthubsupport@gmail.com`. Licensed under [MIT](LICENSE).

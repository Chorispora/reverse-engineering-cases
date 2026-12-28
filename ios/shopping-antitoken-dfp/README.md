# 某购物 App（iOS 8.37.0）`anti-token`、DFP 信封与 `rctk-sign` 还原

某购物 App（iOS 15.6，v8.37.0）的短/长 `anti-token`（`1ac` / `1ab`）、DFP 外层信封（`{key, data}`）与登录态签名 `rctk` / `rctk-sign`（`mode=1`）的纯 Python 离线实现。只依赖 Python 标准库（内置 `aes_pure.py`），无第三方依赖、不运行 App。

- DecryptHub 文章：[https://decrypthub.com/p/ai-app-anti-token-dfp-1b40f1](https://decrypthub.com/p/ai-app-anti-token-dfp-1b40f1)
- 本目录：[https://github.com/taisuii/reverse-engineering-cases/tree/main/ios/shopping-antitoken-dfp](https://github.com/taisuii/reverse-engineering-cases/tree/main/ios/shopping-antitoken-dfp)
- 分析工具 IDH（IOSDecryptHub）：[https://github.com/decrypthub/IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub)

> 脱敏说明：仓库内不含目标包名、域名、内置 AES 密钥、RSA 公钥模数、真机 113 字段模板值、设备 ID、登录凭据或抓包文件。`samples/config.example.json` 仅为占位配置，`samples/dfp_fields_schema.json` 仅包含字段名与长度统计。

## 文件说明

| 文件 | 作用 |
|---|---|
| `aes_pure.py` | 纯 Python 标准库 AES-128-CBC + PKCS#7 实现 |
| `antitoken_local.py` | 短 `1ac` / 长 `1ab`（TLV + gzip `OS=0x13`）编解码器 |
| `dfp_offline.py` | DFP `{key, data}` 信封生成器（`srand/rand` 浮点映射 + RSA-1024 PKCS#1 v1.5 + AES-128-CBC） |
| `rctk_local.py` | `rctk` / `rctk-sign`（`mode=1` 两阶段自定义 IV SHA-256，`bitlen + 0x200`） |
| `verify_offline.py` | 纯离线自检脚本（使用合成测试密钥与临时生成的 1024-bit RSA 密钥对） |
| `samples/config.example.json` | 占位配置模板 |
| `samples/dfp_fields_schema.json` | 113 字段 DFP 明文键名与结构统计（不含真机值） |

## 运行

要求 Python 3.10+：

```bash
python -I verify_offline.py
```

预期输出：

```text
[PASS] pure-Python AES-128 NIST KAT
[PASS] anti-token short (1ac) roundtrip (34B layout, INT64_MAX & non-saturated)
[PASS] anti-token long (1ab) roundtrip (TLV 6-field order, gzip OS=0x13 level 9)
[PASS] DFP envelope RSA-1024 PKCS#1 v1.5 + AES-128-CBC roundtrip (113-field schema)
[PASS] rctk / rctk-sign (mode=1, bitlen+0x200, segment sort + urldecode, POST body)
ALL PASS
```

如需对自有测试样本做离线编解码，将目标内置常量通过环境变量或命令行参数传入：

```bash
# 1) anti-token（需要从测试样本提取 16 字节 ASCII 密钥）
python -I antitoken_local.py --key-ascii "<16-byte-key>" decode "<token>"
python -I antitoken_local.py --key-ascii "<16-byte-key>" short \
  --reg-id "<8-char-reg-id>" --server-time-ms 1798000000123 \
  --device-id8-hex "<16-hex>"

# 2) DFP 信封（需要从测试样本提取 1024-bit RSA 公钥模数 N）
python -I dfp_offline.py --rsa-n-hex "<1024-bit-rsa-modulus-hex>" \
  --plaintext "version=...&platform_type=..." --meta-body

# 3) rctk / rctk-sign（mode=1）
python -I rctk_local.py --pkg "<pkg>" --path "/user/profile/me" \
  --access "<access-token>" --query "short_profile=1" --ts-ms 1798000000123
```

## 当前范围与未解项

| 模块 / 参数 | 状态 | 说明 |
|---|---|---|
| `DFPEngine` 信封（`key` / `data`） | 已还原 | 两次 `srand(time(NULL))` + 浮点截断 + RSA-1024 + AES-128-CBC 零 IV，2 组样本逐字节一致 |
| `anti-token`（`1ac` / `1ab`） | 部分已解 | 容器/偏移/gzip 头已对上（22 组事件样本一致、52 个 `1ac` 全数解出）；`random_number` 非均匀分布（`17/52` 命中 `INT64_MAX`，`byte[7]` 左偏）与 `device_id8` 来源未解，`1ab` 仅见 3 组 oracle（`uuid` 对应 `device_id`） |
| `rctk` / `rctk-sign` | 部分已解 | `mode=1` 在 3 类样本上逐字节一致；其它 `mode` 未覆盖，基础 5 接口不强验签 |
| 113 字段 DFP 明文（含 34 个 `p*`） | 黑盒为主 | 仅 29 个保格式随机化 + 5 动态 + 2 回填，其余 77 个原样沿用模板；`p104–p109` 改动即返空 ID |
| `extra` 小包/大包明文 | 黑盒 | 仅外层信封已清 |
| `dcheck` / `encryptedRiskInfoForUrl:` / `x-p1` / `x_d1` | 黑盒 | 均未拆算法 |
| `refresh/token` 与伴随画像上报通道 | 未分析 | 仅确认接口路径或抓到部分请求 |

## 声明

仅用于安全研究与学习。如有侵权请邮件联系 `decrypthubsupport@gmail.com` 删除。代码采用 [MIT](../../LICENSE) 许可证。

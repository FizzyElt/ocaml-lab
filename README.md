# ocaml-lab

一個用來練習 OCaml 與手刻密碼學原語（cryptographic primitives）、編解碼器與基礎協定的實驗室專案，實作時直接對照 NIST / FIPS / RFC 規格書，並搭配 `ppx_inline_test` 驗證官方測試向量。

> [!WARNING]
> **僅供學習與實驗用途，請勿直接用於正式生產環境（Production）。**
> 本專案以「程式碼可讀性」與「對照標準規格理解演算法」為優先：
> - `P256` 使用 `Zarith`（GMP）與 `Z.testbit` double-and-add，不具備抗時序側信道（timing side-channel）保護。
> - `Aes` 使用查表（`Table.sbox`）實作，不具備抗快取側信道（cache-timing）保護。
> - 尚未經過專業密碼學安全稽核，正式應用請使用如 `mirage-crypto` 等經過驗證的函式庫。

---

## 專案結構與模組

所有函式庫位於 `src/` 底下：

| Library | 路徑 | 內容說明 | 對照標準 |
|---|---|---|---|
| `codec` | `src/codec/` | `Hex`、`Base32`（padded / unpadded、canonical padding bits 檢查）、`Base64`（含 URL-safe） | RFC 4648 |
| `util` | `src/util/` | `Bytes_util`（bitwise 運算、constant-time 比對 `equal_bytes_ct`） | — |
| `hash` | `src/crypto/hash/` | `Sha1`、`Sha256`、`Sha384`、`Sha512`、`Hmac`、`Hkdf`（SHA-256） | FIPS 180-4, RFC 2202, RFC 4231, RFC 5869 |
| `aes` | `src/crypto/aes/` | `Variant`（128/192/256）、`Cbc`（PKCS#7）、`Gcm`（AEAD）；內部 `Table` / `Key_schedule` / `Core` / `Encrypt` / `Decrypt` 設為私有模組 | FIPS 197, NIST SP 800-38D |
| `chacha20` | `src/crypto/chacha20/` | `ChaCha20` 串流加密（含 32-bit block counter 上溢檢查）；`Core` 為私有模組 | RFC 8439 §2.3–2.4 |
| `poly1305` | `src/crypto/poly1305/` | `Poly1305` 單次訊息驗證碼（MAC） | RFC 8439 §2.5 |
| `ec` | `src/crypto/ec/` | `P256` 橢圓曲線算術與 `Ecdh` 金鑰生成 / 交換 | SEC 1 / NIST P-256 |
| `sealed_box` | `src/crypto/sealed_box/` | 結合 ECDH P-256 + HKDF-SHA256 + AES-256-GCM 的匿名加密盒子 | — |
| `otp` | `src/crypto/otp/` | `Hotp`（動態截斷、constant-time 驗證）與 `Totp`（時間視窗驗證） | RFC 4226, RFC 6238 |

---

## 環境與依賴

- **建置系統**：Dune `3.21`（專案內含 `dune.lock`）
- **主要依賴**（詳見 `dune-project`）：
  - `ocaml`
  - `ppx_inline_test`
  - `zarith`
  - `mirage-crypto-rng`

---

## 常用指令

```bash
# 建置整個專案
dune build

# 執行所有 inline tests（含各演算法 RFC / NIST 測試向量）
dune test

# 只執行特定目錄的測試（例如 AES）
dune test src/crypto/aes

# 依 .ocamlformat 格式化程式碼
dune fmt
```

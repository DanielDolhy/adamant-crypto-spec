[![Verify KAT Vectors](https://github.com/DanielDolhy/adamant-crypto-spec/actions/workflows/kat.yml/badge.svg)](https://github.com/DanielDolhy/adamant-crypto-spec/actions/workflows/kat.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](./LICENSE)

- **Live WebCrypto Simulator & Website:** [adamantvault.app](https://adamantvault.app/)
- **Open-Core Security Whitepaper:** [adamantvault.app/security](https://adamantvault.app/security)
- **7 Free Offline Browser Privacy Tools:** [adamantvault.app/tools](https://adamantvault.app/tools)
- **Download Adamant Vault for iOS (iPhone & iPad):** [App Store](https://apps.apple.com/app/apple-store/id6836963645?pt=128964160&ct=github-spec&mt=8)

### Quickstart: Verify Deterministic KAT Vectors Locally (Zero Dependencies)

```bash
node --test verify_kat.mjs
```

---

# Adamant Open-Core Cryptographic Specification (v1.1)

**Target Platforms:** iOS (`CryptoKit`), Android (`javax.crypto` / JCA), Web (`WebCrypto` / `crypto.subtle`)  
**Invariant:** Zero user accounts · Zero analytics telemetry · Zero plaintext on disk

This document formally specifies the binary layouts, key hierarchy, authenticated encryption framing, cross-platform share envelope, Known Answer Tests (KAT), and forensic threat boundaries implemented in Adamant's open-core cryptographic engine.

---

## 1. 5×5 Pattern Grid Canonical Encoding & Validation

Vault keys originate from a continuous gesture over a row-major `5 × 5` matrix indexed `0..24`:

```text
 0   1   2   3   4
 5   6   7   8   9
10  11  12  13  14
15  16  17  18  19
20  21  22  23  24
```

### Validation Constraints
1. **Minimum length:** `nodes.length >= 6` distinct integers (`0 <= n <= 24`).
2. **No repeats:** No node index may appear more than once.
3. **Non-collinearity:** At least one triple `(p1, p2, p3)` of consecutive nodes must satisfy nonzero 2D cross product:
   `(p2.x - p1.x) * (p3.y - p2.y) - (p2.y - p1.y) * (p3.x - p2.x) != 0`
   where `x = node % 5` and `y = floor(node / 5)`. Straight-line swipes are rejected.

### Canonical UTF-8 Byte Encoding
```text
"adamant:v1:grid5x5:" || nodes.join("-")
```
For example, nodes `[0, 1, 2, 7, 12, 17]` encode strictly to ASCII/UTF-8 bytes:
`adamant:v1:grid5x5:0-1-2-7-12-17`.

---

## 2. Key Derivation & Envelope Hierarchy

### 2.1 Production KDF Profile (v1 Active)
- **Algorithm:** `PBKDF2-HMAC-SHA512`
- **Iterations:** `600,000`
- **Salt:** Independent **32-byte CSPRNG salt per slot** (never shared device-wide)
- **Output:** 256-bit (32-byte) **Pattern KEK** or **Recovery KEK**

### 2.2 Documented v2 Memory-Hard Profile (Argon2id Target)
For future high-assurance v2 slots where hardware RAM budgets allow native C/Rust FFI linking:
- **Algorithm:** `Argon2id` (`RFC 9106`)
- **Parameters:** `t = 3` iterations, `m = 65,536 KiB` (64 MiB), `p = 4` lanes, 32-byte output, independent per-slot 32-byte CSPRNG salt.

### 2.3 Key Wrapping Hierarchy
1. **Vault Master Key (VMK):** Fresh 32-byte CSPRNG key (`SecRandomCopyBytes` on iOS, `SecureRandom` on Android, `crypto.getRandomValues` on Web).
2. **Primary Slot Wrap:**
   - `AES-256-GCM(key: PatternKEK, iv: 12B CSPRNG, plaintext: VMK, aad: "adamant-slot-v1")`
   - Outputs 32B ciphertext + 16B authentication tag.
3. **9-Word BIP-39 Recovery Wrap:**
   - Generate 96 bits (12 bytes) of CSPRNG entropy + 3-bit SHA-256 checksum = 99 bits = 9 × 11-bit BIP-39 English word indices.
   - Normalize recovery words lowercase single-space joined, derive `RecoveryKEK` via `PBKDF2-HMAC-SHA512` (`600,000` rounds, independent 32B `recoverySalt`), and wrap VMK with `AES-256-GCM(key: RecoveryKEK, iv: 12B CSPRNG, plaintext: VMK, aad: "adamant-recovery-v1")`.
4. **Volatile Memory Lifecycle:** Unwrapped VMK resides exclusively in RAM while unlocked. On backgrounding (`Pause`/`didEnterBackground`), idle timeout, panic gesture, or manual lock, native VMK buffers are zeroed (`memset_s` / `Arrays.fill` / `Uint8Array.fill(0)`) and active localhost media stream tokens are invalidated.

---

## 3. Constant-Size 16-Slot Storage Pool (`VaultCore/slots.bin`)

To eliminate forensic vault-count leakage on disk, Adamant pre-allocates a **fixed 65,536-byte (`16 × 4,096 B`) binary file** (`slots.bin`) filled with CSPRNG bytes on first launch.

### Exact 4,096-Byte Slot Offset Table
Every slot `s ∈ [0..15]` starts at byte offset `s * 4096`:

| Byte Range | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `[0 .. 32)` | 32 B | `patternSalt` | Unique per-slot CSPRNG salt for `PatternKEK` |
| `[32 .. 44)` | 12 B | `patternIV` | AES-GCM nonce for primary VMK wrap |
| `[44 .. 60)` | 16 B | `patternTag` | AES-GCM authentication tag (`aad: "adamant-slot-v1"`) |
| `[60 .. 92)` | 32 B | `wrappedVMK` | Encrypted 256-bit VMK |
| `[92 .. 124)` | 32 B | `recoverySalt` | Unique per-slot CSPRNG salt for `RecoveryKEK` |
| `[124 .. 136)` | 12 B | `recoveryIV` | AES-GCM nonce for recovery VMK wrap |
| `[136 .. 152)` | 16 B | `recoveryTag` | AES-GCM authentication tag (`aad: "adamant-recovery-v1"`) |
| `[152 .. 184)` | 32 B | `recoveryWrappedVMK` | Encrypted VMK wrapped under 9-word phrase |
| `[184 .. 200)` | 16 B | `vaultUUID` | RFC 4122 v4 UUID identifying manifest filename |
| `[200 .. 201)` | 1 B | `flags` | Bit `0` (`0x01`): `isDuress` trigger flag; bits `1..7`: random |
| `[201 .. 4096)` | 3,895 B | `padding` | CSPRNG uniform random padding |

### Zero-Magic Trial Decryption & Atomic Duress Wipe
- Slots carry **zero plaintext headers or magic bytes**.
- Unused slots contain 4,096 bytes of pure CSPRNG entropy — computationally indistinguishable from active ciphertext slots.
- During unlock, native cores read the hardware-key-protected occupied-slot bitmask (Keychain on iOS, `AndroidKeyStore` AES-GCM on Android), short-circuit immediately on an empty pool, and evaluate all occupied slots **in parallel** on separate CPU cores (1× `600,000`-round KDF latency for 1–8 vaults instead of linear 16× sequential loops), falling back to a parallel full-pool scan if the bitmask ever lags `manifestsDir`. Every candidate slot runs `PBKDF2-HMAC-SHA512(600,000)` + `AES-256-GCM.open` using `slot[0..32)` and `slot[32..92)` while CSPRNG slots fail GCM authentication silently.
- If the matched slot has `(slot[200] & 0x01) === 1`, Adamant synchronously overwrites all other 15 slots in `slots.bin` with fresh `15 × 4,096 B` CSPRNG noise (`fsync`), deletes all non-duress manifests and media/thumbnail blobs synchronously before completing the unlock call, and unlocks the pre-populated **Living Decoy** vault cleanly. `slots.bin` stays exactly **65,536 bytes**.

---

## 4. Chunked Streaming Media Container (`ADMTBLB1`)

Every photo, video, PDF, note, and thumbnail is stored as an `ADMTBLB1` authenticated chunked stream (`VaultCore/blobs/<itemId>.enc`), enabling constant ~2 MB RAM scrubbing of gigabyte-scale 4K video via loopback HTTP Range requests.

### 32-Byte Header
| Offset | Length | Field | Value |
| :--- | :--- | :--- | :--- |
| `[0 .. 8)` | 8 B | `magic` | ASCII `"ADMTBLB1"` (`0x41 44 4D 54 42 4C 42 31`) |
| `[8 .. 20)` | 12 B | `baseNonce` | CSPRNG random 96-bit base IV |
| `[20 .. 24)` | 4 B | `chunkSize` | `uint32_be(65536)` |
| `[24 .. 32)` | 8 B | `reserved` | `0x0000000000000000` |

### Per-Chunk Authenticated Framing (`64 KB` Plaintext Blocks)
For chunk index `i = 0, 1, ...`:
1. `chunkIV = baseNonce XOR (0x00000000 || uint64_be(i))` (12 bytes; prevents chunk reordering and cross-file nonce reuse).
2. `AAD = uint64_be(i) || uint8(isFinal ? 1 : 0)` (9 bytes; binds position AND truncating tail check).
3. Encrypt chunk plaintext `P_i` under `AES-256-GCM(VMK, chunkIV, P_i, AAD)` -> ciphertext `C_i` + tag `T_i` (16 B).
4. Framed wire record: `[uint32_be(C_i.length)][C_i][16B T_i]`.

---

## 5. Cross-Platform Encrypted Share Container (`ADMTSHR1` / `.adamantshare`)

Adamant enables iOS, Android, and Web users to exchange encrypted mini-vaults without user accounts or server custody.

1. **Share Secret:** A 6-word BIP-39 English phrase generated via CSPRNG rejection sampling over 2,048 words (~66 bits entropy). Never transmitted inside URL query/hash strings.
2. **Invite URL (`https://adamantvault.app/s/#...`):** Contains only non-sensitive UI preview metadata (`title`, `items`, `exp`, `vo`). Zero cryptographic keys or ciphertexts touch URLs.
3. **Share Policy AAD:**
   ```json
   {
     "shareId": "<uuid>",
     "title": "<string>",
     "createdAt": 1795082400000,
     "expiresAt": 1795168800000,
     "maxOpens": 3,
     "viewOnly": true,
     "senderPlatform": "ios",
     "itemCount": 2
   }
   ```
   Serializing canonical `policy` into `AAD = UTF8("adamant-share-v1:" + JSON.stringify(policy))` prevents tampering with expiration timestamps, max-open limits, or `viewOnly` restrictions.
4. **Encryption:** Derive 256-bit `ShareKEK` via `PBKDF2-HMAC-SHA512` (`600,000` iterations, 32-byte CSPRNG `salt`) and encrypt `{ items }` JSON under `AES-256-GCM(ShareKEK, 12B IV, payload, AAD)`.

---

## 6. Deterministic Known Answer Tests (KAT)

Implementations across Swift, Kotlin, and TypeScript can be verified against these exact test vectors:

### KAT Vector 1 — Pattern Key Derivation (`PBKDF2-HMAC-SHA512`)
- **Pattern Nodes:** `[0, 1, 2, 7, 12, 17]`
- **Canonical Input (UTF-8):** `adamant:v1:grid5x5:0-1-2-7-12-17`
- **Canonical Input Hex:** `6164616d616e743a76313a677269643578353a302d312d322d372d31322d3137`
- **Salt (32 B hex):** `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- **Fast Check Output (1,000 iterations, 32 B hex):**
  `04f095854d32ea56c132a03db3a36ee4b24ee62844637a70a835840bf13995db`
- **Production Output (600,000 iterations, 32 B hex):**
  `4cc81adb92eb4abe109d8cca15d13be2a899b81963bc467c60f0a48cb0276ef5`

Run reproducible KAT suites in `/mobile`:
```bash
cd mobile && npm run test
```

---

## 7. Honest Threat Model & Forensic Boundaries

Adamant aims for verifiable cryptographic engineering rather than marketing hype. Known architectural boundaries include:

1. **Filesystem Ciphertext Observation:** A forensic examiner with unrestricted root/backup access to the app sandbox can observe `slots.bin` (fixed `65,536 B`) and opaque `.enc` files inside `VaultCore/blobs/` and estimate total encrypted storage bytes used, even though they **cannot distinguish 1 active vault from 16** inside `slots.bin` and **cannot tell whether a Duress slot exists** prior to activation.
2. **Manifest & Blob Separation vs. Band-of-64 Designs:** Unlike vaults that pad root indexes in bands of 64 or maintain Keychain duress flags, Adamant keeps `slots.bin` strictly constant (`65,536 B`) with per-slot CSPRNG salts and zero Keychain duress indicators. However, **prior to a Duress Wipe**, distinct `VaultCore/manifests/<uuid>.manifest.enc` files exist on disk (one per active vault). Once a Duress Wipe fires, all non-duress manifests and orphaned `.enc` blobs are immediately deleted synchronously.
3. **Human Pattern Entropy Limits:** `AES-256-GCM` guarantees 256-bit symmetric confidentiality given a random VMK, and `600,000` PBKDF2-SHA512 iterations slow offline brute-force dramatically — but weak predictable patterns (e.g., top-left `L` shapes) remain vulnerable to fast offline dictionary guesses on seized devices. Choose longer multi-directional patterns or enable **Stealth Line** against shoulder surfing.
4. **In-Process Execution & Unlocked Memory:** Decryption runs inside application process memory (`CryptoKit` / JCA). While unlocked, an attacker with live kernel exploit / debugger attachment could read RAM; on lock or backgrounding, Adamant zeroes native VMK buffers and shuts down local loopback stream servers.
5. **Metadata in Backups:** `.adamantbackup` archives preserve `slots.bin`, manifests, and blobs in encrypted form. Anyone holding the 9-word phrase or pattern for a backed-up vault can decrypt restored archives; treat backups accordingly if physical adversary confiscation occurs *after* cloud sync.

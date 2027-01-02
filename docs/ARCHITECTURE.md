# Unified Cross-Layer Architecture — Signatureless, Fragmentation-Aware, Adaptive PQC for WSNs

Status: Phase 2 design specification (no protocol code yet).
Scope: merges proposals #1–#3 of [`RESEARCH_PROPOSALS.md`](RESEARCH_PROPOSALS.md) into one
system that targets gaps G1–G6 of [`LITERATURE_MATRIX.md`](LITERATURE_MATRIX.md).

| Pillar | Layer | Gaps | Contribution |
|--------|-------|------|--------------|
| P1 — KEM-Auth | Application / security | G3, G4 | Signatureless mutual authentication with static + ephemeral ML-KEM; Tamarin-verified |
| P2 — PQ-Frag | Transport over 6LoWPAN | G1, G2, G5 | Block transfer with selective recovery and hardware-calibrated cost model |
| P3 — Adaptive controller | Cross-layer control | G5, G6 | Energy/link-aware level selection, transcript-bound downgrade resistance |

All byte counts below are produced by [`scripts/frag_calc.py`](../scripts/frag_calc.py);
all cycle counts come from pqm4 (`third_party/pqm4`, commit `3d30868`, `benchmarks.md`,
Cortex-M4 NUCLEO-L4R5ZI at 24 MHz, zero wait states).

---

## 0. System Model

```
          BS (RPL DODAG root, policy authority, trusted)
         /                      \
      CH_1 (RPL router)        CH_2 (RPL router)       <- 1..5 hops
      /    \                       |
   SN_a   SN_b                   SN_c                  <- leaves / constrained nodes
```

- **Roles.** Every key establishment runs between an **initiator I** (the node joining or
  re-keying, typically an SN or a CH towards the BS) and a **responder R** (its CH or the BS).
- **Terminology: "joining".** In this document "joining" means a node's first
  **end-to-end session-key establishment** (KEM-Auth or the baseline handshake) with its
  responder. It is not network admission: TSCH association, the RPL DODAG join and, in a
  6TiSCH deployment, the Constrained Join Protocol (CoJP, RFC 9031) happen before it and
  are outside this protocol. The experiments run the link layer without security
  (Section 2.2) and without CoJP. Where `docs/RESULTS.md` says a node "joined", it means
  TSCH/RPL network attachment (READY), not key establishment.
- **Provisioning (deployment time, out-of-band, trusted).** Each node *X* holds a static
  ML-KEM key pair `(pk_X, sk_X)` at the **static level** `Ls` (default ML-KEM-512), the
  static public keys of its potential responders (CH set, BS), a 2-byte node ID, and
  the initial policy `Π_0` (Section 3.4). No certificates are transmitted on the air.
- **Baseline provisioning (fairness).** The ML-DSA baseline is provisioned identically, with
  ML-DSA-44 key pairs instead of static ML-KEM keys, so neither system sends certificates.

## 0.1 Threat Model

| Adversary capability | In scope | Notes |
|---|---|---|
| Dolev–Yao network attacker: eavesdrop, inject, drop, delay, replay, reorder | Yes | Controls all radio links; may also forge 6LoWPAN fragments and PQ-Frag blocks |
| Harvest-now-decrypt-later (HNDL) quantum attacker | Yes | Records all traffic, later breaks classical primitives; ML-KEM assumed IND-CCA2 against quantum adversaries |
| Compromise of long-term keys (node capture) | Yes | After capture: forward secrecy of past sessions and KCI resistance required |
| Ephemeral-state / session-key reveal | Yes | Modeled as separate reveal rules in Tamarin |
| Downgrade: tampering with offers, levels, policy epochs, reject messages | Yes | P3 binding (Section 3.3) |
| Energy-drain / DoS: handshake flooding, forced re-keying, jamming to inflate ETX | Partially | Rate limiting and bounded adaptation; pure jamming is out of scope |
| Compromised BS | No | BS is the trust anchor |
| Side-channel and fault attacks on the MCU | No | Constant-time reference code assumed; SCA left to future work |

---

## 1. Pillar 1 — Signatureless KEM-Auth Protocol (KEMTLS-WSN)

### 1.1 Primitives

| Symbol | Instantiation |
|---|---|
| `KEM_L` | ML-KEM-512 / 768 / 1024 (FIPS 203), PQClean `clean` and pqm4 `m4fstack` |
| `H` | SHA-256 |
| `HKDF` | HKDF-SHA-256 (RFC 5869) |
| `MAC` | HMAC-SHA-256 truncated to 128 bits |
| `AEAD` | AES-128-CCM* with 8-byte tag (IEEE 802.15.4 compatible) for application data |

### 1.2 Message Flow (1.5 RTT, three messages)

```
I (has sk_I, pk_R)                                         R (has sk_R, pk_I)
(pk_e, sk_e)  <- KEM_Le.KeyGen()
(ct_R, ss_s)  <- KEM_Ls.Encaps(pk_R)
                   M1 KA_INIT: hdr | id_I | offer | n_I | pk_e | ct_R
                ------------------------------------------------------>
                                                 check level policy (3.3)
                                                 ss_s <- KEM_Ls.Decaps(sk_R, ct_R)
                                                 (ct_e, ss_e) <- KEM_Le.Encaps(pk_e)
                                                 (ct_I, ss_i) <- KEM_Ls.Encaps(pk_I)
                                                 derive keys, tag_R = MAC(kc_R, TH2)
                   M2 KA_RESP: hdr | n_R | ct_e | ct_I | tag_R
                <------------------------------------------------------
ss_e <- Decaps(sk_e, ct_e); ss_i <- Decaps(sk_I, ct_I)
verify tag_R; erase sk_e
tag_I = MAC(kc_I, TH3)
                   M3 KA_FIN: hdr | tag_I
                ------------------------------------------------------>
                                                 verify tag_I -> ACCEPT
```

- **R authenticates to I**: computing `tag_R` requires `ss_s`, recoverable only with `sk_R`.
- **I authenticates to R**: computing `tag_I` requires `ss_i`, recoverable only with `sk_I`.
- **Forward secrecy**: `ss_e` depends on the ephemeral `sk_e`, erased after M2; capture of
  `sk_I` and `sk_R` afterwards does not reveal past session keys.
- **KCI resistance**: knowing `sk_I` does not let an attacker impersonate R to I (needs `ss_s`).
- **Static/ephemeral split**: authentication only has to withstand attackers *at handshake
  time*, while confidentiality must withstand HNDL. Therefore the static level `Ls` stays
  fixed (default 512) and only the ephemeral level `Le` is adapted by Pillar 3.

### 1.3 Message Formats (all integers big-endian)

Common handshake header, 6 bytes:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 | `ver(4) \| type(4)` | version = 1; type: 1–3 KA_*, 4 KA_REJECT, 5–7 baseline SIG_*, 8–10 classical CLS_*, 11–13 hybrid HYB_* |
| 1 | 1 | `suite` | bits 7–6 `Le` (0=512, 1=768, 2=1024), bits 5–4 `Ls`, bits 3–0 reserved (0) |
| 2 | 2 | `session_id` | chosen by I, unique per (I, R) pair and epoch |
| 4 | 2 | `policy_epoch` | epoch of the policy `Π` under which the level was selected |

| Message | Layout | ML-KEM-512 | 768 | 1024 |
|---|---|---:|---:|---:|
| M1 KA_INIT | hdr 6, `id_I` 2, `offer` 1 (bitmap of acceptable `Le`), `n_I` 16, `pk_e` \|pk\|, `ct_R` \|ct_Ls\| | 1593 | 1977 | 2361 |
| M2 KA_RESP | hdr 6, `n_R` 16, `ct_e` \|ct\|, `ct_I` \|ct_Ls\|, `tag_R` 16 | 1574 | 1894 | 2374 |
| M3 KA_FIN | hdr 6, `tag_I` 16 | 22 | 22 | 22 |
| KA_REJECT | hdr 6, `reason` 1, `min_level` 1 (unauthenticated, see 3.3) | 8 | 8 | 8 |
| **Total** | | **3189** | **3893** | **4757** |

Baseline (ML-KEM + ML-DSA-44, SIGMA-I style, identical header and nonces):
M1 = hdr + `id_I` + `offer` + `n_I` + `pk_e`; M2 = hdr + `n_R` + `ct_e` + `σ_R` (2420) + `tag_R`;
M3 = hdr + `σ_I` (2420) + `tag_I`.

| | ML-KEM-512 | 768 | 1024 |
|---|---:|---:|---:|
| Baseline total bytes | 6493 | 7197 | 8061 |
| KEM-Auth total bytes | 3189 | 3893 | 4757 |
| **Reduction** | **50.9 %** | **45.9 %** | **41.0 %** |

### 1.4 Key Schedule

```
TH2  = H(M1 || M2 without tag_R)
TH3  = H(M1 || M2)
ctx  = "KAW1" || suite || policy_epoch || id_I || id_R || H(pk_I) || H(pk_R) || D_Π
PRK  = HKDF-Extract(salt = n_I || n_R, IKM = ss_s || ss_e || ss_i)
kc_R = HKDF-Expand(PRK, "conf R" || ctx || TH2, 32)
kc_I = HKDF-Expand(PRK, "conf I" || ctx || TH3, 32)
K_IR || K_RI = HKDF-Expand(PRK, "sess"  || ctx || TH3, 32)   # two AES-128 keys
```

`D_Π = H(Π_epoch)` is the digest of the policy in force. Both parties know it from
provisioning or from the authenticated policy update, so it costs **zero bytes on the air**.
Hashing `pk_I` and `pk_R` into `ctx` binds the session to identities and prevents
re-encapsulation/misbinding attacks that rely on KEM ciphertexts not committing to the
public key.

### 1.5 State Machines

```mermaid
stateDiagram-v2
    direction LR
    state "Initiator I" as I {
      [*] --> I_IDLE
      I_IDLE --> I_WAIT_M2: controller selects Le / send M1
      I_WAIT_M2 --> I_WAIT_ACK: M2 ok (tag_R valid) / send M3, erase sk_e
      I_WAIT_M2 --> I_IDLE: tag_R invalid / timeout (max retries)
      I_WAIT_M2 --> I_WAIT_M2: KA_REJECT with min_level >= Le / resend M1 at min_level
      I_WAIT_ACK --> I_ESTABLISHED: first AEAD frame from R decrypts or T_ack expires
    }
```

```mermaid
stateDiagram-v2
    direction LR
    state "Responder R" as R {
      [*] --> R_IDLE
      R_IDLE --> R_WAIT_M3: M1 valid, level >= floor, rate limit ok / send M2
      R_IDLE --> R_IDLE: level < floor / send KA_REJECT(min_level)
      R_IDLE --> R_IDLE: rate limit exceeded / drop silently
      R_WAIT_M3 --> R_ESTABLISHED: tag_I valid
      R_WAIT_M3 --> R_IDLE: tag_I invalid / timeout, erase state
    }
```

- Per-peer state on R: `session_id`, `ss_*`, transcript hash context: **< 200 B** (excluding
  transient KEM buffers).
- Replay of M1 makes R spend one decapsulation and two encapsulations; this is bounded by
  the rate limiter (Section 3.5). A stateless cookie exchange is an optional extension and is
  **not** part of the evaluated design.

### 1.6 Formal Verification (Tamarin Prover 1.12.0) — `formal/kem_auth.spthy`

**Model.** KEM: `decaps(encaps(k, pk(sk)), sk) = k` and no other equation (IND-CCA
idealization). The adversary decapsulates with this equation; honest parties decapsulate by
pattern matching on well-formed ciphertexts. Under implicit rejection a malformed ciphertext
yields a key nobody without `sk` can compute, and the adversary can always produce
well-formed ciphertexts for keys of its own choice, so excluding malformed ciphertexts removes
no attack on the properties below. Security levels are natural numbers ordered by `<<`
(builtin `natural-numbers`; 512 = 1, 768 = 2, 1024 = 3), so the results hold for any totally
ordered set of levels. Threat rules: `Reveal_ltk` (node capture), `Reveal_eph` (until the
initiator erases the ephemeral key on receiving M2), `Reveal_session_key`, a network-chosen
policy floor per epoch (`OnePolicyPerEpoch`) and forged `KA_REJECT` messages.

**Results** (`logs/tamarin_proof.log`, one run of all lemmas: 19/19 verified, 62 s,
no wellformedness warnings; per-lemma wall-clock time from `scripts/prove_kem_auth.sh`,
including ≈ 3 s start-up):

| Lemma | Type | Statement | Steps | Time |
|---|---|---|---:|---:|
| `executable` | exists-trace | Honest I and R both commit on the same `(Le, offer, epoch, sid, key)`, no reveals | 22 | 16 s |
| `secrecy` | all-traces | Session key secret unless `sk_I`, `sk_R` or the session key is revealed | 81 | 15 s |
| `pfs_I` / `pfs_R` | all-traces | Secrecy holds even if both long-term keys are revealed **after** acceptance (exceptions: peer key revealed before acceptance, the session's ephemeral key revealed before erasure, session-key reveal) | 43 / 68 | 10 / 18 s |
| `auth_R_to_I` | all-traces | Injective agreement: I commits ⇒ R ran earlier with identical values, and no second I commit on them | 32 | 5 s |
| `auth_I_to_R` + `auth_I_to_R_inj` | all-traces | The same for R, stated as its two conjuncts (agreement; injectivity) | 11 / 82 | 4 / 8 s |
| `kci_I` / `kci_R` | all-traces | Knowing one's own long-term key (at any time) does not let the adversary impersonate the peer; only an earlier reveal of the peer's key does | 7 / 14 | 3 / 4 s |
| `downgrade` | all-traces | R commits on `(Le, offer, epoch)` ⇒ I proposed exactly these values (unless `sk_I` revealed earlier), and `Le ≥ floor(epoch)` | 23 | 4 s |
| `no_reject_downgrade` | all-traces | Forged rejects never lower I's level below its first proposal (no exceptions) | 10 | 3 s |

Helper lemmas (`[reuse]`, all verified, 3–15 s each): `ltk_secret`, `eph_secret`,
`ks_secret`, `ki_secret`, `ks_used_secret`, `prkI_secret` (a secret generated by or
encapsulated to an honest party becomes known only after the corresponding key was
revealed), `confI_origin`, `confR_origin` (an accepted key-confirmation key was computed by
the honest peer unless the peer's long-term key was revealed earlier). `confR_origin` uses
the goal-ranking oracle `formal/kem_auth_oracle.py`, which only reorders proof goals.

The 8 properties of the Phase 2 plan are thus covered: PFS and KCI are stated per role
and injective agreement for R as its two conjuncts, which makes each proof search tractable.
Earlier formulations without helper lemmas, with an enumerated level order and with
destructor-based honest decapsulation did not terminate within 3 GB of heap.

### 1.7 Classical and Hybrid Baselines (Phase 4.8b)

Two reference modes are added alongside systems (a)–(d) to measure the classical-to-PQC
migration cost and the overhead of post-quantum/traditional (PQ/T) hybrid key exchange
under identical wire framing, policy binding, and network conditions. Both reuse the 6-byte
common header (Section 1.3), SHA-256, HKDF-SHA-256 (RFC 5869), and 128-bit truncated
HMAC-SHA-256 confirmation tags.

#### 1.7.1 Classical Mode: X25519 + Ed25519 (SIGMA-I)

- **Primitives.** Ephemeral key exchange: X25519 (RFC 7748; 32 B public share `pk_x`,
  32 B shared secret `ss_x`). Both peers check in constant time that `ss_x` is not the
  all-zero 32-byte string (RFC 7748 §6.1) and abort on failure. Mutual authentication:
  PureEdDSA Ed25519 (RFC 8032 §5.1; 32 B static public key, 64 B signature `σ`). Static
  Ed25519 keys are provisioned out-of-band identically to systems (a)–(d); no certificates
  are sent on the air.
- **Protocol structure.** Identical 1.5-RTT SIGMA-I flow (Krawczyk, CRYPTO 2003; cf.
  IKEv2, RFC 7296) to system (a) (`baseline_sig`), using message types `8` (`CLS_INIT`),
  `9` (`CLS_RESP`), `10` (`CLS_FIN`) and `suite` = `0x00` (`Le = Ls = 0`):
  - `M1 CLS_INIT`: `hdr | id_I | offer | n_I | pk_xI`
  - `M2 CLS_RESP`: `hdr | n_R | pk_xR | σ_R | tag_R`
  - `M3 CLS_FIN`: `hdr | σ_I | tag_I`
- **Key schedule and authentication.** Same transcript and policy binding as system (a)
  with context label `"CLS1"`:
  ```
  ss_x = X25519(sk_xI, pk_xR) = X25519(sk_xR, pk_xI)     # reject 0^32 (RFC 7748 §6.1)
  ctx  = "CLS1" || suite || policy_epoch || id_I || id_R || H(pk_I) || H(pk_R) || D_Π
  TH2s = H(M1 || hdr | n_R | pk_xR)                       σ_R = Ed25519.Sign(sk_R, "SIG R" || ctx || TH2s)
  TH2  = H(M1 || hdr | n_R | pk_xR | σ_R)
  TH3  = H(M1 || M2)                                      σ_I = Ed25519.Sign(sk_I, "SIG I" || ctx || TH3)
  PRK  = HKDF-Extract(salt = n_I || n_R, IKM = ss_x)
  kc_R = HKDF-Expand(PRK, "conf R" || ctx || TH2, 32)     tag_R = MAC(kc_R, TH2)
  kc_I = HKDF-Expand(PRK, "conf I" || ctx || TH3, 32)     tag_I = MAC(kc_I, TH3)
  K_IR || K_RI = HKDF-Expand(PRK, "sess" || ctx || TH3, 32)
  ```

#### 1.7.2 Hybrid Mode: X25519 + ML-KEM-512 within KEM-Auth

- **Primitives.** Ephemeral key exchange combines ML-KEM-512 (NIST FIPS 203; 800 B `pk_e`,
  768 B `ct_e`, 32 B `ss_pq`) and X25519 (RFC 7748; 32 B `pk_xI`, 32 B `pk_xR`, 32 B
  `ss_x`, rejecting all-zero output per RFC 7748 §6.1). Message types are `11` (`HYB_INIT`),
  `12` (`HYB_RESP`), `13` (`HYB_FIN`), with `Le = Ls = 0` (ML-KEM-512).
- **Message flow (1.5 RTT, three messages).** Identical to KEM-Auth (Section 1.2) with the
  ephemeral X25519 shares appended immediately after the ephemeral ML-KEM-512 key/ciphertext
  (PQ-first wire order, matching RFC 10024):
  - `M1 HYB_INIT`: `hdr | id_I | offer | n_I | pk_e | pk_xI | ct_R`
  - `M2 HYB_RESP`: `hdr | n_R | ct_e | pk_xR | ct_I | tag_R`
  - `M3 HYB_FIN`: `hdr | tag_I`
- **Shared-secret combiner and KDF.** The two ephemeral shared secrets (`ss_pq`, `ss_x`) are
  combined into a single 32-byte hybrid ephemeral shared secret `ss_e` using an X-Wing-style
  but **non-standard** instantiation of the QSF combiner (`draft-irtf-cfrg-hybrid-kems`;
  cf. `draft-connolly-cfrg-xwing-kem`, which defines X-Wing for ML-KEM-768 + X25519 with
  label `\./^\`): here we pair ML-KEM-512 + X25519 with our own 8-byte domain-separation
  label `"KAW1-HYB"`:
  ```
  ss_e = SHA3-256(ss_pq || ss_x || pk_xR || pk_xI || "KAW1-HYB")
  ```
  - *Input order:* ML-KEM-512 shared secret `ss_pq` (32 B) **first**, followed by X25519
    shared secret `ss_x` (32 B), responder X25519 share `pk_xR` (32 B, acting as `ct_X`),
    initiator X25519 share `pk_xI` (32 B, acting as `pk_X`), and the 8-byte label
    `"KAW1-HYB"`. Placing the PQ secret before the classical secret matches both
    `draft-irtf-cfrg-hybrid-kems` and RFC 10024 (formerly `draft-ietf-tls-ecdhe-mlkem`,
    `https://www.rfc-editor.org/rfc/rfc10024.txt`).
    `SHA3-256` reuses the FIPS 202 implementation already linked for ML-KEM-512.
  - *Protocol KDF and transcript hash:* `ss_e` enters the unchanged KEM-Auth HKDF-SHA-256
    schedule (RFC 5869, Section 1.4) with context label `"HYB1"`:
    ```
    ctx  = "HYB1" || suite || policy_epoch || id_I || id_R || H(pk_I) || H(pk_R) || D_Π
    PRK  = HKDF-Extract(salt = n_I || n_R, IKM = ss_s || ss_e || ss_i)
    kc_R = HKDF-Expand(PRK, "conf R" || ctx || TH2, 32)   tag_R = MAC(kc_R, TH2)
    kc_I = HKDF-Expand(PRK, "conf I" || ctx || TH3, 32)   tag_I = MAC(kc_I, TH3)
    K_IR || K_RI = HKDF-Expand(PRK, "sess" || ctx || TH3, 32)
    ```
    The handshake transcript hashes `TH2 = H(M1 || M2 without tag_R)` and `TH3 = H(M1 || M2)`
    are **not** inputs to the standalone KEM combiner `ss_e` (which binds `pk_xR` and
    `pk_xI` directly while FIPS 203 binds `pk_e` and `ct_e` inside ML-KEM), and **are**
    included in every `HKDF-Expand` call and MAC tag (covering `pk_e`, `pk_xI`, `ct_R`,
    `ct_e`, `pk_xR`, and `ct_I`), matching RFC 9954 (formerly `draft-ietf-tls-hybrid-design`,
    `https://www.rfc-editor.org/rfc/rfc9954.txt`)
    and Section 1.4.
- **Authentication.** Identical to KEM-Auth (Section 1.2): signatureless mutual
  authentication via pre-provisioned static ML-KEM-512 keys (`ct_R → ss_s` authenticates R
  via `tag_R`; `ct_I → ss_i` authenticates I via `tag_I`), with no signatures and identical
  static key provisioning to systems (b)–(d). The only difference between hybrid mode and
  system (c) is the ephemeral X25519 share and combiner, deliberately chosen to isolate the
  cost of hybrid key exchange. Security boundary: ephemeral confidentiality
  and PFS are PQ/T hybrid (secure if either ML-KEM-512 or X25519 holds), whereas mutual
  authentication relies solely on static ML-KEM-512 (hybridising static authentication via
  Ed25519 or pre-provisioned static X25519 keys is outside this baseline).

#### 1.7.3 Message Sizes, Single-Frame Fit, and PQ-Frag Requirement

Field-by-field byte sizes (common `hdr` = 6 B, `id_I` = 2 B, `offer` = 1 B, `n_I`/`n_R` =
16 B, `tag_R`/`tag_I` = 16 B, X25519 share = 32 B, Ed25519 sig = 64 B, ML-KEM-512 `pk` =
800 B / `ct` = 768 B):

| Mode | Message | Field-by-field breakdown (bytes) | Size (B) | Fits 1 frame? (1-hop / multi-hop) | 6LoWPAN frames (1-hop / multi-hop) |
|---|---|---|---:|---|---|
| Classical (X25519 + Ed25519) | M1 `CLS_INIT` | `hdr` 6 + `id_I` 2 + `offer` 1 + `n_I` 16 + `pk_xI` 32 | 57 | Yes / Yes | 1 / 1 |
| Classical (X25519 + Ed25519) | M2 `CLS_RESP` | `hdr` 6 + `n_R` 16 + `pk_xR` 32 + `σ_R` 64 + `tag_R` 16 | 134 | No / No | 2 / 2 |
| Classical (X25519 + Ed25519) | M3 `CLS_FIN` | `hdr` 6 + `σ_I` 64 + `tag_I` 16 | 86 | Yes / No | 1 / 2 |
| **Classical total** | | | **277** | | **4 / 5** |
| Hybrid (X25519 + ML-KEM-512) | M1 `HYB_INIT` | `hdr` 6 + `id_I` 2 + `offer` 1 + `n_I` 16 + `pk_e` 800 + `pk_xI` 32 + `ct_R` 768 | 1625 | No / No | 17 / 18 |
| Hybrid (X25519 + ML-KEM-512) | M2 `HYB_RESP` | `hdr` 6 + `n_R` 16 + `ct_e` 768 + `pk_xR` 32 + `ct_I` 768 + `tag_R` 16 | 1606 | No / No | 17 / 18 |
| Hybrid (X25519 + ML-KEM-512) | M3 `HYB_FIN` | `hdr` 6 + `tag_I` 16 | 22 | Yes / Yes | 1 / 1 |
| **Hybrid total** | | | **3253** | | **35 / 37** |

Frame budget from Section 2.1 (`scripts/frag_calc.py`, long 8 B MAC addresses, no link-layer
security, RFC 4944 / RFC 6282): 104 B 6LoWPAN payload per IEEE 802.15.4 frame; compressed
IPv6 + UDP headers take 6 B (1-hop → **98 B** max single-frame UDP payload) and 31 B
(multi-hop without SRH → **73 B** max single-frame UDP payload). Including the 6-byte
`PQF_MODE_RAW` framing header leaves 92 B (1-hop) and 67 B (multi-hop) and yields the same
classical frame counts (4 / 5) and 36 / 37 frames for hybrid.

- **Classical: PQ-Frag is NOT required.** Although M2 (134 B) on both 1-hop and multi-hop
  and M3 (86 B) on multi-hop do not fit into a single 802.15.4 frame, every message needs at
  most 2 6LoWPAN fragments (up to 3 downwards at 5 hops with a 40 B RPL SRH). This stays
  well below Contiki-NG's stock `QUEUEBUF_CONF_NUM = 8` limit (7 fragments per datagram,
  Section 2.3) and `UIP_CONF_BUFFER_SIZE = 1280` B. Classical therefore uses standard
  6LoWPAN fragmentation (`PQF_MODE_RAW`, whole-message retransmission) with stock
  `QUEUEBUF_CONF_NUM = 8`; selective block recovery would only add feedback overhead.
- **Hybrid: PQ-Frag IS required.** M1 (1625 B) and M2 (1606 B) exceed both the single-frame
  budget (17–18 frames each), the stock 7-fragment queue limit, and the 1280 B IPv6 buffer
  — +32 B per message (+64 B / +2.0 % total) over pure KEM-Auth-512 (3189 B). Under
  single-frame PQ-Frag chunks (`k = 1`) hybrid takes 37 (1-hop) / 50 (multi-hop) frames vs.
  37 / 49 for KEM-Auth-512. Hybrid therefore runs on **PQ-Frag (`PQF_MODE_SELECTIVE`, fixed
  `k = 2`, stock `QUEUEBUF_CONF_NUM = 8`)**, matching system (c) so the comparison isolates
  the cost of hybridisation.

#### 1.7.4 Library Selection, Cycle Calibration Sources, and Cortex-M4 Footprint

- **X25519 / Ed25519 library choice: Monocypher 4.0.3** (`third_party/monocypher/`).
  - *Why chosen:* zero external dependencies, pure portable C99, constant-time by design
    (version 4.0.3 fixes the EdDSA timing leak present in ≤ 4.0.2), provides both RFC 7748
    X25519 (`src/monocypher.c`) and RFC 8032 SHA-512 PureEdDSA (`src/optional/monocypher-ed25519.c`),
    small Cortex-M4 Flash and stack footprint, and ships its own test suite (`make test`:
    all tests OK, exit 0).
  - *Provenance and reproducibility:* downloaded from
    `https://monocypher.org/download/monocypher-4.0.3.tar.gz` (verified against official
    `monocypher-4.0.3.tar.gz.sha512`); dual-licensed **2-clause BSD / CC0-1.0**.
    `third_party/` remains git-ignored per repository policy (`README.md`), and
    `scripts/fetch_monocypher.sh` downloads Monocypher 4.0.3 from the official URL and
    verifies the SHA-256 checksums of the archive and source files below.
  - *SHA-256 checksums:*
    - `monocypher-4.0.3.tar.gz`: `8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66`
    - `src/monocypher.c`: `57eb914fc88136119bd41655cccb8c250048bf54d470540625186f8ab16f64be`
    - `src/monocypher.h`: `c494da712122da7ff679fdcf318a5317e84972b6c950fe9d896212947797facd`
    - `src/optional/monocypher-ed25519.c`: `60fce3578fb00b00da96490653d993c4cb427b1e1be38183285c66e04d22cc18`
    - `src/optional/monocypher-ed25519.h`: `abc4fad381879f5c29176ebe014b9189956b3dfe0a3e36459b6990bc57212380`
- **ML-KEM-512 implementation:** reuses the existing PQClean `clean` ML-KEM-512 already
  present in `third_party/pqclean` (commit `0586a82`); no second ML-KEM implementation is
  added. Verified against the full 100-vector PQClean NIST KAT (`sha256`
  `c70041a761e01cd6426fa60e9fd6a4412c2be817386c8d0f3334898082512782`, matching `META.yml`).
- **`ENERGEST_TYPE_CRYPTO` calibration (quoted literature values, lower bound, NOT local measurements):**
  - *Calibration rule and lower-bound interpretation:* `ENERGEST_TYPE_CRYPTO` uses quoted
    Cortex-M4 cycle counts of **optimised Cortex-M4 assembly implementations** (`pqm4`
    `m4fstack`/`m4f` for ML-KEM and ML-DSA-44; Fujii & Aranha for X25519 and Ed25519),
    whereas the firmware itself compiles portable C (Monocypher 4.0.3 and PQClean `clean`).
    The resulting `CRYPTO` energy is therefore a **lower bound** representing optimised
    Cortex-M4 deployments; all four systems are calibrated under the same rule.
  - *ML-KEM-512/768/1024 (`m4fstack`) and ML-DSA-44 (`m4f`):* pqm4 commit `3d30868`,
    `https://github.com/mupq/pqm4/blob/3d30868/benchmarks.md`, Speed Evaluation lines 14, 17,
    20, 98; NUCLEO-L4R5ZI Cortex-M4 @ 24 MHz zero wait states, `arm-none-eabi-gcc 11.3.1`
    (`third_party/pqm4/README.md:75,250`).
  - *X25519 and Ed25519 (KeyGen, Sign, Verify):* Fujii & Aranha, "Curve25519 for the
    Cortex-M4 and beyond", LATINCRYPT 2017 (LNCS 11368), verified directly from
    `http://www.cs.haifa.ac.il/~orrd/LC17/paper39.pdf` (DOI `10.1007/978-3-030-25283-0_6`),
    Section 6 (p. 13) and Table 2 (p. 15, row `This work | Y | M4`): Teensy 3.2
    (MK20DX256VLH7 Cortex-M4 @ 72 MHz), GCC 5.4.1 `-O3 -mthumb`, constant-time (`CT = Y`),
    256-run mean, 5-byte Ed25519 message: X25519 = **907,240**, Ed25519 KeyGen = **347,225**,
    Ed25519 Sign = **496,039**, Ed25519 Verify = **1,265,078** cycles. Per-handshake totals
    charged in `src/crypto/pqc_cost.c` (at 64 MHz, ε = 0): Classical I/R = **3,575,597**
    cycles (55.9 ms); Hybrid I = **3,459,972** (54.1 ms), R = **3,030,410** (47.4 ms).
  - *Faster X25519 Cortex-M4 references (verified directly, noted for context):* Lenngren
    (`https://raw.githubusercontent.com/Emill/X25519-Cortex-M4/master/README.md`,
    Performance section, integer assembly `-march=armv7e-m`: **548,873** cycles; FPU
    non-constant-memory variant: **476,275** cycles) and Pornin
    (`https://doubleodd.group/benchmarks.html`, ARM Cortex M4 section, STM32F407 @ 24 MHz
    0-WS, re-measuring Lenngren's X25519: **563,310** cycles).
  - *Unverified source:* portable-C Monocypher 4.0.3 Cortex-M4 cycle counts could not be
    verified from a published primary table and were not measured on Cortex-M4 hardware.
- **Cortex-M4 Flash / Static RAM / Peak Stack** (`scripts/m4_footprint_phase48b.py`,
  `arm-none-eabi-gcc 13.2.1 -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -fstack-usage
  -fcallgraph-info=su`, `--gc-sections`, 0 warnings, 0 dynamic stack frames; full tables
  with per-column provenance in `experiments/results/phase4_8/m4_phase48b_systems.csv` and
  `m4_phase48b_components.csv`):

| System | Backend | Flash (B) | Static RAM (B) | Peak stack (B) | Total RAM (B) | Provenance (Flash / RAM / Stack) |
|---|---|---:|---:|---:|---:|---|
| Classical (X25519 + Ed25519) | compiled C (`-Os`) | 38,959 | 14,784 | 2,112 | 16,896 | measured / measured / measured |
| Hybrid (X25519 + ML-KEM-512) | compiled C (`-Os`) | 34,163 | 20,870 | 10,288 | 31,158 | measured / measured / measured |
| Hybrid (X25519 + ML-KEM-512) | `pqm4 m4fstack` (sub.) | 43,973 | 20,870 | 2,764 | 23,634 | mixed (pqm4 `.text` quoted, not compiled) / measured / mixed (pqm4 stack quoted) |
| (a) `baseline_sig` (ML-KEM-512 + ML-DSA-44) | compiled C (`-Os`) | 35,169 | 26,024 | 52,280 | 78,304 | measured / measured / measured |
| (a) `baseline_sig` (ML-KEM-512 + ML-DSA-44) | `pqm4 m4fstack` (sub.) | 62,115 | 26,024 | 5,500 | 31,524 | mixed (pqm4 `.text` quoted, not compiled) / measured / mixed (pqm4 stack quoted) |
| (c) `kem_auth_pqfrag` (ML-KEM-512) | compiled C (`-Os`) | 28,309 | 20,806 | 10,200 | 31,006 | measured / measured / measured |
| (c) `kem_auth_pqfrag` (ML-KEM-512) | `pqm4 m4fstack` (sub.) | 38,119 | 20,806 | 2,676 | 23,482 | mixed (pqm4 `.text` quoted, not compiled) / measured / mixed (pqm4 stack quoted) |

  The `pqm4 m4fstack` rows were **not** obtained by compiling `pqm4` sources locally; they
  replace only the PQC scheme `.text` and leaf stack with the quoted values from
  `third_party/pqm4/benchmarks.md` (commit `3d30868`), while all protocol/core/Monocypher
  code, static RAM, and caller stack frames are measured from the locally linked ELF.
  Static RAM reflects the real unified `pqcw_hs_t` and `pqf_rx_t` structures (including the
  shared 3168 B `sk_e` slot and 4096 B reassembly buffer) plus per-system key and message
  buffers. All four systems have `peak_entry = pqcw_hs_input`.
- **Energy column definitions (Phase 4.8b CSVs, nRF52840 3 V: `P_TX = 14.4 mW`,
  `P_RX = 13.8 mW`, `P_CPU = 10.0 mW`, 64 MHz, ε = 0, whole-network background-corrected
  `net`):**
  - `e_radio_tx_mj`: `e_tx_us × P_TX` (Energest `ENERGEST_TYPE_TRANSMIT`).
  - `e_radio_rx_mj`: `(bytes_rx + 8 × frames_rx) × 32 µs × P_RX` (active frame-reception
    airtime only, matching `scripts/analyze_results.py`).
  - `e_radio_net_mj`: `e_radio_tx_mj + e_radio_rx_mj` (active TX + active RX airtime).
  - `e_listen_net_mj`: `e_listen_us × P_RX` (Energest `ENERGEST_TYPE_LISTEN`). In Contiki-NG
    (`arch/platform/cooja/dev/cooja-radio.c:170,178,250,283`), `ENERGEST_TYPE_LISTEN` is
    active whenever the radio is on and not transmitting, so it **includes** active frame
    reception (`e_radio_rx_mj`) plus idle listening and TSCH RX guard time.
  - `e_crypto_mj`: `crypto_cycles / 64 MHz × P_CPU` (quoted Cortex-M4 assembly lower bound;
    `e_crypto_energest_mj` records `e_crypto_us × P_CPU` from `ENERGEST_TYPE_CRYPTO`).
  - `e_total_net_mj`: `e_radio_tx_mj + e_radio_rx_mj + e_crypto_mj`. Excludes
    `e_listen_net_mj` because on always-on CSMA and TSCH idle slots, `ENERGEST_TYPE_LISTEN`
    is dominated by idle listening proportional to elapsed duration rather than handshake
    traffic (consistent with Phases 4–4.7b).
  - `e_total_with_listen_net_mj`: `e_radio_tx_mj + e_listen_net_mj + e_crypto_mj` (includes
    radio TX, full RX/idle listening via `ENERGEST_TYPE_LISTEN`, and calibrated CRYPTO,
    without double-counting `e_radio_rx_mj`). **Valid on duty-cycled TSCH only; invalid on
    CSMA.** In Contiki-NG, `csma.c:init()` (`third_party/contiki-ng/os/net/mac/csma/csma.c:186`)
    calls `on()` → `NETSTACK_RADIO.on()` (`csma.c:142`) once at boot and never turns the
    radio off. In `cooja-radio.c` (`third_party/contiki-ng/arch/platform/cooja/dev/cooja-radio.c:170,250,283`),
    `radio_on()` starts `ENERGEST_TYPE_LISTEN` and `radio_transmit()` switches `LISTEN` →
    `TRANSMIT` → `LISTEN`, so `Δe_tx_us + Δe_listen_us = Δt` (measured `duty_pct` =
    99.90–100.00 % across all 240 K1 CSMA runs). Because TX airtime rises during the
    handshake relative to warm-up, `Δe_listen_us` is lower than the warm-up baseline rate
    and `net_cost()` (`scripts/run_experiments.py:826`) clamps `max(0.0, delta - bg)` to
    `0.0` in all 240/240 CSMA runs. Consequently `e_total_with_listen_net_mj` omits
    `e_radio_rx_mj` on CSMA and is marked invalid and excluded from the `chain_csma` Holm
    family (`summary_K1_chain.csv`, `summary_K1_chain_tests.csv`).

---

## 2. Pillar 2 — Fragmentation-Aware Transport (PQ-Frag)

### 2.1 Frame Budget

| Field | Bytes |
|---|---:|
| PHY PSDU (aMaxPhyPacketSize) | 127 |
| FCS | −2 |
| Frame control + seq + dst PAN | −5 |
| dst + src address (long, 8 B each; Contiki-NG default `LINKADDR_SIZE` = 8) | −16 |
| **6LoWPAN payload per frame (no link-layer security)** | **104** |
| Link-layer security AES-CCM-8 (aux header 6 + MIC 8) | −14 → 90 |

Compressed IPv6+UDP: **6 B** one-hop (IPHC, link-local, UDP NHC with 4-bit ports) and
**31 B** multi-hop (context ID, inline 64-bit IIDs, RPL RPI hop-by-hop option, UDP NHC).
6LoWPAN fragment headers: FRAG1 = 4 B, FRAGN = 5 B; FRAG1/FRAGN payloads 8-aligned
except the last fragment, mirroring `os/net/ipv6/sicslowpan.c`.

### 2.2 Exact Frame Counts (no link security, long addresses)

| Protocol | ML-KEM | Bytes | 1-hop 6LoWPAN | 1-hop single-frame chunks | multi-hop 6LoWPAN | multi-hop single-frame chunks |
|---|---|---:|---:|---:|---:|---:|
| KEM-Auth | 512 | 3189 | 35 | 37 | 35 | 49 |
| KEM+ML-DSA | 512 | 6493 | 69 | 72 | 73 | 99 |
| KEM-Auth | 768 | 3893 | 42 | 44 | 43 | 60 |
| KEM+ML-DSA | 768 | 7197 | 77 | 80 | 79 | 109 |
| KEM-Auth | 1024 | 4757 | 53 | 53 | 53 | 73 |
| KEM+ML-DSA | 1024 | 8061 | 88 | 89 | 90 | 122 |

With AES-CCM-8 link security, KEM-Auth-512 needs 41 frames and the baseline 85 (1-hop).
Compare P4 (`LITERATURE_MATRIX.md`), which reports 13 frames for ML-KEM-512 using the raw
127-byte frame. The real count for the bare KEM exchange (800 + 768 B) is 17 + 17 = 34
frames once the header budget is taken into account.

### 2.3 Constraints Found in Stock Contiki-NG (`third_party/contiki-ng`, commit `b6492b2`)

| Constraint | Source | Consequence for PQC |
|---|---|---|
| `QUEUEBUF_CONF_NUM = 8`; a datagram is dropped unless `free_queuebufs >= fragments + 1` | `os/contiki-default-conf.h:59`, `os/net/ipv6/sicslowpan.c:1761–1770` | Any datagram needing more than 7 fragments is **silently dropped** on a stock build: a single ML-KEM-512 public key (17 frames) cannot be sent |
| `UIP_CONF_BUFFER_SIZE = 1280` | `os/contiki-default-conf.h:93` | M1/M2 (≥ 1574 B) exceed the IPv6 buffer |
| `SICSLOWPAN_REASS_CONTEXTS = 2` | `os/net/ipv6/sicslowpan.c:224` | At most two concurrent reassemblies per node: a CH serving several joining SNs stalls |
| 11-bit `datagram_size` (RFC 4944) | RFC 4944 §5.3 | Messages > 2047 B (all baseline M2/M3, KEM-Auth-1024 M1/M2) must be split into several datagrams |
| Route-over forwarding: full reassembly at every hop | Contiki-NG 6LoWPAN design | Loss of one fragment on any hop discards the whole datagram; per-hop RAM for reassembly |

Baseline systems (a) and (b) send each handshake message as a sequence of RAW datagrams of
at most 1152 B UDP payload (6-byte PQ-Frag header + 1146 B of message, whole-message
retransmission, Section 6, D3). Phase 4 used 1200 B, which exceeds the 1280-byte IPv6 MTU
from 5 hops on once the non-storing root inserts its 40-byte source routing header; the
Phase 4.5 root-cause analysis (`docs/RESULTS.md`, Section 8) corrected it, and all
reported baseline results use 1152 B (`PQF_RAW_MAX_DGRAM`, safe up to 10 hops). Such a datagram needs 14 fragments, so the fair baseline
configuration uses `QUEUEBUF_CONF_NUM = 24` and `SICSLOWPAN_CONF_FRAGMENT_BUFFERS = 32`
(stock: 8 and 12). The stock limit of 8 is reported as a separate observation: with it,
no RAW handshake message can be sent at all. The resulting RAM increase is reported as a
measured cost. Note that the Cooja platform silently raises `QUEUEBUF_CONF_NUM` to 64
(`arch/platform/cooja/contiki-conf.h:90`); the node application therefore always sets it
explicitly (24 for (a)/(b), 8 for (c)/(d)).

### 2.4 Design: Block Transfer with Selective Recovery

The key result of 2.2 is that single-frame chunking **increases** multi-hop frame counts
(31 B headers in every frame), while plain 6LoWPAN fragmentation loses the whole datagram
on any fragment loss. PQ-Frag therefore uses a **block** as the unit of transfer and of
recovery. A block is one UDP datagram spanning `k` 802.15.4 frames (`k = 1` means a
single-frame chunk), and `k` is chosen per link (Section 3.2).

PQ-Frag header, 6 bytes, at the start of every block:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 | `type(4) \| flags(4)` | type: 1 DATA, 2 NACK, 3 ACK; flags: bit0 END_OF_ROUND (last block of the current round), bit1 GUARD (guarded transfer, below) |
| 1 | 2 | `session_id` | copied from the handshake header |
| 3 | 1 | `msg_id(4) \| round(4)` | handshake message number, recovery round |
| 4 | 1 | `block_idx` | 0 … `block_cnt − 1` |
| 5 | 1 | `block_cnt` | ≤ 255 blocks per message |

NACK: header (6 B) + `bitmap_len` (1 B) + bitmap (`⌈block_cnt / 8⌉` B, bit *i* = 1
→ block *i* missing). For a 37-block message the NACK costs 6 + 1 + 5 = 12 B (one frame).
ACK: the 6-byte header only. A duplicate block of the previously completed message is
answered with a fresh ACK (lost-ACK recovery). The feedback timeout is
`T_fb = (T_base + n_blocks · T_block) << min(round, 3)`; a complete message from the peer
implicitly acknowledges the last message sent.

**Sender**

```mermaid
stateDiagram-v2
    direction LR
    [*] --> SEND_ROUND
    SEND_ROUND --> WAIT_FEEDBACK: all pending blocks sent (paced)
    WAIT_FEEDBACK --> SEND_ROUND: NACK(bitmap) / pending = bitmap, round++
    WAIT_FEEDBACK --> DONE: ACK
    WAIT_FEEDBACK --> SEND_ROUND: T_fb expired / pending = {last block}, round++
    SEND_ROUND --> FAILED: round > R_max
```

**Receiver**: stores blocks in a per-message bitmap. On the LAST block (or after `T_gap`
without progress) it sends NACK with the missing set, or ACK when complete. The reassembled
message is passed to KEM-Auth, whose MACs authenticate the whole transcript. Forged blocks
can only cause handshake failure (DoS), never key compromise.

**Guard: keyless DoS protection (Phase 4.6, optional, `pqf_tx_start_guarded` /
`pqf_rx_init_guarded`, flag bit1 GUARD)**

Before the handshake completes there is no key, so PQ-Frag cannot authenticate blocks or
feedback with a MAC. Unprotected, an on-path or blind adversary can (i) forge full-bitmap
NACKs that make the sender retransmit the whole message every round until `R_max`, and
(ii) inject corrupted look-ahead copies of blocks that the receiver accepts first, so the
reassembled message is wrong and the handshake fails. The guard closes both with content
chaining (after Hummen et al., 2013) and feedback rules; it adds 20 B to every DATA block
and 4 B to every NACK/ACK.

| Datagram | Layout |
|---|---|
| DATA | `hdr(6) \| anchor(8) \| link(8) \| len(2) \| bp(2) \| payload` |
| NACK | `hdr(6) \| echo(4) \| bitmap_len(1) \| bitmap` |
| ACK | `hdr(6) \| echo(4)` |

- **Content chain.** `h_i = SHAKE128("PQF1" ‖ sid ‖ msg_id ‖ cnt ‖ i ‖ len ‖ bp ‖ link_i ‖
  payload_i)[0..8)`, `link_i = h_{i+1}`, `h_cnt = 0`, `anchor = h_0`. The sender computes
  the chain backwards before the first block. The receiver binds `(sid, msg_id, anchor,
  len, bp)` to the first block and accepts block *i* only if its hash equals `h_i`, known
  from the anchor (*i* = 0) or the verified block *i* − 1. A forged copy of a block whose
  predecessor is verified is dropped on arrival, in any order.
- **Unverified blocks.** A block whose predecessor is missing is stored tentatively. When
  two versions of one unverified block arrive, the one consistent with (hash equal to the
  link of) a stored version of its predecessor becomes primary, and the other is kept in a
  pool of `PQF_GUARD_ALT` = 4 alternatives. Verification later picks the genuine version,
  so one lost block plus forged look-ahead copies costs one block, not the rest of the
  round.
- **Session-bound feedback.** NACK and ACK echo the first 4 anchor bytes; an empty NACK is
  not an ACK; malformed bitmaps are dropped.
- **Freshness and rate.** A NACK opens a new round only if it answers the current,
  completely sent round, and only once. Further NACKs of that round are merged into a
  union and an intersection, so a forged sparse NACK cannot hide the receiver's request.
  Each block is sent at most once per round. Any other NACK is dropped as stale.
- **Amplification bound.** Requests are served in full while the retransmitted bytes stay
  within `PQF_GUARD_RETX_FACTOR` = 2 × the first-round bytes. Beyond that budget, at most
  `⌈cnt / 4⌉` blocks are sent per round: blocks in the intersection first, round-robin,
  and untransmitted slots move to the latest intersection when a further NACK arrives.
  Whatever the number of forged NACKs, a round never retransmits more than one message.
- **Replay.** Blocks of the completed message are only re-ACKed. While a message is being
  received, blocks of another message are dropped until `PQF_GUARD_SWITCH_BLOCKS` = 4
  consecutive blocks of one other message arrive without progress (a genuine peer restart).
- **Scope.** The guard is keyless. It stops blind injection, replay and order-independent
  corruption, and it bounds the cost an on-path injector can impose. A forwarder that
  drops or delays packets can always deny service and is out of scope; KEM-Auth's
  transcript MACs still authenticate every completed handshake.

Unit tests (`tests/test_pqfrag.c`) cover forged-NACK floods, bad feedback, corrupted-block
injection, out-of-order poisoning, look-ahead poisoning with a lost block, replay and a
200-seed fuzz with 10 % loss, 30 % poisoning and NACK floods (0 wrong messages, 200/200
complete). Experiment G (`docs/RESULTS.md`, Section 12) measures the guard against an
active on-path adversary in Cooja.

**MAC-layer integration**

- *CSMA*: blocks are paced with inter-block gap `T_pace` so that at most `Q_max` frames are
  queued (`Q_max ≤ QUEUEBUF_CONF_NUM − 1`). PQ-Frag works with the stock queue size of 8.
- *TSCH*: Phase 3 uses Orchestra's default rules (EB per time source, unicast per
  neighbor for RPL non-storing mode, default common), which already give every parent/child
  pair dedicated unicast cells (receiver-based in the RPL non-storing rule). A temporary
  handshake slotframe is designed in Section 2.6 (Phase 4.7b).

### 2.5 Hardware Calibration Model for Cooja

Cooja native motes (`TARGET=cooja`) execute the real PQClean code, so sizes, secrets and
control flow are real, but no simulated time passes during computation. The calibration
layer restores timing and CPU energy:

1. Every crypto call is wrapped: `pqc_op(op, level)` executes the real PQClean function,
   then looks up `C[op][level]` cycles (table below) and computes
   `t_op = C / f_cpu · (1 + ε)`, where `ε` is a wait-state inflation factor
   (sensitivity sweep `ε ∈ {0, 0.1, 0.2}`, because pqm4 counts are taken at 24 MHz with
   zero wait states).
2. The calling protothread blocks for `t_op` (rtimer/etimer). A `cpu_busy` flag defers
   processing of other upper-layer events, as on a real single-core MCU. Radio reception
   continues (ISR/DMA).
3. A custom Energest state `ENERGEST_TYPE_CRYPTO` (added via
   `ENERGEST_CONF_PLATFORM_ADDITIONS`, `os/sys/energest.h:91–104`) is switched on during
   `t_op`. CPU energy is `E_cpu = (T_CPU + T_CRYPTO) · V · I_active`. Radio energy is
   `T_TX · V · I_tx + T_LISTEN · V · I_rx`, with currents taken from the target SoC datasheet.
4. Reference target: Cortex-M4F @ 64 MHz with an 802.15.4 radio (nRF52840 class). `f_cpu`
   and currents are configuration parameters.

Cycle counts (pqm4, ML-KEM `m4fstack`, ML-DSA-44 `m4f`, mean of measured runs):

| Operation | 512 | 768 | 1024 | ML-DSA-44 |
|---|---:|---:|---:|---:|
| KeyGen | 392,224 | 644,195 | 1,020,202 | 1,426,025 |
| Encaps / Sign | 392,864 | 664,654 | 1,037,953 | 3,943,121 |
| Decaps / Verify | 430,202 | 714,194 | 1,100,982 | 1,421,623 |
| Peak stack (B), KEM ops / ML-DSA sign | ≤ 2,348 | ≤ 2,860 | ≤ 3,372 | 44,816 (`m4f`), 5,020 (`m4fstack`) |

Per-handshake CPU cost (static level 512; ML-DSA via `m4f`):

| `Le` | KEM-Auth I | KEM-Auth R | Baseline I | Baseline R | KEM-Auth I @ 64 MHz | Baseline I @ 64 MHz | CPU reduction (I / R) |
|---|---:|---:|---:|---:|---:|---:|---|
| 512 | 1,645,492 | 1,215,930 | 6,187,170 | 5,757,608 | 25.7 ms | 96.7 ms | 73.4 % / 78.9 % |
| 768 | 2,181,455 | 1,487,720 | 6,723,133 | 6,029,398 | 34.1 ms | 105.0 ms | 67.6 % / 75.3 % |
| 1024 | 2,944,250 | 1,861,019 | 7,485,928 | 6,402,697 | 46.0 ms | 117.0 ms | 60.7 % / 70.9 % |

(SHA-256/HMAC/HKDF costs are measured separately in Phase 3 and added to the table.)

Code size (measured, `make size-m4` in `src/crypto`, arm-none-eabi-gcc `-Os`, objects
only): ML-KEM-512/768/1024 `clean` = 3,518 / 3,582 / 3,776 B `.text`, plus 5,838 B for the
shared FIPS 202 (Keccak) code.

---

### 2.6 Phase 4.7b, Stage 1: Fragmentation-Aware Ephemeral TSCH Cells

**Status: implemented (Sections 2.6.6-2.6.8, final firmware `a3de7ab`) and evaluated in
the 10-seed matrix J3 (`docs/PHASE4_7B_CLOSEOUT.md`, `docs/RESULTS.md` Section 16); not
adopted as the default, BURST 8 remains the reference.** Stage 1 covers PQ-Frag
transfers only, i.e.
systems (c) and (d). RAW 6LoWPAN fragmentation of (a) / (b), SCHC ACK-on-Error and the
RFC 8931 fragment-forwarding modes are out of scope for this stage.

**Motivation (measured in Phase 4.7a, `docs/RESULTS.md` Section 15).**
- On a lossless 3- and 5-hop chain, BURST 8 made the first relay overflow its queue
  buffers: the root sent in 216 burst continuation timeslots, the relay forwarded in 78,
  and the relay dropped 16 (a) / 15 (c) datagrams ("not enough free bufs"); (a) never
  completed, (c) and (d) became 139–373 % slower (Section 15.3).
- In the 3-seed probe diagnosis runs of the 20-node storm (I2diag), 6LoWPAN buffer drops
  rose from 1132 to 2150 with BURST 8 while MAC queue-full drops fell from 1516 to 402
  (Section 15.4.2).
- In the same runs about 5 % of the unicast NOACKs fell on a receiver whose own unicast
  Rx cell had been taken by a burst slot. The BURST 0 base rate of these NOACKs was not
  measured, so 5 % is an upper bound.

Burst mode adds capacity on one link without coordinating the next hop and without
respecting other cells. The ephemeral cells below add capacity on every hop of the path,
match the relay's outflow to its inflow by pacing at the source, and never take a
node's own Orchestra unicast cells.

#### 2.6.1 Schedule

- **Base schedule, unchanged.** Orchestra with the rules EB per time source (slotframe
  397, handle 0), RPL non-storing unicast with PR #3355 (17, handle 1, receiver-based,
  `ORCHESTRA_CONF_UNICAST_SENDER_BASED` = 0) and default common (31, handle 2). Timeslot
  length 10 ms (Contiki-NG default), unchanged. Channel offsets as in Orchestra
  (common 0, EB 1, unicast 2–3 with the 4-channel hopping sequence).
- **Ephemeral slotframe: handle 3, length L_E = 17 timeslots (170 ms).**
  - L_E equals the unicast period, so the timeslot offset of an ephemeral cell has a
    fixed relation to every Orchestra unicast cell of the same node. The offsets of a
    node's own unicast Rx cell and of its unicast Tx cells can therefore be excluded
    once, and an ephemeral cell never coincides with them (Section 2.6.2). This
    protects exactly the cells whose loss caused the burst-mode NOACKs.
  - 17 is coprime with the EB (397) and common (31) periods. Coincidences with these
    cells cannot be avoided: each ephemeral cell coincides with a given common cell once
    every 17 × 31 = 527 timeslots (5.27 s, 1/31 of its occurrences) and with a given EB
    cell once every 17 × 397 = 6749 timeslots (67.5 s). The priority rule below decides
    them.
  - A shorter coprime length (e.g. 7 or 11) would give more cells per second but would
    coincide with the node's own unicast Rx cell in 1/17 of its occurrences, i.e.
    reproduce the burst-mode harm. A longer multiple of 17 (34) halves the capacity per
    cell without a benefit.
- **Cells.** Every receiver X listens on a receiver-based set R_X of r = 8 ephemeral Rx
  cells; a sender S uses at most n_E = 4 of them as Tx cells (2.6.2; defaults,
  configurable). Ephemeral Tx links are shared (`LINK_OPTION_TX | LINK_OPTION_SHARED`).
- **Several senders, one receiver.** In the storm several children send to the same
  parent (and all depth-1 sensors to the root) at the same time. Two options were
  considered:
  - *Offsets derived from the sender–receiver pair, one dedicated set per sender.* The
    receiver then needs n_E Rx cells per active sender (e.g. 5 senders × 4 = 20 > 17
    timeslots at the root) and has to know each sender's exclusions; and since the
    receiver has one radio, it can still receive at most one frame per timeslot.
  - *Chosen: one receiver-based Rx set R_X, a pair-seeded choice inside it, shared cells
    with TSCH backoff.* The receiver's ephemeral Rx cells stay bounded at r per node
    regardless of the number of senders; each sender takes its n_E cells from R_X in an
    order seeded by the (S, X) address pair, so concurrent senders start on different
    cells of R_X where possible; when two senders still use the same cell, the shared-cell
    CSMA backoff of TSCH resolves the collision. The receiver's capacity (r cells per
    170 ms) is the explicit bottleneck, as it physically is. Collisions are measured as
    ephemeral Tx attempts without ACK (2.6.4), not assumed away.
- **Channel offset.** An ephemeral cell into X uses X's Orchestra unicast channel offset
  (`ORCHESTRA_LINKADDR_HASH(X)` mod 2 + 2, i.e. 2 or 3). Offsets 0 and 1 carry the common
  and EB cells of every node in range, and the 4-channel hopping sequence leaves no free
  offset. Therefore a third node Z in interference range whose own unicast Rx cell falls
  into the same timeslot on the same channel offset can still lose a frame to an
  ephemeral transmission. Ephemeral cells do not remove this harm; it is measured with
  the same neighbour-NOACK metric as for burst mode (2.6.4).
- **Packet binding.** Eligible frames get `PACKETBUF_ATTR_TSCH_SLOTFRAME` = 3 and
  `PACKETBUF_ATTR_TSCH_TIMESLOT` = 0xffff (any ephemeral cell to that neighbour). All
  other frames are bound by Orchestra as before. The hook is a project-level
  `TSCH_CALLBACK_PACKET_READY` (`pqcw_eph_packet_ready`) that binds eligible frames and
  calls `orchestra_callback_packet_ready()` for all others; `tsch.h` only defines the
  Orchestra callback if the project has not (`#ifndef`), so `third_party/` is not
  modified.

**Priority rule at coinciding cells.** TSCH resolves coinciding links with the IEEE
802.15.4 rule in `tsch_schedule_get_next_active_link()`: a Tx link wins over an Rx link,
and among links of the same kind the lowest slotframe handle wins; if the winning Tx link
has no packet, the lowest-handle Rx link at that timeslot is used as backup. The ephemeral
slotframe gets the highest handle (3), which gives the order

| Rank | Cell | Effect on an ephemeral cell at the same timeslot |
|---:|---|---|
| 1 | EB (handle 0) | EB Tx and EB Rx win over an ephemeral cell of the same kind |
| 2 | Orchestra unicast (handle 1) | Sender: never coincides with its ephemeral Tx cells (own Rx and unicast Tx offsets excluded, 2.6.2). Receiver X: its own unicast Rx offset is excluded; one of its unicast Tx cells may coincide with an ephemeral Rx cell, and then the unicast Tx cell is used if X has a frame for that neighbour, otherwise the ephemeral Rx cell (TSCH backup link). At the two nodes of an ephemeral link no unicast Rx cell is taken; third nodes in range: see "Channel offset" above |
| 3 | Orchestra common (handle 2) | Wins over an ephemeral Tx cell (both Tx, lower handle); wins over an ephemeral Rx cell (common is Tx and Rx) |
| 4 | Ephemeral (handle 3) | Used only when no higher-ranked cell is active at that timeslot |

**Exception: ephemeral Tx over the time source's EB Rx, and the EB guard.** By the
Tx-before-Rx rule an ephemeral **Tx** cell would win over the EB **Rx** cell of the
node's time source: during a transfer at most n_E of every 17 time-source EBs
(n_E / 17 ≈ 24 %). Stage 1 therefore skips the ephemeral Tx cell at run time in exactly
these timeslots (EB guard, `PQCW_EPH_EB_GUARD` = 1 by default): the link-time wrapper of
`tsch_schedule_get_next_active_link()` (2.6.4) checks, for the ASN of the selected link,
whether the selected link is an ephemeral Tx link and the time source's EB Rx link of the
EB slotframe is active in the same timeslot; if so, it returns the EB Rx link instead. This
changes TSCH's link choice from outside `third_party/` and is a deliberate scheduling
policy. Its cost is at most one ephemeral Tx occurrence per EB period (397 timeslots, in
which a sender has about 4 × 397 / 17 ≈ 93 ephemeral Tx occurrences, i.e. ≤ 1.1 %); it is
counted (`eb_guard_skips`). With `PQCW_EPH_EB_GUARD` = 0 the plain TSCH rule applies, for
an ablation. With or without the guard, **time-source losses and the maximum time since
the last synchronisation are main metrics** of every ephemeral-cell evaluation (they are
the I2diag counters `ts_loss` and `sync_age_max_s`).

At a relay, ephemeral Tx and ephemeral Rx cells never coincide: the relay excludes its own
ephemeral Rx cells when it chooses its Tx cells (2.6.2).

#### 2.6.2 Allocation along the path

No new signalling message and no change to the PQ-Frag wire format: every node on the
path reads the existing 6-byte PQ-Frag header (`type`, `session_id`, `msg_id`,
`block_cnt`) of DATA datagrams on the PQ-Frag UDP port.

- **Eligibility.** DATA blocks of a message with `block_cnt` ≥ B_min = 4. ACK, NACK and
  short messages (e.g. KA_FIN of KEM-Auth) stay in Orchestra cells.
- **Where each node learns of the transfer.**
  - *Initiator / root as sender:* PQ-Frag reports `(session_id, msg_id, block_cnt, k)`
    through a metadata callback when a message transfer starts, and DONE / FAILED when
    it ends. This is the only interface between PQ-Frag and the cell module.
  - *Every node as receiver (relay or destination):* a link-time wrapper of
    `tcpip_input()` (called by `sicslowpan.c` for every reassembled datagram, before
    forwarding or delivery) parses the PQ-Frag header of incoming datagrams.
  - *Relay as sender:* the packet-ready hook sees the forwarded datagram in `uip_buf`
    while 6LoWPAN fragments it, and the next hop in `PACKETBUF_ADDR_RECEIVER`.
- **Cell positions (no negotiation).** h(·) is Orchestra's unicast timeslot
  (`ORCHESTRA_LINKADDR_HASH mod 17`).
  - **Receiver set.** R_X = the first r = 8 offsets of a permutation π_X of
    {0 … 16} \ {h(X)} seeded with the link-layer address of X. X installs ephemeral
    **Rx** cells on all of R_X when the first eligible datagram of a transfer arrives;
    R_X is the same for every sender and every transfer into X (reference-counted).
  - **Sender choice.** A sender S orders R_X by a permutation seeded with the pair
    (S, X) and uses as **Tx** cells the first n_E offsets that are not in
    E_S = {h(S)} ∪ {h(N) : S has an Orchestra unicast Tx cell to N} ∪ R_S^active,
    where R_S^active is S's own installed ephemeral Rx set (non-empty at a relay during
    a transfer). The exclusions are explicit: S's own unicast Rx cell, its unicast Tx
    cells and, at a relay, **its own ephemeral Rx cells** never coincide with its
    ephemeral Tx cells. X needs no knowledge of E_S, because it listens on all of R_X.
  - **Expected cells.** A source (no own ephemeral Rx set) gets n_E = 4 in nearly all
    cases. A relay with d unicast Tx cells keeps about r · (1 − r/16) · (1 − d/16)
    offsets, ≈ 3.25 for d = 3; it uses min(n_E, available) and counts the shortfall
    (`cells_short`).
- **Hop confirmation.** The first eligible block of a message travels in Orchestra
  cells. S uses ephemeral cells towards X only after all frames of one block of that
  transfer were MAC-acknowledged by X and a guard of G = 2 ephemeral slotframes
  (340 ms) has elapsed, so that X has reassembled the datagram and installed its Rx
  cells.
- **Loss.**
  - First datagram lost: X installs nothing, S is not confirmed and keeps using
    Orchestra cells; PQ-Frag's NACK / timeout recovery resends the block.
  - A frame sent in an ephemeral cell is finally dropped by the MAC (`ret` ≠ `MAC_TX_OK`
    after all retransmissions, seen by the existing `tsch_queue_free_packet()` wrapper
    of `pqcw-queue-probe.c`): S marks the hop unconfirmed and falls back to Orchestra
    for the following blocks until the next confirmation. A transfer therefore never
    does worse than the base schedule plus the lost frames, which PQ-Frag recovers.
  - Rx installed but the sender never confirms: the Rx cells expire with the idle
    timer.
- **Tempo rule (source pacing).** Today PQ-Frag on TSCH sends the next block as soon as
  the local queue has `k + 2` free buffers; nothing limits the source to the rate the
  relays can forward. With ephemeral cells the source of a transfer waits at least

  T_pace = ⌈ β · k · L_E · ETX_1 / (n_E · (1 − ĉ)) ⌉ timeslots

  between the starts of consecutive blocks, where k is the number of frames per block,
  ETX_1 the RPL link ETX to the first hop, n_E the source's number of ephemeral Tx cells,
  ĉ the fraction of the source's ephemeral Tx occurrences lost, and β = 1.5 the headroom
  for downstream hops with up to 1.5× the first-hop ETX or fewer cells (a relay with
  ≥ n_E / 1.5 ≈ 3 cells is covered).
  - **Window of ĉ.** Per (sender, next hop): scheduled ephemeral Tx occurrences and those
    lost to a higher-ranked cell or skipped by the EB guard, over a sliding window of the
    last 8 ephemeral slotframes (136 timeslots, 1.36 s), counted in the
    `tsch_schedule_get_next_active_link()` wrapper; ĉ = lost / scheduled, 0 until the
    window has 8 slotframes, reset at every hop (re)confirmation; T_pace is recomputed at
    the start of every block. Contention losses in shared cells are not part of ĉ; they
    are covered by β.
  - **β sensitivity.** β = 1.5 is a design default, not a tuned value
    (`EPH_BETA_X100 = 150`). The sensitivity sweep (β ∈ {1.0, 1.25, 1.5, 2.0}) has not
    been run; J0-J3 all used β = 1.5.
  - Each relay forwards on up to n_E cells and receives on the cells its senders use, so
    its nominal outflow capacity matches its inflow; the source rate k / T_pace stays
    below both while the relay keeps ≥ n_E / β cells. Example: k = 2, ETX_1 = 1, ĉ = 0,
    n_E = 4 → T_pace = 13 timeslots (130 ms) per block, 15.4 frames/s, against 5.9
    frames/s for one Orchestra unicast cell per 170 ms.
  - The rule is checked, not assumed: the relay 6LoWPAN buffer drops and the relay peak
    TSCH queue (`pqcw-queue-probe.c`) must stay at their BURST 0 level or below.

#### 2.6.3 Release and leak prevention

Each node keeps a table of at most N_RES = 4 transfer records `(session_id, msg_id,
role, next hop)`, reference-counted per installed cell set. A record ends:

| Event | Sender (S) | Receiver / relay (X) |
|---|---|---|
| **Success** | PQ-Frag reports DONE (ACK received) | Destination: message complete (ACK sent), after a linger of 2 s for duplicate last blocks. Relay: forwards the PQ-Frag ACK of that `(session_id, msg_id)`, or a DATA block of a later `msg_id` of the same session |
| **Timeout** | No eligible frame of the transfer for T_idle = 20 s, or the handshake deadline (900 s) | Same |
| **Path change** | RPL parent switch (upward), a later block of the transfer routed to another next hop (downward source route), removal of the next hop from the DS6 neighbour table, or TSCH leave: the record for the old next hop ends | TSCH leave |
| **Table full** | A new transfer does not get cells; it uses Orchestra (counter `res_full`) | Same |

- **Draining instead of removal.** A TSCH neighbour queue is served only from its head,
  and a frame bound to the ephemeral slotframe can only leave in an ephemeral cell. Removing
  the ephemeral Tx cells while such a frame is queued would strand that neighbour's queue,
  the failure class of contiki-ng/contiki-ng issue #3354. A record that ends therefore stops
  binding new frames, keeps its Tx cells until no ephemeral-bound frame is left in the
  queue to that neighbour, and removes them then. After T_drain = 5 s the remaining frames
  to that neighbour are flushed (`tsch_queue_free_packets_to()`, counter `drain_flush`)
  and PQ-Frag recovers them. Rx cells are removed when their reference count reaches 0.
- **Leak test.**
  - Unit tests (native, `tests/`) drive the record table against a mock schedule with
    success, timeout, path change, lost ACK at a relay, table full, interleaved sessions
    and a randomised event fuzz. Invariant after every event: installed cells equal the
    cells implied by the live records; after the last event and T_max: 0 records, 0 cells.
  - Cooja: every node prints `PQCW_EPH` (live records, installed ephemeral cells,
    ephemeral-bound frames queued, releases by cause, `drain_flush`) at every phase tag.
    A leak is any non-zero live record, cell or queued ephemeral-bound frame at the end of
    the 600 s recovery window.

#### 2.6.4 Counters (Stage 1 implementation)

`pqcw-queue-probe.c` is kept and extended:
- **Relay 6LoWPAN buffer drops** (`not enough free bufs`, from the 6LoWPAN warning log) and
  MAC queue-full drops, peak and mean TSCH queue (existing).
- **Coincidences**, from a link-time wrapper of `tsch_schedule_get_next_active_link()`: for
  every timeslot in which an ephemeral link coincides with an Orchestra link, the winner by
  slotframe and direction (`eph_lost_eb`, `eph_lost_common`, `eph_over_eb_rx`, `eph_tx_rx`)
  and whether the winning link was used.
- **Use:** frames sent and received in ephemeral cells, ephemeral cells without a frame,
  ephemeral Tx attempts without ACK (collisions between senders and losses).
- **Time synchronisation (main metrics):** time-source losses, maximum and mean time since
  the last synchronisation (as in I2diag), `eb_guard_skips`.
- **Neighbour unicast harm, comparable with burst mode.** Every ephemeral transmission
  (ASN, channel offset, sender, receiver) and every unicast transmission attempt with its
  result are logged in the diagnosis build. Two metrics, computed identically for
  BURST 0, BURST 8 and ephemeral cells:
  1. *Own Rx cell taken* (the I2diag metric of `docs/RESULTS.md` Section 15.4.2): NOACKs
     whose destination's own unicast Rx cell was replaced in that ASN. Expected 0 for
     ephemeral cells by construction; measured, not assumed.
  2. *Same-slot interference*: the NOACK ratio of unicast attempts between third nodes in
     timeslots with an ephemeral (or burst) transmission on the same physical channel
     (a burst continuation keeps the previous slot's channel, IEEE 802.15.4-2015) within
     the UDGM interference range of the attempt's destination (range and positions read
     from the run's simulation file),
     against the NOACK ratio of the same nodes in all other timeslots of the run (the
     base rate, which the 4.7a-ek upper bound lacked).
  The BURST 8 reference needs new diagnosis runs with every burst slot logged, because
  I2diag logged only replaced Rx cells.
- **Release and leak:** installs, releases by cause, `drain_flush`, `cells_short`,
  `res_full`, live records and cells at every tag.

#### 2.6.5 Stage 1 evaluation plan

- Unit tests with `-Wall -Wextra -Wpedantic -Werror`.
- One-seed smoke test (no comparison): chain 3 and 5 hops × RX 1.00 / 0.85 and the 20-node
  storm, BURST 0 / BURST 8 / ephemeral cells, (c) and (d) + admission; checks: completion,
  leaks, counter consistency, unexpected behaviour.
- 10-seed matrix (run as J3 on `a3de7ab`, 300/300 runs; `docs/PHASE4_7B_CLOSEOUT.md`):
  comparison baseline in the storm BURST 8 (Section 15.5 of `docs/RESULTS.md`), main
  metrics include the relay 6LoWPAN buffer drops.

#### 2.6.6 Stage 1 implementation

Files: `src/transport/ephcell.{h,c}` (portable core: offsets, pacing formula, transfer
records; no Contiki-NG dependency), `src/node/pqcw-eph.c` (Contiki-NG glue),
`src/node/pqcw-queue-probe.c` (frame outcomes, `PQCW_UA` log), `tests/test_ephcell.c`.
Build flags: `PQCW_EPH=1` (requires `PQCW_FIX47=1`, `PQCW_QPROBE=1`, `PQCW_BURST=0`),
`PQCW_EPH_EB_GUARD` (default 1), `PQCW_UALOG=1` (unicast-attempt log, any TSCH build).
`third_party/` is not modified; Contiki-NG is reached through the project-level
`TSCH_CALLBACK_PACKET_READY` and five link-time wrappers (`tcpip_input`,
`tsch_schedule_get_next_active_link`, `tsch_queue_get_unicast_packet_for_any` and the
queue-probe wrappers). Details fixed during implementation:

- **Tx links use the broadcast address.** A first build installed the ephemeral Tx
  links with the next hop's address. TSCH then counts them in the neighbour's
  `tx_links_count`, and `tsch_queue_get_unicast_packet_for_any()` no longer serves
  that neighbour's queue in Orchestra's receiver-based shared Tx cells (which use the
  broadcast address): Orchestra-bound frames to the next hop stalled, the queue
  filled, 6LoWPAN dropped datagrams and the handshake failed (3-hop chain, RX 1.00,
  seed 1). Ephemeral Tx links therefore use the broadcast address, like Orchestra's
  cells, and the wrapper of `tsch_queue_get_unicast_packet_for_any()` makes an
  ephemeral Tx cell serve only the queue of the neighbour it was installed for (the
  head frame must still be bound to slotframe 3, link selector).
- **Hop confirmation rule.** A TX record is confirmed after 2F − 1 consecutive
  MAC-acknowledged frames of its transfer, F being the number of frames per datagram
  (largest observed). Since all frames of a datagram are queued together, such a run
  contains every frame of at least one datagram. Then the guard G (340 ms) applies.
- **Block count at the source.** At the source, the block count is taken from the
  PQ-Frag metadata interface (`pqf_set_meta_hook`: TX_START / TX_DONE / TX_FAILED /
  RX_COMPLETE events with session, message and block count); PQ-Frag has no other
  dependency on the MAC. Relays and the destination read the 6-byte PQ-Frag header of
  the datagram (`uip_buf`), which PQ-Frag does not change.
- **Orphan safety net.** If a draining record ends while ephemeral-bound frames are
  still queued to its next hop (flush refused because TSCH was locked), the glue keeps
  that neighbour's last Tx cells installed and flushes again at the next tick (counters
  `orphan_cells`, `orphan_flush`); a run is leak-free only if both stay 0 and no record,
  cell or ephemeral-bound frame remains at the final tag.
- **Coincidence counters** are taken when TSCH schedules the slot: a Tx link counts as
  used if a frame for it is queued at that moment (the same test as
  `get_packet_and_neighbor_for_link()`), otherwise its backup Rx link counts.
- **Path change detection:** the preferred RPL parent is polled every 250 ms; a next hop
  without IPv6 neighbour entry ends its TX records; TSCH leave frees every record.
- **Chain leak check:** the J0 chain runs add an idle tail of 60 s after the last
  handshake (`gen_csc.py --tail-s`), then tag z on every node; the storm runs use the
  tag z at the end of the 600 s recovery window.

#### 2.6.7 Stage 1 revision: early release, rotating Tx offsets, storm diagnostics

Three changes after the J0 smoke test (seed 1; Section 2.6.6), smoke-tested again as
experiment J1 (same 30 runs; firmware suffix `_j1`). The b0 / b8 builds do not
contain the ephemeral module and are unchanged.

**1. Early release.** In J0 most records ended by the fixed 20 s idle timeout (storm:
673 and 524 idle releases against 50 and 117 by a PQ-Frag ACK), so Rx cells stayed
installed at least 20 s after the last block.

- *Receiver (RX record):* ends on the datagram that carries the last block of the
  message (`block_idx = block_cnt − 1`, cause `LAST`, then the 2 s linger), on a PQ-Frag
  ACK (`SUCCESS`), or after `3 · T̂_pace` without a datagram (`PIDLE`). The fixed 20 s
  timeout (`IDLE`) remains only as the upper bound. A last block without a record
  installs none (a retransmission round that only repeats the last block).
- *T̂_pace* is the measured interval between eligible datagrams of the record (EWMA,
  weight 1/4, starting at the second datagram). Relays and the destination do not know
  the source's T_pace (Section 2.6.2), and PQ-Frag's header is not extended, so the
  receiver measures it. Floor 1.5 s; until two datagrams are seen, only the 20 s bound
  applies.
- *Sender (TX record), required counterpart:* a sender that kept binding frames after
  the receiver released its Rx cells would transmit into cells nobody listens to. The
  TX record therefore ends (draining, Section 2.6.3) once the datagram with the last
  block is queued (cause `LAST`, at the next 250 ms tick, after all its frames are
  queued), on a PQ-Frag ACK, or after `2 · T̂_pace` (floor 1 s) without a new
  datagram (`PIDLE`): the factor 2 < 3 makes the sender stop before the receiver. A
  retransmission round then starts a new record, which needs a new hop confirmation
  (2F − 1 acknowledged frames over Orchestra) before it binds frames.
- Release causes stay counted per node (`rel_ok`, `rel_idle`, `rel_last`, `rel_pidle`,
  `rel_path`, `rel_newer`, `rel_fail`, `rel_leave`, `rel_max`) and per record.

**2. Rotating Tx offsets.** Because the ephemeral slotframe and Orchestra's unicast
slotframe both have 17 slots, an ephemeral Tx cell that coincides with a third node's
unicast cell coincides in every slotframe. Now:

- every offset of R_X that is not excluded is a *candidate* and gets a Tx link
  (`eph_tx_cand`); the exclusions are unchanged: h(S), the sender's Orchestra unicast
  Rx / Tx offsets, the Tx cells of its other next hops and, at a relay, its own
  installed ephemeral Rx set;
- in ephemeral slotframe n = ⌊ASN / 17⌋ only min(4, |candidates|) of them are used:
  the first entries of a permutation of the candidates seeded with (S, X, n)
  (`eph_tx_active`). A candidate not used in slotframe n serves no frame (the
  `tsch_queue_get_unicast_packet_for_any()` wrapper evaluates the rotation for the ASN
  being scheduled), so TSCH runs the backup Rx link of that timeslot, if any;
- the receiver listens on all 8 cells of R_X and needs no rotation state: sender and
  receiver stay consistent by construction;
- with |candidates| ≤ 4 nothing rotates. A used offset is used again in the next
  slotframe with probability 4 / |candidates| (unit test: 57 % over 1444 sender /
  receiver pairs with ≥ 5 candidates, against 100 % before);
- pacing uses n = min(4, |candidates|); `cells_short` still counts records with fewer
  than 4 candidates.

Reported in addition to the interference metric of Section 2.6.4: the number of
(interfering transmitter, exposed third-node sender, slotframe) triples and how many of
them recur in the next slotframe for the same pair (`repeat_next_sf`).

**3. Storm diagnostics (measurement only).**

- `PQCW_EPR` line per record when it leaves ACTIVE: role, transfer, next hop, cause,
  candidate count, confirmed, datagram number at confirmation, datagrams, bound frames,
  measured interval, duration.
- `PQCW_EPF` line when a transfer finds the record table full (once per run of refusals
  of the same transfer and next hop).
- Ephemeral Tx *opportunities*: used (rotation-active) ephemeral Tx cells as TSCH
  schedules them (`opp`), and those with an ephemeral-bound frame queued to their next
  hop (`opp_f`); of those, the ones executed as an EB, unicast or common link instead
  (`lost_f_eb`, `lost_f_uc`, `lost_f_cm`) or skipped by the EB guard (`guard_f`).
  Candidate cells not used in their slotframe are counted apart (`rot_idle`).
- From these, per run: hop transfers (node, transfer, next hop) that got a record,
  cells, a confirmation and bound frames; records by confirmation datagram (by
  construction the earliest is datagram 2 when F > 1, since 2F − 1 frames span two
  datagrams); hop transfers refused by a full table and never given a record (kept on
  Orchestra); and the shares of opportunities lost per Orchestra slotframe.

#### 2.6.8 Stage 1 revision 2: link-stats isolation, NOACK exit, own-frame confirmation, neighbour Rx exclusion

Smoke-tested as experiment J2 (the 30 runs of J1, plus seeds 2 and 3 of the failed J1
configuration and the storm with the neighbour Rx exclusion; firmware suffix `_j2`).

**Measured trigger (J1, chain 5 hops, RX 0.85, (c), seed 1).** Re-run with the J1
firmware and a link-stats trace (`PQCW_LSTLOG=1`, experiment `J1lst`; every unicast
attempt identical to J1): the ETX of node 5 towards its parent 4 was 1.49 (191/128)
before two frames bound to the ephemeral slotframe failed (8 transmissions each, all in
ephemeral cells, after node 4 had released its Rx cells): ETX 191 → 427 → 640. With 640
above MRHOF's maximum link metric (512) node 5 switched its parent to its child 6 at
the same instant (432.977 s), which started the RPL / time-source loop of that run.

**1. Link-stats isolation.** The link-stats wrapper (`pqcw-telemetry.c`) calls
`pqcw_eph_ls_filter()`: a frame bound to the ephemeral slotframe (handle 3 in its
packet attributes) made all its attempts in ephemeral cells, so a failed one is not
reported to link-stats and a successful one is reported as one acknowledged
transmission. Frames in Orchestra cells are reported unchanged. Counters
`ls_eph_ok`, `ls_eph_skip`, `ls_eph_noack_tx` (ephemeral NOACKs not reported).

**2. NOACK exit.** Two consecutive NOACKs in ephemeral cells towards a next hop stop
ephemeral transmission to it at once (its ephemeral Tx cells serve no frame); at the
next 250 ms tick every ACTIVE TX record to it ends (cause `NOACK`, draining) and its
queued ephemeral-bound frames are re-bound to the Orchestra cells Orchestra had chosen
for them (kept in the frame tag; queue attributes updated under the TSCH lock). A later
datagram creates a new record, which needs a new hop confirmation before it binds.
Counters `noack_stops`, `rebind`, `rebind_wait` (TSCH lock not obtained), release cause
`rel_noack`.

**3. Own-frame confirmation.** Every TX record gets a generation number; the frame tag
stores the generation of the record under which the frame was queued, and the hop
confirmation (2F − 1 consecutive acknowledged frames) and the unconfirmation count only
the record's own frames. Outcomes of frames queued under an earlier record of the same
transfer (previous round) are ignored.

**4. Neighbour Rx exclusion (`PQCW_EPH_NBR_EXCL`, default 0; removed after J2).** With 1, the sender also
excludes h(n), the Orchestra unicast Rx offset, of every IPv6 neighbour n from its Tx
candidates (in addition to the exclusions of Section 2.6.7). Counter `nbr_excl`
(candidates removed by this rule); records with fewer than 4 candidates are counted in
`cells_short`.
In the J2 storm runs the rule removed no candidate (`nbr_excl` = 0 on every node) and the
runs with 0 and 1 produced identical logs (apart from pointer values): the
`unicast_per_neighbor_rpl_ns_pr3355` rule installs a shared Tx link at h(n) for every
neighbour it is notified of (`neighbor_updated`), and `orchestra_uc_mask()` already
excludes every offset of Orchestra's unicast slotframe. The flag was therefore removed;
the J2 `_ephnx_` runs were made with commit 45e8e51.

**Known limitation (link-stats isolation).** A successful frame in ephemeral cells is
reported to link-stats as one acknowledged transmission: its retransmissions (NOACKs in
ephemeral cells before the ACK) are hidden from the ETX estimate, and a failed one is not
reported at all. The ETX of a next hop therefore reflects its Orchestra-cell
transmissions and only the first-attempt view of its ephemeral-cell successes; the hidden
attempts are counted apart (`ls_eph_noack_tx`).

## 3. Pillar 3 — Downgrade-Resistant Adaptive PQC Controller

### 3.1 Inputs (sampled every window `W`, default 60 s)

| Input | Source | Symbol |
|---|---|---|
| Energy spent in last window | Energest (CPU, CRYPTO, TX, LISTEN) × currents | `E_w` |
| Remaining energy budget | battery model (`E_0` − cumulative) | `E_rem` |
| Radio duty cycle | `(T_TX + T_LISTEN) / W` | `DC` |
| Link quality to parent | RPL link-stats ETX (EWMA), RSSI | `ETX`, `RSSI` |

### 3.2 Outputs and Decision Rule

Outputs: ephemeral level `Le ∈ {512, 768, 1024}`, PQ-Frag block span `k`, re-key interval
`T_rk`.

As implemented in `src/adaptive/controller.c` (`pqcw_ctrl_k`, `pqcw_ctrl_predict_uj`,
`pqcw_ctrl_decide`):

1. **Choose `k`** from a fixed ETX threshold table, before and independently of the
   energy prediction:

   | ETX (link-stats, ≥ 1) | `k` |
   |---|---|
   | < 1.5 | 4 |
   | 1.5 – < 2.0 | 3 |
   | 2.0 – < 3.0 | 2 |
   | ≥ 3.0 | 1 |

   If RSSI < −85 dBm (`rssi_weak_dbm`), `k` is lowered by one (minimum 1). `k` therefore
   decreases as ETX grows.
2. **Predict** the cost of one handshake per level with that `k`:
   `Ê_hs(Le, k) = E_cpu(Le, Ls) + ETX · N_frames(Le, k) · E_frame`, where `E_cpu` covers
   KEM key generation and decapsulation at `Le` and encapsulation and decapsulation at
   the static level `Ls` (pqm4 cycles, Section 2.5), and
   `N_frames = Σ_{m=1..3} ⌈len_m / bp(k)⌉ · k` over the three handshake messages
   (`bp(k)` = block payload). There is no separate loss-recovery or feedback term; losses
   enter only through the factor ETX. The duty-cycle estimate is
   `DĈ_hs = ETX · N_frames · t_frame / T_rk`.
3. **Choose `Le`**: the highest level `≤ L_target(Π)` such that
   `Ê_hs ≤ β · (E_rem / T_life_rem) · T_rk` (`T_life_rem`: desired remaining lifetime) and `DC + DĈ_hs ≤ DC_max(Π)`, starting at
   `T_rk = T_rk_min`; if even `L_floor(Π)` does not fit, `L_floor` is kept and `T_rk` is
   stretched (at most `T_rk_max`) until the energy condition holds.

**Document-code difference (Phase 4.8a).** Earlier versions of this section described an
energy-based choice of `k` (minimising `Ê_hs` over `k` with a retransmission model
`≈ N_blocks · (1/q^k − 1) · k`, `q = 1/ETX`, plus an `E_feedback` term). The controller
never implemented that: it has always used the ETX threshold table above. This section
was aligned to the code; the code was not changed. All Phase 4 results with system (d)
were produced by the table-based `k`.
4. **Hysteresis**: raise immediately; lower by one step only after `H` consecutive windows
   (default 3) favouring a lower level (the streak restarts after each step), never below
   `L_floor`.

### 3.3 Downgrade Resistance (binding to the transcript)

- I sends `offer` (bitmap of levels it accepts, all `≥ L_floor`) and its choice in `suite`.
  Both are in M1, so they are covered by `TH2`/`TH3`. Any modification makes `tag_R` or
  `tag_I` fail.
- `policy_epoch` is in the header and `D_Π = H(Π_epoch)` is in `ctx`. A party holding a
  different policy derives different keys, so the MACs fail. Policy mismatch therefore
  cannot silently produce a weaker session.
- R rejects `Le < L_floor(Π_R)` with KA_REJECT. KA_REJECT is unauthenticated, so I treats
  it **only as a request to raise** the level (`min_level > Le`). A reject asking for a lower
  or equal level is ignored. An attacker can delay a session but never lower it.
- `L_floor` itself can only be raised by an authenticated policy update (3.4).

### 3.4 Policy `Π`

`Π = (epoch, L_floor, L_target, DC_max, β, T_rk_min, T_rk_max, rate_max, H)`, 16 bytes
serialized. Updates are distributed by the BS over established sessions (AEAD-protected
unicast) or, for network-wide changes, as an ML-DSA-44 signed broadcast (the only signature
in the system, rare). Epochs are monotonic; a node refuses an older epoch.

### 3.5 Energy-Drain Resistance

- R accepts at most `rate_max` KA_INIT per peer per window and `rate_max_total` overall.
  Excess M1 are dropped before any decapsulation.
- The controller can only change cost within `[L_floor, L_target]` and `[T_rk_min, T_rk_max]`.
  Jamming that inflates ETX lowers `k` and may lower `Le`, but never below `L_floor`.
  Forged context cannot be injected, because all controller inputs are local measurements.

### 3.6 Congestion-Aware Re-Keying Admission (Phase 4.6, `src/adaptive/admission.c`)

Phase 4.5 showed that a near-simultaneous re-keying storm in a 20-node mesh drives link
ETX above 4, makes MRHOF discard parents and detaches the deep subtree (`docs/RESULTS.md`,
Section 10.3). Before a node starts or restarts a handshake, the admission check looks for
local precursors of that collapse:

| Signal | Condition (defaults) |
|---|---|
| no route | no RPL preferred parent, or TSCH not associated |
| link quality | ETX to the preferred parent > 2.0 (`etx_max`) |
| relay load | fewer than 4 free queue buffers (`qfree_min`) |
| instability | last parent switch less than 60 s (CSMA) / 120 s (TSCH) ago |

If any signal is present, the start is deferred by a uniform random delay in `[1, w]` s.
The window `w = base · 2^attempts` (base 8 s CSMA / 30 s TSCH) is capped at 120 s / 480 s.
A calm check admits immediately and resets the window. After a total deferral of 300 s /
900 s the start is admitted anyway, so the delay is bounded and the handshake deadline
still applies. The check is a pure function of local measurements: RPL-Lite parent and
link-stats ETX, `queuebuf_numfree()`, a parent-switch callback and `tsch_is_associated`.
A forged packet cannot trigger it any more than it can inflate ETX (Section 3.5); jamming
can delay re-keying by at most `max_defer`. Unit tests are in `tests/test_controller.c`;
Experiment H (`docs/RESULTS.md`, Section 13) evaluates it in the 20-node storm: on CSMA it
raises background PDR during the storm from 35 % to 62 % (significant) and the storm HSR from
34 % to 56 % (borderline, not significant after the Holm correction, p_Holm = 0.061) at the
cost of a 1.8× longer re-keying phase. On TSCH, the Phase 4.6 runs showed no benefit, but that
was caused by an Orchestra scheduler defect (contiki-ng/contiki-ng issue #3354), not by the
controller. With the upstream fix (PR #3355, Phase 4.7a, `docs/RESULTS.md` Section 14.5)
admission raises TSCH storm PDR from 38 % to 57 % (significant) and HSR from 39 % to 51 %
(not significant after the Holm correction), at a 1.9× longer re-keying phase.

---

## 4. Experimental Matrix & Metrics

### 4.1 Systems Under Test

| ID | Authentication | Transport | Adaptation |
|---|---|---|---|
| (a) | ML-KEM + ML-DSA-44 (SIGMA-I) | Standard 6LoWPAN (enlarged buffers), whole-datagram retransmission | Fixed `Le` |
| (b) | KEM-Auth | Standard 6LoWPAN (enlarged buffers) | Fixed `Le` |
| (c) | KEM-Auth | PQ-Frag (fixed `k`) | Fixed `Le` |
| (d) | KEM-Auth | PQ-Frag (adaptive `k`) | Adaptive controller |

Reference rows (Phase 4.8b, Section 1.7): classical X25519 + Ed25519 (SIGMA-I over RAW
6LoWPAN, stock `QUEUEBUF_CONF_NUM = 8`) and hybrid X25519 + ML-KEM-512 (within KEM-Auth
over PQ-Frag fixed `k`, stock `QUEUEBUF_CONF_NUM = 8`), superseding the earlier unimplemented
P-256 note.

### 4.2 Factors

| Factor | Levels |
|---|---|
| Topology | linear 1, 2, 3, 4, 5 hops; random 25-node grid (secondary) |
| MAC | CSMA (always-on), TSCH with Orchestra (EB 397, receiver-based unicast 17, common 31 slots; from Phase 4.7a with the rpl_ns rule fix of contiki-ng/contiki-ng PR #3355) |
| Link quality | Cooja UDGM-distance-loss success ratio `{1.0, 0.9, 0.8, 0.7}` |
| `Le` (fixed systems) | 512, 768, 1024 |
| Link-layer security | none, AES-CCM-8 |
| Background traffic | 0, 1 packet/min/node |
| Seeds | ≥ 20 per configuration (`--random-seed`), 95 % CI (Student t), BCa bootstrap for p95 |

### 4.3 Metrics

| Metric | Definition | Instrument |
|---|---|---|
| HSR | completed handshakes / attempted (deadline 60 s) | node logs (ScriptRunner) |
| Latency p50 / p95 | first M1 frame → ESTABLISHED at both ends | node logs, simulated time |
| Bytes and frames on air | sum over all hops including retransmissions and feedback | radio logger |
| Energy per handshake | Energest TX + LISTEN + CPU + CRYPTO (calibrated) | Energest |
| Duty cycle | radio-on fraction during and outside handshakes | Energest |
| RAM / ROM | static `.data + .bss` and `.text` (arm-none-eabi-size), peak stack (pqm4 + stack painting) | build for a Cortex-M4 target |
| Background PDR | application packets delivered during handshake storms | node logs |
| Downgrade attempts blocked | attack scenarios (offer tampering, forged reject, stale epoch) | Tamarin + simulation attacker mote |

### 4.4 Hypotheses (falsifiable)

- **H1** (b vs a): ≥ 40 % fewer bytes on air and ≥ 60 % less handshake CPU time at every level.
- **H2** (c vs b): at link success 0.8 and 5 hops, ≥ 20 percentage points higher HSR and
  ≥ 30 % lower p95 latency.
- **H3** (d vs c): ≥ 15 % lower energy per established session at equal or higher HSR,
  with `Le` never below `L_floor` in any attack scenario.

---

## 5. Toolchain (isolated, pinned)

| Component | Location | Version / commit | Verified |
|---|---|---|---|
| Contiki-NG + Cooja | `third_party/contiki-ng` | `b6492b2` (2026-12-09), Cooja submodule `fabff3e` | 2-node headless test `08-ipv6-unicast.csc` → TEST OK |
| Gradle cache | `third_party/.gradle` (`GRADLE_USER_HOME`) | wrapper Gradle 9.6.1, OpenJDK 21 | Cooja build successful |
| PQClean | `third_party/pqclean` | `0586a82` | ML-KEM-512/768/1024 + ML-DSA-44 smoke test & ML-KEM-512 NIST KAT PASS |
| Monocypher | `third_party/monocypher` | `4.0.3` (2-clause BSD / CC0-1.0) | official `make test` PASS; RFC 7748 + RFC 8032 vectors PASS |
| pqm4 (benchmark data) | `third_party/pqm4` | `3d30868` | cycle/stack tables used above |
| Tamarin Prover + Maude | `third_party/tamarin`, `third_party/maude`, wrappers in `third_party/bin` | 1.12.0 / 3.5.1 | `formal/smoke/kem_secrecy.spthy`: 2/2 lemmas verified |
| ARM GCC | system `arm-none-eabi-gcc` | — | Cortex-M4 code-size probe |
| Python | `.venv` | numpy, scipy, pandas, matplotlib, pymupdf | — |

## 6. Design Decisions (resolved in Phase 3)

| # | Question | Decision | Rationale |
|---|---|---|---|
| D1 | PQ-Frag location | UDP layer (application/transport adaptation). `sicslowpan.c` is not modified. | Keeps the Contiki-NG core pristine and reproducible; the same engine runs natively in unit tests |
| D2 | Baseline queue size | Main comparison with `QUEUEBUF_CONF_NUM = 24` and 32 fragment buffers for (a)/(b); the stock value of 8 is documented as a hard limit (Section 2.3) | Fair baseline: the comparison measures transport behaviour, not a trivially undersized queue |
| D3 | RAW datagram size | ≤ 1152 B UDP payload (Phase 4.5 correction; Phase 4: 1200 B); IPv6 buffer and link MTU stay at the 1280 B default | RPL-Lite refuses to add its extension headers beyond `UIP_LINK_MTU` (`rpl-ext-header.c:406,556`): with 1232 B payloads every full datagram was dropped at the source (observed in Cooja). 1200 B leaves only 32 B, enough for the SRH up to 4 hops; 1152 B leaves 80 B, enough up to 10 hops (SRH = 8 + (h − 1)(16 − CmprI) B) |
| D4 | `cpu_busy` gating | Crypto time is simulated at the protocol layer only: after each handshake step, the charged pqm4 cycles become an Energest `CRYPTO` interval and a protocol-level wait (64 MHz, ε = 0). Incoming blocks are still received and acknowledged by the MAC and PQ-Frag; complete messages are queued until the wait ends | Deterministic, and does not distort the MAC/TSCH slot timing of forwarding traffic; models an MCU whose radio is handled by DMA/interrupts |
| D5 | Responder load | Per-peer and total rate limiter on KA_INIT (8 peer slots, window 60 s, `rate_max` per peer from Π) before any decapsulation; a single handshake context at the responder | Bounds the decapsulation work an attacker can trigger; multi-SN contention is a Phase 4 factor |
| D6 | KEM binding in Tamarin | Idealized equational KEM, honest decapsulation by pattern matching (Section 1.6); the context `ctx` binds `H(pk_I)`, `H(pk_R)`, both identities, the suite and `D_Π` into every key derivation | Explicit binding of public keys and identities makes the protocol independent of the KEM's own binding properties (MAL-BIND-K-PK/CT) |
| D7 | Randomness | Per-node SHAKE256 DRBG seeded from `node_id` and Cooja's per-simulation RNG; static keys provisioned deterministically from `node_id` (`keypair_derand`) | Every run is bit-reproducible for a given `--random-seed` |
| D8 | Experiment timing | Handshake at `T0` = 120 s (CSMA) / 240 s (TSCH) after a reachable RPL route; absolute deadline `T0 + W − 20 s`; telemetry snapshots at `T0 − W`, `T0`, `T0 + W` | Isolates handshake cost from network formation; failures are always reported |

## 7. Phase 3 Implementation Status

Historical snapshot at the end of Phase 3 (kept unchanged as a record; later results and
test counts are in `docs/RESULTS.md`). The current unit-test suite has 4 binaries
(`make -C tests run`).

| Component | Location | Status |
|---|---|---|
| KEM-Auth + baseline SIGMA-I (ML-KEM + ML-DSA-44) state machines | `src/crypto/` | implemented; message sizes match Section 1.3 exactly |
| PQ-Frag (RAW + SELECTIVE) | `src/transport/` | implemented |
| Adaptive controller, policy, rate limiter | `src/adaptive/` | implemented |
| Native unit tests | `tests/` (`make run`) | 317 checks, all PASS (`-Wall -Wextra -Wpedantic -Werror`) |
| Contiki-NG node (4 systems × CSMA/TSCH) | `src/node/` | builds without warnings; 3-hop Cooja smoke test: handshake OK in 8/8 runs |
| Cooja tooling | `scripts/gen_csc.py`, `scripts/run_cooja.sh`, `scripts/run_phase3_smoke.sh` | linear chain, UDGM 50/100 m, configurable reception loss |
| Tamarin model | `formal/kem_auth.spthy`, `formal/kem_auth_oracle.py`, `scripts/prove_kem_auth.sh` | 19/19 lemmas verified (Section 1.6) |

**3-hop Cooja integration smoke test** (`scripts/run_phase3_smoke.sh 1`; linear chain of 4
Cooja motes, 40 m spacing, UDGM 50/100 m, no configured loss, seed 1; Ls = Le = 512 except
`full_adaptive`). Initiator (node 4) values; frames and Energest times are cumulative at
`T0 + W`, so they include RPL/TSCH background traffic. All runs: handshake OK at both ends,
`mac_tx_fail = 0`.

| System | MAC | Le | Latency I | Frames tx | Unicast MAC tx | Radio TX | CRYPTO |
|---|---|---:|---:|---:|---:|---:|---:|
| (a) `baseline_sig` | CSMA | 512 | 5208 ms | 48 | 43 | 320 ms | 97 ms |
| (b) `kem_auth_raw` | CSMA | 512 | 2847 ms | 31 | 25 | 189 ms | 28 ms |
| (c) `kem_auth_pqfrag` | CSMA | 512 | 3288 ms | 40 | 39 | 274 ms | 26 ms |
| (d) `full_adaptive` | CSMA | 1024 | 3819 ms | 49 | 45 | 328 ms | 46 ms |
| (a) `baseline_sig` | TSCH | 512 | 23894 ms | 46 | 42 | 198 ms | 97 ms |
| (b) `kem_auth_raw` | TSCH | 512 | 15224 ms | 29 | 26 | 121 ms | 26 ms |
| (c) `kem_auth_pqfrag` | TSCH | 512 | 9444 ms | 34 | 31 | 137 ms | 26 ms |
| (d) `full_adaptive` | TSCH | 1024 | 13014 ms | 40 | 37 | 169 ms | 46 ms |

Observations for Phase 4 (single seed, no loss: not a performance result):
- KEM-Auth needs 3.8× fewer initiator crypto cycles than the signature baseline at level
  512 (1.65 M vs 6.19 M; 2.5× at level 1024), visible as 26–28 ms vs 97 ms of `CRYPTO` time.
- On TSCH the PQ-Frag system completed faster than RAW 6LoWPAN (9.4 s vs 15.2 s); a likely
  cause, to be tested in Phase 4, is that short k-frame blocks pipeline through the Orchestra
  cells, whereas each RAW datagram is a 14-fragment train reassembled at every hop.
- The adaptive controller selected level 1024 (`k` = 3 on CSMA, 4 on TSCH) because the
  energy budget allows it under the default policy.
- On TSCH, node 4 attached to the TSCH/RPL network only at t ≈ 355 s, after `T0` = 240 s; Phase 4 should
  use a later `T0` for TSCH. The Energest `CPU` state is always on for Cooja native motes and
  is not a metric; the calibrated `CRYPTO` state is.

Cortex-M4 (`arm-none-eabi-gcc -Os`) `.text` of the protocol stack without PQClean: 9763 B
(handshake 2011, PQ-Frag 1728, baseline 1306, KEM-Auth 1226, controller 1082, HKDF 700,
primitives 602, cost model 336, DRBG 308, policy 304, rate limiter 160). State sizes on ARM:
handshake context 3640 B, PQ-Frag receiver 5400 B (4096 B message buffer), sender 64 B,
controller 60 B.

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
| 0 | 1 | `ver(4) \| type(4)` | version = 1; type: 1 KA_INIT, 2 KA_RESP, 3 KA_FIN, 4 KA_REJECT, 5–7 baseline SIG_* |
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

### 1.6 Formal Verification Targets (Tamarin Prover 1.12.0)

KEM model: `decaps(encaps(k, pk(sk)), sk) = k`, with fresh `k` (IND-CCA idealization;
implicit rejection modeled by the absence of any other equation). Threat rules:
`RevealLtk(X)`, `RevealEph(session)`, `RevealSessKey(session)`, and a
`PolicyEpoch` fact for downgrade.

| Lemma | Type | Statement |
|---|---|---|
| `executable` | exists-trace | An honest I and R both reach ESTABLISHED with matching keys and level |
| `secrecy` | all-traces | Session key unknown to the adversary unless the session key or `sk_e` is revealed, or `sk_I`/`sk_R` is revealed **before** acceptance |
| `pfs` | all-traces | Secrecy holds even if both `sk_I` and `sk_R` are revealed **after** acceptance |
| `auth_I_to_R` | all-traces | Injective agreement: if R accepts with I on `(id_I, id_R, TH3, K, Le, epoch)`, then I ran with R on the same values (no replay) |
| `auth_R_to_I` | all-traces | Symmetric injective agreement for I accepting R |
| `kci` | all-traces | Revealing `sk_I` does not let the adversary make I accept a forged R, and vice versa |
| `downgrade` | all-traces | If both accept with level `Le` under epoch `e`, then `Le` equals the level I selected from its unmodified `offer`, and `Le >= floor(e)` |
| `no_reject_downgrade` | all-traces | No trace in which a (forged) KA_REJECT causes I to accept a level lower than its first proposal |

The toolchain is validated by `formal/smoke/kem_secrecy.spthy` (both lemmas verified).
The full model is a Phase 3 deliverable.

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

Baseline systems (a) and (b) therefore require `QUEUEBUF_CONF_NUM ≥ 22` (the largest
single datagram, KEM-Auth-768 M1 = 1977 B, needs 21 fragments + 1 reserve; datagrams of a
split message are paced one at a time), `UIP_CONF_BUFFER_SIZE = 2047` and enlarged
reassembly buffers. The resulting RAM increase is reported as a measured cost.

### 2.4 Design: Block Transfer with Selective Recovery

The key result of 2.2 is that single-frame chunking **increases** multi-hop frame counts
(31 B headers in every frame), while plain 6LoWPAN fragmentation loses the whole datagram
on any fragment loss. PQ-Frag therefore uses a **block** as the unit of transfer and of
recovery. A block is one UDP datagram spanning `k` 802.15.4 frames (`k = 1` means a
single-frame chunk), and `k` is chosen per link (Section 3.2).

PQ-Frag header, 6 bytes, at the start of every block:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 | `type(4) \| flags(4)` | type: 1 DATA, 2 NACK, 3 ACK; flags: bit0 LAST_ROUND |
| 1 | 2 | `session_id` | copied from the handshake header |
| 3 | 1 | `msg_id(4) \| round(4)` | handshake message number, recovery round |
| 4 | 1 | `block_idx` | 0 … `block_cnt − 1` |
| 5 | 1 | `block_cnt` | ≤ 255 blocks per message |

NACK/ACK block: header (6 B) + `bitmap_len` (1 B) + bitmap (`⌈block_cnt / 8⌉` B, bit *i* = 1
→ block *i* missing). For a 37-block message the NACK costs 6 + 1 + 5 = 12 B (one frame).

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

**MAC-layer integration**

- *CSMA*: blocks are paced with inter-block gap `T_pace` so that at most `Q_max` frames are
  queued (`Q_max ≤ QUEUEBUF_CONF_NUM − 1`). PQ-Frag works with the stock queue size of 8.
- *TSCH*: during a handshake, I and R install a temporary dedicated unicast slotframe
  (Orchestra-style rule, `n_cells` cells per slotframe) and remove it after DONE/FAILED, so
  fragment trains do not contend with shared cells. `n_cells` is a tunable parameter.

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

1. **Predict** the cost of one handshake per level:
   `Ê_hs(Le, k) = E_cpu(Le) + ETX · N_frames(Le, k) · E_frame + E_feedback`,
   with `N_frames` from 2.2 and expected retransmissions `≈ N_blocks · (1/q^k − 1) · k` for
   per-frame success `q = 1/ETX`.
2. **Choose `k`** minimizing `Ê_hs`. Larger blocks save headers but lose more per loss, so
   `k` decreases as ETX grows.
3. **Choose `Le`**: the highest level `≤ L_target(Π)` such that
   `Ê_hs / T_rk ≤ β · E_rem / T_life_target` and `DC + DĈ_hs ≤ DC_max(Π)`, clamped to
   `Le ≥ L_floor(Π)`.
4. **Hysteresis**: raise immediately; lower only after `H` consecutive windows (default 3),
   at most one step per epoch, never below `L_floor`.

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

---

## 4. Experimental Matrix & Metrics

### 4.1 Systems Under Test

| ID | Authentication | Transport | Adaptation |
|---|---|---|---|
| (a) | ML-KEM + ML-DSA-44 (SIGMA-I) | Standard 6LoWPAN (enlarged buffers), whole-datagram retransmission | Fixed `Le` |
| (b) | KEM-Auth | Standard 6LoWPAN (enlarged buffers) | Fixed `Le` |
| (c) | KEM-Auth | PQ-Frag (fixed `k`) | Fixed `Le` |
| (d) | KEM-Auth | PQ-Frag (adaptive `k`) | Adaptive controller |

Reference row: classical ECDHE-P256 + ECDSA-P256 (micro-ecc, shipped with Contiki-NG) on
the same transport as (a), to quantify the migration cost.

### 4.2 Factors

| Factor | Levels |
|---|---|
| Topology | linear 1, 2, 3, 4, 5 hops; random 25-node grid (secondary) |
| MAC | CSMA (always-on), TSCH (6TiSCH minimal + Orchestra) |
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
| PQClean | `third_party/pqclean` | `0586a82` | ML-KEM-512/768/1024 + ML-DSA-44 smoke test PASS |
| pqm4 (benchmark data) | `third_party/pqm4` | `3d30868` | cycle/stack tables used above |
| Tamarin Prover + Maude | `third_party/tamarin`, `third_party/maude`, wrappers in `third_party/bin` | 1.12.0 / 3.5.1 | `formal/smoke/kem_secrecy.spthy`: 2/2 lemmas verified |
| ARM GCC | system `arm-none-eabi-gcc` | — | Cortex-M4 code-size probe |
| Python | `.venv` | numpy, scipy, pandas, matplotlib, pymupdf | — |

## 6. Open Design Questions (to resolve in Phase 3)

1. Whether the `cpu_busy` gating in Cooja should also delay the MAC (single-thread MCU without
   DMA), and its effect on TSCH slot timing.
2. Whether to implement RFC 8931-style recovery inside `sicslowpan.c` as an additional
   variant (more faithful, more invasive) or keep PQ-Frag at the UDP layer only.
3. Responder load in a CH serving many SNs simultaneously (reassembly contexts, rate limits).
4. Modeling KEM binding properties (e.g., ciphertext/public-key binding) more precisely in
   Tamarin than the idealized equational theory.

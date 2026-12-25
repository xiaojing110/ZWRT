# ZWRT v4.0 Hardware Datapath Architecture & `ZFP V4.0` Microcode Specification

[简体中文](zfp-v4-acceleration.md) | **English** · [Back to Project Root](../../README.en.md) · [Documentation](../README.en.md)

ZWRT v4.0 (`next` mainline) delivers a three-layer lockless/ordered hardware acceleration pipeline — **L1 `nf_flow_table` → L2 `fnoffload.ko` → L3 `npu.ko`** — achieving four-zone `ZFP V4.0` PPU microcode lifecycle closure and dual-SoC capability parity across **ZTE `ZX279133` (dual-core Cortex-A53)** and **`ZX279132` (quad-core Cortex-A53)**, alongside **TC flower hardware flow offload** for standalone **`ZX279131`** PP/SW ONUs.

---

## 1. Three-Layer Hardware Datapath & Core Subsystems

### 1.1 L1 `nf_flow_table`: 4-Shard Ordered Offload & Zero-Allocation Fastpath
- **Direction-Symmetric 5-Tuple Ordered Workqueues**: Replaces unordered add/del workqueues with **4-shard symmetric 5-tuple ordered queues (`nf_ft_hw_0..3`)** and an **`NF_FLOW_WANT_DEL` teardown latch**, paired with immediate `-EAGAIN` reverse-flow retry to eliminate the 1000 ms WAN→LAN first-packet offload gap and rapid port-reuse stale flows.
- **Lockless Endpoint Binding**: Performs neighbor resolution outside locks (`nf_flow_clients`) with RCU lockless binding, per-CPU `nf_flow_rule` scratch pools (zero heap churn), and zero-ABI-drift lockless SQM tags embedded inside `struct nf_conn` padding.
- **Multi-Protocol Encapsulation**: Supports stacked `802.1ad + 802.1Q` QinQ, lossless VLAN `egress-qos-map` `802.1p PCP` hardware passthrough, pure-L3 `GREv0` NAT, and pre-encapsulated `PPPoE + 4in6` GSO segmentation offload.

### 1.2 L2 `fnoffload.ko`: 10Gbps PON VLAN Translation & Table Coherency Barriers
- **10Gbps OMCI VLAN Translation Offload**: Full hardware offload for PON OMCI `VLAN Translation` and `Untagged → PUSH_ANI` (`pon_wire_vid` / `pon_host_vid` dual-domain pairing with lossless in-place SQM QoS rebinding).
- **Flow-Key Convergence & Branchless Hashing**: Normalizes dynamic `4in6 / DS-Lite` IPv6 Flow Labels by default to prevent exhausting the 16-entry `WANID` table, and uses a single-cacheline (64B) 16-entry nibble branchless CRC-32 lookup for IPv6 flow keys and `SDT14` overflow buckets.
- **Precision Neighbor & Prefix Eviction**: RCU-safe `NETEVENT_NEIGH_UPDATE` evicts stale destination MAC `FAST_IKEY` entries, ages IPv6-PD `/64` prefixes cleanly (preserving `fe80::/128`), enforces publish-before-`IKEY` memory barriers plus a `2μs` teardown drain barrier, and falls back symmetrically to software when WAN `macvlan` PPPoE exceeds the 8-slot `SPA_ONU_MAC` table.

### 1.3 L3 `npu.ko`, `16 MiB se-hash`, and Hardware Engines
- **`+32 MiB` Reclaimed System RAM (`16 MiB se-hash` Baseline)**: The falsified `32 MiB se-ddr` carveout and `/dev/zx279133-seddr` have been **completely decommissioned** across every board, freeing **`+32 MiB` usable RAM** system-wide while keeping `16 MiB se-hash` (`@ 0x90000000`) for hardware flow hashing and lockless MMIO RED/USCH queue telemetry via `/dev/zx279133-ctl` (guarded by `telem_epoch` clock-drain fences).
- **Zero-`sk_buff` XDP Direct-TUN (`kmod-npu-tun`)**: Replaces upstream `kmod-tun` with 64-frame stack-allocated `tun_xdp_xmit` batching, 8-way memoized L3/L4 same-flow coalescing, single-lock `ptr_ring` batching, hardware L4 checksum offload, and `zx279133-idm` per-NAPI lockless `rt_genid_ipv6` route micro-caching for Mihomo, Sing-box, Prism, Tailscale, and WireGuard.
- **BTTL SEC / TRNG `64B`-Safe DMA & `Half-ZC` Crypto**: Accelerates 24+ algorithms (AES-GCM/CCM/CBC/CTR, SM4/SM3, SHA1–512, etc.) with strict ARM64 `64B` cacheline alignment (preventing non-coherent `DC CIVAC` DMA corruption), in-place `Half-ZC` (`ZX_BPOOL_DST_ONLY`, single copy with zero `kmalloc`), bitmap-batched PD0 bounce reclamation, `/dev/crypto`, OpenSSL engine, kTLS, and IPsec ESP GRO offload.
- **NPU Smart SQM v5 & Zero-Polling L7 Behavior Audit**:
  - **SQM v5**: 1000-slot PPU SRAM hardware DPI, `2,028`-bucket `PLCR-4K` `O(1)` shared policers (`7-bit cap_gen`), built-in `ZOAF v2` application signatures, and standalone C11 `sqm-npu-autorate` (`experimental_sqm=0` by default for flat Q0 wire-speed passthrough; coexists conflict-free with `4in6` when enabled).
  - **L7 Behavior Audit (`zte-audit`)**: `DEFINE_STATIC_KEY_FALSE` ensures zero instructions and zero dynamic RAM when disabled; when enabled, performs first-packet TLS SNI / HTTP Host / RFC 9001 & 9369 QUIC v1/v2 Initial inspection (including post-quantum multi-packet ClientHello stitching) coordinated with NPU flow-offload admission.
- **Open-Source Wi-Fi 6 / Wi-Fi 7 & 0-CPU WOE Wireless Offload**:
  - **MT7916 Wi-Fi 6**: Unified around upstream `mac80211/mt76` (`kmod-mt7915e`) + `32 MiB` `woe_ddr_reserved` (`@ 0x93000000`) + `zfp-woe-mtk` / `zfp-l2b-wifi` / `zfp-wmm` + read-only `zte-wlan-caldata` factory calibration extractor (out-of-tree closed-source `mtwifi` is completely retired).
  - **Wi-Fi 7 Multi-Chip Matrix**: Supports `SR7420` dual `QCN6224` (`ath12k` single-MAC WSI MLO + primary-card `zfp-woe-qca`), `G7715V5` `QCN9224` (`ath12k` + `zfp-woe-qca` SER online self-healing state machine; AP bring-up WIP), and `G100S/G100P-17N3` `MT7993` (`kmod-mt7996e`).
- **Native 10G PON, Dual-BoB & `ZX279201 + UX3326` FTTR Downlink Stack**: Declarative PON SerDes HAL (`zx279133-pon-serdes.c`) for XG-PON / GPON / 10G-EPON, automatic multi-BOSA and dual-BoB (`GN28L95 + GN25L95`) calibration (`zte-pon-calibrate`), STP-guarded `zfp-l2b` hardware L2 optical bridging, `ZX279201` companion `UNI57` 2.5G offload (`zfp-x2g5`), and native 64-bit `UNI56 + UX3326/S/C` FTTR downlink mini-OLT (`zte-fttrd` + `zfp-fttr`).
- **`ZX279131` Standalone Non-NPU Target (`target/linux/zx279131`)**: Dedicated direct-PP/SW target (e.g., `Ruijie T60G`) featuring native `kmod-zx279131-pon` and Ethernet **TC flower hardware flow offload**.

---

## 2. `ZFP V4.0` Four-Zone PPU Instruction SRAM Map (Synced with `zx279133.h`)

`ZFP V4.0` partitions the NPU PPU instruction SRAM (`12,288` slots on `ZX279133` / `16,384` slots on `ZX279132`) into the OEM baseline zone (`Zone B: PC 0..5271`), the `< 8192` Golden Core Zone, and three `>= 8192` Extension Zones:

| Zone | Total PC Range (Slots) | Currently Allocated | Open Allocation Pool | Allocation Rules |
| :--- | :--- | :--- | :--- | :--- |
| **Zone B** | `0 .. 5271` (5,272) | Stock OEM baseline | None (atomic anchor hooks only) | Never bulk-overwrite; anchor hooks require `-ESTALE` verification |
| **Zone G** | `5272 .. 8191` (2,920) | `5272 .. 5747` (476) | **`5748 .. 8191` (2,444 Frozen)** | **Strictly Frozen**: `<= 16`-slot direct `13-bit CBR/BREG` target stubs only |
| **Zone E1** | `8192 .. 10799` (2,608) | `8192 .. 8955` (133)<br>`8956 .. 9323` (132-only)<br>`9324 .. 9355` (32, `ZX279133` DDR4 chain)<br>`9356 .. 9367` (12, `zfp-ack-boost`) | **`9368 .. 10799` (1,432 Open)** | General `>= 8192` zero-self-CBR forwarding pool (clear of 132 trampolines) |
| **Zone E2A** | `10800 .. 11799` (1,000) | `10800 .. 11371`, `11384 .. 11427` (616); `11428 .. 11447` (20) reserved for the FTTR lane (see `zx279133.h`, `ZFP_FTTR_OLT_LANE_END` assert bound); `11372 .. 11383` (12) unused gap below it | **`11448 .. 11799` (352 Open)** | SQM / Wi-Fi WOE / Companion 2.5G / FTTR / Tunnel extension pool |
| **Zone E2B** | `11800 .. 12207` (408) | `11800 .. 11879` (80) | **`11880 .. 12207` (328 Open)** | Proxy / TUN / Fragmentation pool (`12208+` / `16304+` OEM tail no-go zone) |

### Exact `zfp-*` Hardware Accelerator Directory

| ZFP Module | Zone & Exact PC Range | Core Responsibility | Gating & Dual-SoC Policy |
| :--- | :--- | :--- | :--- |
| **`zfp-esp`** | Zone G (`5272..5303`, 32) | Dual-stack IPsec ESP symmetric RSS bounce & GRO offload; primes outer L3 offset for `zfp-tnl-rss` | Enabled by default on `ZX279133` & `ZX279132` |
| **`zfp-pppoe`** / **`zfp-onu`** | Zone G (`5304..5315`) + Zone E1 (`8908..8943`) | Hardware PPPoE & direct-ONU optical encap/decap, OMCI VLAN translation & 8-slot `SPA_ONU_MAC` admission | On-demand across all / direct-ONU boards |
| **`zfp-x2g5`** | Zone G (`5324..5355`) + Zone E2A (`11124..11135`, `11164..11179`) | `ZX279201` companion 10GBASE-R `UNI57` 2.5G port hardware offload (`RXHASH` preserved + SSCH Port 4 shaping) | Active on `ZX279201` boards only; `IDLE` otherwise |
| **`zfp-l2b`** / **`zfp-l2b-epon`** / **`zfp-l2b-wifi`** | Zone G (`5356..5639`) + Zone E2A (`11100..11123`) | Pure L2 optical bridge, LAN↔LAN, untagged EPON bridge & wired↔wireless L2 unicast fastpath (STP-guarded) | Loaded dynamically in bridge mode; scrubbed to `IDLE` in pure L3 |
| **`zfp-woe-mtk`** / **`zfp-woe-qca`** | Zone G (`5640..5715`) + Zone E2A (`10876..11099`) | Mutually exclusive 0-CPU WOE overlay: MT7916 (`mt76` 16B desc) vs. QCN9224/6224 (`ath12k` 32B desc) vs. MT7993 (`mt76` connac3 RXD, Variant C `d16c_*`: RX at `5704..5705` + `10924..11005`, TX of the MT7916 variant with a NOP at `10897`; written when WOE goes on; when it goes off, the RX slots return to `IDLE` and `10897` gets the MT7916 word back) | Mutually exclusive per Wi-Fi chip; 0-slot `IDLE` on `0-WOE` boards |
| **`zfp-tnl`** | Zone G (`5716..5723`) + Zone E2A (`11196..11199`) | Single/dual-pass `4in6`, `PPPoE+4in6` & `NAT66` inline ZCAM hardware encapsulation | Enabled by default on `ZX279133` & `ZX279132` |
| **`zfp-tnl-rss`** | Zone G (`5724..5747`) + Zone E2A (`11200..11315`) | Inner 5-tuple symmetric RSS steering for encapsulated tunnels (4in6 / 6in4 / GREv4/v6) | Enabled by default on `ZX279133` & `ZX279132` |
| **`zfp-rss`** | Zone E1 (`8192..8907`, 716) | Hardware RX flow-hash steering (`RSS0/1/2`) with anti-symmetric queue isolation & `zfp-tun` queue coordination | Enabled by default on `ZX279133` & `ZX279132` |
| **`zfp-omci`** | Zone E1 (`8944..8955`, 12) | Native PON OMCI management channel IDM hardware TX/RX acceleration | PON boards only; 0-slot `IDLE` on pure Ethernet routers |
| **`zx279132-tramp`** | Zone E1 (`8956..9323`, 368) | `ZX279132`-specific: 57 `0x533` SE indirect lookup trampolines (`8956..9211`), `SDT26` hit tail (`9212..9231`) & cold-boot SPR zeroing prologue (`9232..9323`) | Loaded on `ZX279132` only; `IDLE` on `ZX279133` |
| **`zfp-sqm`** | Zone E2A (`10800..10807`, 8) | NPU Smart SQM v5 queue dispatch & extended `PLCR-4K` policer hook (lossless hot-toggle at `PC 2334`) | Lossless runtime dynamic enable/disable |
| **`zfp-sqm-pipe`** | Zone E2A (`11328..11371`, 44), entered from `zfp-sqm` `10807` | SQM v6.1 leaf policer → WAN downstream parent pipe (`PLCR 4095`) → yellow to ECN CE marking | Loaded and scrubbed with `zfp-sqm` |
| **`zfp-ack-boost`** | Zone E1 (`9356..9367`, 12) + hook at `346` (single port) or `8916` (multi-port) | Upstream pure TCP ACK promotion to Q2 while SQM is on | Loaded and scrubbed with `zfp-sqm` |
| **`zfp-acl`** | Zone E2A (`10808..10823`, 16) | Per-client source-MAC hardware rate limiting & ACL gate (`O(1)` MAC hash in `zx279133-host`) | Coordinated with `zte-client-limits` |
| **`zfp-wifi`** / **`zfp-wmm`** | Zone E2A (`10824..10875`, 52) | Wireless fastpath, `wifi_wcid_valid` bitmap, per-VAP isolation & VLAN PCP / DSCP→WMM priority restoration | `zfp-wifi` resident; `zfp-wmm` gated by hardware WOE |
| **`zfp-l2b-ut-ovf`** | Zone E2A (`11576..11579`) | Seventh untagged LAN ingress port of `zfp-l2b` | Written only when seven ports are needed; `IDLE` otherwise |
| **`zfp-usb`** | Zone E2A (`11136..11163`, 28) | USB NIC / peripheral NPU hardware loopback fastpath (dedicated vport 47 / SSCH Port 0) | Dynamically gated by active DT `xHCI` nodes |
| **`zfp-mesh`** / **`zfp-fttr`** | Zone E2A (`11180..11195`, `11316..11327`) | FTTR `UNI56` TX/RX fastpath (`zfp-fttr`, 12 slots) & 802.11s / 4-addr WDS Mesh backhaul fastpath | On-demand for companion FTTR & Mesh topologies |
| **`zfp-fttr-l2hp`** / **`zfp-fttr-hp`** / **`zfp-fttr-hp-miss`** | Zone E2A (`11384..11391`, `11392..11403`, `11404..11411`, 28) + hooks at `zfp-fttr` `11321`/`11322` and `zfp-l2b` `5457`/`5598` | Slave-to-slave (UNI56 → UNI56) L2 forwarding with split horizon while upstream is in hardware | Loaded and scrubbed with `fttr_up_hw` |
| **`zfp-fttr-gem-tail`** / **`zfp-fttr-roam`** | Zone E2A (`11412..11419`, `11420..11427`, 16) + hooks at active RX hash tail & `zfp-x2g5-in` `11131` | Preserves FTTR ingress GEM to CPU and detects client roaming across slave ONUs | Loaded and scrubbed with `fttr_up_hw` |
| **`zfp-fttr-mcgem`** | Zone E2A (`11672..11679`, 8) + hook at `zfp-fttr` `11325` | Stamps FTTR hardware multicast copies with `fttr_mc_gem` (`0x0ffd`) while keeping broadcast on `0x0ffe` | Loaded and scrubbed with `fttr_mc_gem` |
| **`zfp-tun`** | Zone E2B (`11800..11855`, 56) | Dual-stack Fake-IP Bit-Trie hardware steering hook paired with `kmod-npu-tun` XDP direct-TUN | Dynamic on `ZX279133` (scrubs to `IDLE` when off); **intentionally omitted on `ZX279132`** |
| **`zfp-frag`** | Zone E2B (`11856..11867`, 12) | Unfragmented L3 stamp & hardware MTU check coordination | Enabled by default on `ZX279133` & `ZX279132` |
| **`zfp-tun-class`** | Zone E2B (`11868..11879`, 12) | Optional all-port TCP TUN bypass hardware pre-classifier (`META3 BIT(27)`) | Off by default; follows `zfp-tun` when `tun_classify=1` |

---

## 3. Mandatory `Register → Arm → Scrub` Microcode Lifecycle

Every PPU microcode addition, resize, or hot-switch **must complete all three lifecycle stages** (see [`../development/new-device-and-pr-guide.en.md`](../development/new-device-and-pr-guide.en.md)):

1. **Register (Ledger Allocation & Zone Gate)**: Claim slots from the open pools above (`Zone E1 9368..10799` / `Zone E2A 11448..11799` / `Zone E2B 11880..12207`) before coding. Never hardcode unregistered `PC` addresses or place non-`13-bit CBR` targets into the frozen `Zone G 5748..8191` pool.
2. **Arm (Static Asserts & Body-Before-Hook)**: Declare 4-word-aligned `ZFP_<MOD>_PC` / `ZFP_<MOD>_WORDS` macros with overlap/bounds `static_assert`s in `zx279133.h` / `zx279133-np.c`. At runtime under `np_ind_lock` and `PPU_CORE_AGCLK`, **write and `BIT(12)`-read-verify the high-address trampoline body first → verify the stock OEM anchor instruction (`-ESTALE` on mismatch) → atomically patch the low-address hook last**.
3. **Scrub (Reverse Unhook, Drain & `100% IDLE` Wipe)**: Whenever hardware is absent or a feature is disabled at runtime, **atomically restore the stock OEM hook instruction first → `usleep_range(10, 20)` to drain in-flight micro-threads → scrub 100% of owned slots back to deterministic `IDLE` (`0x0018000000000040ULL`)**, verified via `zwrt-ppu-selftest --all` (`FAIL=0`).

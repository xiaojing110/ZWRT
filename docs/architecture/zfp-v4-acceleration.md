# ZWRT v4.0 硬件转发架构与 `ZFP V4.0` 四分区微码规范

**简体中文** | [English](zfp-v4-acceleration.en.md) · [返回项目首页](../../README.md) · [文档目录](../README.md)

ZWRT v4.0（`next` 主线）围绕 **L1 `nf_flow_table` → L2 `fnoffload.ko` → L3 `npu.ko`** 三层无锁/保序硬件加速管线，在 **`ZX279133`（双核 Cortex-A53）** 与 **`ZX279132`（四核 Cortex-A53）** 双 SoC 上实现了四分区 `ZFP V4.0` 基本块微码闭环与能力平权，并同步支持 **`ZX279131`** 独立 PP/SW 以太网的 **TC flower 硬件流表卸载**。

---

## 一、三层无锁硬件转发与全栈加速子系统

### 1. L1 `nf_flow_table`：四分片保序卸载与零分配无锁快径
- **对称五元组保序工作队列**：将无序建拆流队列升级为 **4 分片方向对称五元组保序队列（`nf_ft_hw_0..3`）** + **`NF_FLOW_WANT_DEL` 拆流锁存状态机**，配合同轮反向流 `-EAGAIN` 即时二次提交，消除 WAN→LAN 首包 `1000ms` 卸载空窗与端口快速复用下的陈旧流残留。
- **无锁终端绑定与零堆抖动**：引入 `nf_flow_clients` 锁外邻居解析与 RCU 无锁终端绑定、Per-CPU `nf_flow_rule` 暂存池，以及内联 `struct nf_conn` 填充区的零 ABI 漂移无锁 SQM 标签。
- **多协议栈封装透传**：支持 `802.1ad + 802.1Q` 双层 QinQ、VLAN `egress-qos-map` `802.1p PCP` 软硬件无损透传、`GREv0` 纯 L3 NAT，以及 `PPPoE + 4in6` 叠加隧道预封装 GSO 分片卸载。

### 2. L2 `fnoffload.ko`：10Gbps PON VLAN 翻译卸载与硬件表一致性屏障
- **万兆光口 OMCI VLAN 硬件翻译**：支持 10Gbps PON OMCI `VLAN Translation` 与 `Untagged → PUSH_ANI` 全硬件卸载（`pon_wire_vid` / `pon_host_vid` 双域配对并支持无损原地 SQM QoS 重绑）。
- **流键收敛与高速哈希**：默认归一化 `4in6 / DS-Lite` 动态 IPv6 Flow Label（防 `16` 槽 `WANID` 耗尽）；采用 `64B` 单缓存行 16 项半字节无分支 CRC-32 查表加速 IPv6 流键与 `SDT14` 溢出桶哈希。
- **邻居与前缀精确驱逐**：基于 RCU 安全 `NETEVENT_NEIGH_UPDATE` 实现陈旧 `FAST_IKEY` 目的 MAC 精准淘汰、IPv6-PD `/64` 前缀级老化清理（保留 `fe80::/128`）、硬件表先发布后挂 `IKEY` + 拆流 `2μs` 排空屏障，以及超 `8` 槽 `SPA_ONU_MAC` 的 WAN `macvlan` PPPoE 双栈对称软件回退。

### 3. L3 `npu.ko`、`16 MiB se-hash` 与外围硬件引擎
- **`+32 MiB` 系统内存释放与 `16 MiB se-hash` 基线**：全系已彻底退役早期证伪的 `32 MiB se-ddr` 预留与 `/dev/zx279133-seddr` 节点，为每台设备释放 **`+32 MiB` 可用内存**；保留 `16 MiB se-hash`（`@ 0x90000000`）承载 NPU 硬件流表，队列深度与整形遥测统一走 `/dev/zx279133-ctl` 无锁 MMIO 采样（带 `telem_epoch` 时钟排空栅栏）。
- **TUN 零 `sk_buff` XDP 直通（`kmod-npu-tun`）**：替代标准 `kmod-tun`，`tun_xdp_xmit` 提供栈上零分配 64 帧批灌、8 路 L3/L4 流哈希记忆化同流归并、`ptr_ring` 单锁合并与硬件 L4 校验和卸载，配合 `zx279133-idm` Per-NAPI 无锁 `rt_genid_ipv6` 路由微缓存，直驱 Mihomo / Sing-box / Prism / Tailscale / WireGuard 等生态。
- **BTTL SEC / TRNG `64B` 安全 DMA 与 `Half-ZC` 硬件加解密**：覆盖 AES-GCM / CCM / CBC / CTR、SM4 / SM3、SHA1–512 等 24+ 算法，所有写内存零拷贝入口强制 ARM64 `64B` Cacheline 双端对齐（杜绝非一致 DMA `DC CIVAC` 越界踩踏），提供非对齐原地加解密 `Half-ZC`（`ZX_BPOOL_DST_ONLY`，零 `kmalloc` 单拷贝）与 PD0 位图批门铃回收，联动 `/dev/crypto`、OpenSSL 引擎、kTLS 与 IPsec ESP GRO 卸载。
- **NPU Smart SQM v5 与零轮询 L7 行为审计**：
  - **SQM v5**：1000 槽 PPU 纯 SRAM 硬件 DPI、`2,028` 桶 `PLCR-4K` `O(1)` 共享限速桶（`7-bit cap_gen`）、内置 `ZOAF v2` 应用特征库与 C11 独立守护 `sqm-npu-autorate`（默认 `experimental_sqm=0` 保持 Q0 线速透传，开启时与 `4in6` 硬件隧道零冲突共存）；
  - **L7 行为审计（`zte-audit`）**：基于 `DEFINE_STATIC_KEY_FALSE` 默认零指令/零内存开销，启用后支持首包 SNI/HTTP Host 提取（含后量子分片 ClientHello 拼接与 RFC 9001/9369 QUIC v1/v2 Initial 解密）并与 NPU 流表卸载准入协同。
- **开源 Wi-Fi 6 / Wi-Fi 7 与 0-CPU WOE 无线卸载**：
  - **MT7916 Wi-Fi 6**：全线采用上游 `mac80211/mt76`（`kmod-mt7915e`）+ `32 MiB` `woe_ddr_reserved`（`@ 0x93000000`）+ `zfp-woe-mtk` / `zfp-l2b-wifi` / `zfp-wmm` 硬件快转 + 只读 `zte-wlan-caldata` 自动校准提取（彻底退役树外闭源 `mtwifi`）；
  - **Wi-Fi 7 多芯片适配**：支持 `SR7420` 双 `QCN6224`（`ath12k` 单 MAC WSI MLO + 主卡 `zfp-woe-qca`）、`G7715V5` `QCN9224`（`ath12k` + `zfp-woe-qca` SER 在线排空自愈状态机，AP 待修）及 `G100S/G100P-17N3` `MT7993`（`kmod-mt7996e`）。
- **原生 10G PON、双 BoB 与 `ZX279201 + UX3326` FTTR 下行栈**：支持 XG-PON / GPON / 10G-EPON 声明式 SerDes HAL（`zx279133-pon-serdes.c`）、多 BOSA 及双 BoB（如 `GN28L95 + GN25L95`）自动校准（`zte-pon-calibrate`）、STP 防环守卫 `zfp-l2b` 纯二层光桥，以及 `ZX279201` 伴随桥 `UNI57` 2.5G 口卸载（`zfp-x2g5`）与 `UNI56` + `UX3326/S/C` 原生 64-bit FTTR mini-OLT 守护进程（`zte-fttrd` + `zfp-fttr`）。
- **`ZX279131` 独立无 NPU 架构（`target/linux/zx279131`）**：面向独立 PP/SW 数据面光猫（如 `Ruijie T60G`），提供原生 `kmod-zx279131-pon` 光口驱动与以太网 **TC flower 硬件流卸载**。

---

## 二、`ZFP V4.0` 四分区 PPU 指令 SRAM 布局（源码对齐 `zx279133.h`）

`ZFP V4.0` 将 NPU PPU 指令 SRAM（`ZX279133` 共 `12,288` 槽 / `ZX279132` 共 `16,384` 槽）划分为原厂基线区（`Zone B: PC 0..5271`）、`< 8192` 黄金核心区与三大 `>= 8192` 开放扩展区，实现双 SoC 核心微码平权与失活模块 `100% IDLE` 擦除闭环：

| 分区名称 | 总 PC 范围（总槽数） | 当前已分配范围 | 开放申请空闲池 | 分区准入约束 |
| :--- | :--- | :--- | :--- | :--- |
| **Zone B** | `0 .. 5271`（5,272 槽） | 原厂基线固件区 | 无（仅限注册锚点原子 Hook） | 严禁整块覆盖，修改锚点必先 `-ESTALE` 原值比对 |
| **Zone G** | `5272 .. 8191`（2,920 槽） | `5272 .. 5747`（476 槽） | **`5748 .. 8191`（2,444 槽冻结）** | **最高级别冻结**：仅批 `<= 16` 槽 `13-bit CBR/BREG` 直接目标桩 |
| **Zone E1** | `8192 .. 10799`（2,608 槽） | `8192 .. 8955`（133）<br>`8956 .. 9323`（132 专用）<br>`9324 .. 9355`（32 槽，`ZX279133` DDR4 chain）<br>`9356 .. 9367`（12 槽，`zfp-ack-boost`） | **`9368 .. 10799`（1,432 槽开放）** | 通用 `>= 8192` 零自向 `CBR` 协议转发主扩展池（避开 132 跳板区） |
| **Zone E2A** | `10800 .. 11799`（1,000 槽） | `10800 .. 11371`、`11384 .. 11427`（616 槽）；`11428 .. 11447`（20 槽）预留给 FTTR 通道（见 `zx279133.h`，`ZFP_FTTR_OLT_LANE_END` 断言上界）；其下方 `11372 .. 11383`（12 槽）为未用空隙 | **`11448 .. 11799`（352 槽开放）** | 流控 / 无线 WOE / 伴随桥 / FTTR / 隧道扩展池 |
| **Zone E2B** | `11800 .. 12207`（408 槽） | `11800 .. 11879`（80 槽） | **`11880 .. 12207`（328 槽开放）** | 代理 / TUN / 分片扩展池（`12208+` / `16304+` 为原厂尾表禁区） |

### 各 `zfp-*` 硬件加速模块精确映射表

| ZFP 模块 | 所在分区与精确 PC 范围 | 核心职责 | 加载与双 SoC 门控策略 |
| :--- | :--- | :--- | :--- |
| **`zfp-esp`** | Zone G (`5272..5303`, 32 槽) | IPsec ESP 双栈对称 RSS 反弹与 GRO 卸载，为下游 `zfp-tnl-rss` 预装外层协议偏移 | `ZX279133` / `ZX279132` 默认启用 |
| **`zfp-pppoe`** / **`zfp-onu`** | Zone G (`5304..5315`) + Zone E1 (`8908..8943`) | PPPoE 与直连 ONU 光口硬件封解包、OMCI VLAN 翻译卸载及 `8` 槽 `SPA_ONU_MAC` 协同 | 全机型 / 直连光猫按需启用 |
| **`zfp-x2g5`** | Zone G (`5324..5355`) + Zone E2A (`11124..11135`, `11164..11179`) | `ZX279201` 伴随桥 10GBASE-R `UNI57` 2.5G 网口硬件卸载（保留 `RXHASH` + SSCH Port 4 整形） | 仅 `ZX279201` 伴随桥机型启用；其余 `IDLE` |
| **`zfp-l2b`** / **`zfp-l2b-epon`** / **`zfp-l2b-wifi`** | Zone G (`5356..5639`) + Zone E2A (`11100..11123`) | 纯二层透明光桥、LAN↔LAN、无标签 EPON 桥及有线↔无线二层单播硬件快转（含 STP 转发态防环守卫） | 按桥接拓扑动态加载；纯 L3 模式自动擦回 `IDLE` |
| **`zfp-woe-mtk`** / **`zfp-woe-qca`** | Zone G (`5640..5715`) + Zone E2A (`10876..11099`) | 0-CPU WOE 无线硬件卸载互斥覆盖区：MT7916（`mt76` 16B 描述符）、QCN9224/6224（`ath12k` 32B 描述符）与 MT7993（`mt76` connac3 RXD，Variant C `d16c_*`：RX 位于 `5704..5705` + `10924..11005`，TX 沿用 MT7916 版本并将 `10897` 置为 NOP；WOE 开启时写入，关闭时 RX 槽恢复为 `IDLE`，`10897` 恢复为 MT7916 版本的指令） | 按无线芯片互斥加载；`0-WOE` 无无线机型 0 槽 `IDLE` |
| **`zfp-tnl`** | Zone G (`5716..5723`) + Zone E2A (`11196..11199`) | 单/双通 `4in6`、`PPPoE+4in6` 与 `NAT66` 的 ZCAM 硬件内联封装 | `ZX279133` / `ZX279132` 默认启用 |
| **`zfp-tnl-rss`** | Zone G (`5724..5747`) + Zone E2A (`11200..11315`) | 隧道封装流量（4in6 / 6in4 / GREv4/v6 等）内层五元组对称 RSS 分发 | `ZX279133` / `ZX279132` 默认启用 |
| **`zfp-rss`** | Zone E1 (`8192..8907`, 716 槽) | 硬件接收流哈希分发（`RSS0/1/2`），多核反对称队列隔离并与 `zfp-tun` 分流队列协同 | `ZX279133` / `ZX279132` 默认启用 |
| **`zfp-omci`** | Zone E1 (`8944..8955`, 12 槽) | 原生光猫 OMCI 管理通道 IDM 硬件收发加速 | 仅 PON 机型启用；纯以太路由 0 槽 `IDLE` |
| **`zx279132-tramp`** | Zone E1 (`8956..9323`, 368 槽) | `ZX279132` 专用：57 处 `0x533` SE 间接查表零 RAW 冒险跳板（`8956..9211`）、`SDT26` 命中尾块（`9212..9231`）与冷启 SPR 清零序言（`9232..9323`） | 仅 `ZX279132` 装载；`ZX279133` 保持 `IDLE` |
| **`zfp-sqm`** | Zone E2A (`10800..10807`, 8 槽) | NPU Smart SQM v5 队列调度与扩展 `PLCR-4K` 限速钩子（`PC 2334` 原子热切换） | 支持运行期无损动态启停 |
| **`zfp-sqm-pipe`** | Zone E2A (`11328..11371`, 44 槽)，由 `zfp-sqm` `10807` 跳入 | SQM v6.1 叶子限速 → WAN 下行父管道（`PLCR 4095`）→ 黄包 ECN CE 标记 | 随 `zfp-sqm` 动态装卸与擦除 |
| **`zfp-ack-boost`** | Zone E1 (`9356..9367`, 12 槽) + 钩子 `346`（单口）/`8916`（多口） | SQM 开启时上行纯 TCP ACK 提权至 Q2 | 随 `zfp-sqm` 动态装卸与擦除 |
| **`zfp-acl`** | Zone E2A (`10808..10823`, 16 槽) | 本地转发源 MAC 硬件限速与 ACL 门控（联动 `zx279133-host` `O(1)` MAC 哈希） | 随 `zte-client-limits` / NPU 策略联动 |
| **`zfp-wifi`** / **`zfp-wmm`** | Zone E2A (`10824..10875`, 52 槽) | 无线快转、`wifi_wcid_valid` 位图、每 VAP 隔离及 VLAN PCP / DSCP→WMM 优先级恢复 | `zfp-wifi` 常驻；`zfp-wmm` 随硬件 WOE 启用 |
| **`zfp-l2b-ut-ovf`** | Zone E2A (`11576..11579`) | `zfp-l2b` 的第 7 个无标签 LAN 入端口 | 需要 7 个端口时才写入，否则为 `IDLE` |
| **`zfp-usb`** | Zone E2A (`11136..11163`, 28 槽) | USB 网卡 / 外设 NPU 硬件回环快转（独立 vport 47 / SSCH Port 0） | 按设备树活跃 xHCI 节点动态门控加载 |
| **`zfp-mesh`** / **`zfp-fttr`** | Zone E2A (`11180..11195`, `11316..11327`) | FTTR `UNI56` 上下行快转（`zfp-fttr` 12 槽）与 802.11s / 4-addr WDS Mesh 回程快转 | 伴随桥 FTTR / Mesh 场景按需启用 |
| **`zfp-fttr-l2hp`** / **`zfp-fttr-hp`** / **`zfp-fttr-hp-miss`** | Zone E2A (`11384..11391`, `11392..11403`, `11404..11411`, 28 槽) + `zfp-fttr` `11321`/`11322` 与 `zfp-l2b` `5457`/`5598` 钩子 | 上行硬件转发期间带水平分割的从猫互访（UNI56 → UNI56）二层硬件转发 | 随 `fttr_up_hw` 动态装卸与擦除 |
| **`zfp-fttr-gem-tail`** / **`zfp-fttr-roam`** | Zone E2A (`11412..11419`, `11420..11427`, 16 槽) + 活跃 RX Hash 尾块与 `zfp-x2g5-in` `11131` 钩子 | 保留 FTTR 入向 GEM 透传至 CPU 并检测客户端跨从猫漫游 | 随 `fttr_up_hw` 动态装卸与擦除 |
| **`zfp-fttr-mcgem`** | Zone E2A (`11672..11679`, 8 槽) + `zfp-fttr` `11325` 钩子 | 为发往 UNI 56 的硬件组播副本打上 `fttr_mc_gem`（`0x0ffd`），广播仍走 `0x0ffe` | 随 `fttr_mc_gem` 动态装卸与擦除 |
| **`zfp-tun`** | Zone E2B (`11800..11855`, 56 槽) | 双栈 Fake-IP Bit-Trie 硬件分流钩子，联动 `kmod-npu-tun` XDP 直通 | `ZX279133` 动态启停（停用刷回 `IDLE`）；**`ZX279132` 按设计省略硬件位树** |
| **`zfp-frag`** | Zone E2B (`11856..11867`, 12 槽) | 非分片 L3 标记与硬件 MTU 检查协同 | `ZX279133` / `ZX279132` 默认启用 |
| **`zfp-tun-class`** | Zone E2B (`11868..11879`, 12 槽) | 可选全端口 TCP TUN 旁路硬件预分类（`META3 BIT(27)`） | 默认关闭；`tun_classify=1` 时随 `zfp-tun` 启停 |

---

## 三、`ZFP` 指令槽「登记 · 注册 · 销毁」三步闭环铁律

凡在开发中新增、扩容或热切换 PPU 微码，**每次必须完整闭环以下三步**（详见 [`../development/new-device-and-pr-guide.md`](../development/new-device-and-pr-guide.md)）：

1. **登记（前置台账与分区准入）**：编码前核对上表开放池（`Zone E1 9368..10799` / `Zone E2A 11448..11799` / `Zone E2B 11880..12207`），严禁无账硬编码 `PC` 或将非 `13-bit CBR` 直跳块塞入 `Zone G 5748..8191` 黄金冻结池。
2. **注册（编译期断言与先体后钩）**：在 `zx279133.h` / `zx279133-np.c` 定义 `4` 指令对齐的 `ZFP_<MOD>_PC` / `ZFP_<MOD>_WORDS` 与防越界 `static_assert`；运行期在 `np_ind_lock` 与 `PPU_CORE_AGCLK` 保护下 **先写高地址跳板体并 `BIT(12)` 读回校验 → 再经 `-ESTALE` 原厂锚点比对后原子改写低地址 Hook**。
3. **销毁（逆序摘钩排空与 `100% IDLE` 擦除）**：硬件缺失或功能停用时，必须 **先还原低地址 Hook 为原厂指令 → `usleep_range(10, 20)` 排空在途微线程 → 将全部所属指令槽 100% 刷回 `IDLE`（`0x0018000000000040ULL`）**，并通过离线全排列校验器与实机 `zwrt-ppu-selftest --all`（`FAIL=0`）验收。

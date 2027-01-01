# ZTE ZXHN F7015TV3 免 TTL 刷入自编译官方 ZWRT 实录

> 脱敏技术复盘 · 可用于公开分享
>
> 本文记录一台 **ZTE ZXHN F7015TV3（ZX279133，10G-EPON 光猫）** 在**不拆机、不接 TTL 串口**的前提下，从出厂系统刷入**本地自编译的 ZWRT（ImmortalWrt 25.12 / Linux 7.3.10）**，并完成 PON 注册与光口桥接的完整过程。
> 所有涉及个人与线路的敏感信息（LOID、宽带账号、SN/MAC、密码、密钥、内网地址、文件路径等）均已用 `<...>` 占位或删除；文中保留的技术参数均可在同型号设备上复现。

---

## 0. 一句话结论

**能在完全不拆机的情况下刷入 ZWRT 并固化到 flash**，关键是把三步打通：

1. **解除只读保护写入 U-Boot env** —— 用 `factorymode=2` + `/userconfig/nanddebug` 两个开关；
2. **重启引导内存版** —— 系统自带 `reboot` 被只读路径检查拦截，改用内核 sysrq（`echo b > /proc/sysrq-trigger`），由 env 里的 `bootcmd` 经 TFTP 拉起 `test.itb`；
3. **sysupgrade 固化** —— 用 scp 推送 `sysupgrade.bin` 后 `sysupgrade -n`，此后从 flash 直接启动，**彻底脱离 TFTP**。

刷后光猫自动从 `parameter tags` 读出 LOID 完成 PON 注册；因运营商宽带业务为 **untagged（VLAN 0）**，最终用标准 UCI 建立 `pon + lan1 + lan2` 的 untagged 软件桥，实现下游路由器 PPPoE 拨号。

---

## 1. 设备与适用范围

| 项目 | 值 |
| :--- | :--- |
| 型号 | ZTE ZXHN F7015TV3（vid=1） |
| SoC | ZX279133（双核 A53，带 NPU/PPU 硬件卸载） |
| 内存 / 闪存 | 512 MiB DDR / 256 MiB SPI-NAND |
| 光模块 / 网口 | GN28L97 XG-PON BOSA；1×2.5GbE (RTL8221B) + 3×1GbE + 1×POTS；无 USB / 无 Wi-Fi |
| 目标固件 | 官方 ZWRT `master` 分支，profile `zte_f7015tv3`，`ZWRT 25.12-SNAPSHOT`，Linux 7.3.10 |
| 登录入口 | telnet / SSH `root`，出厂默认凭据（本文脱敏） |

**适用前提**：出厂系统可 telnet/SSH 登录；有一台同网段主机可提供 TFTP 服务；**已完整备份整片 flash**（这是免 TTL 唯一的回退保障，见 §3.1）。

**免责声明**：刷机有变砖风险，尤其 mtd1 的 env 区一旦写坏且无 TTL，将无法通过串口挽救。请务必先做整片备份并校验 MD5，逐条核对后再执行写操作。本文为个人实践记录，不构成对任何设备的担保。

---

## 2. 技术背景：为什么能免 TTL

### 2.1 分区布局（最终 ZWRT 布局，源自官方 DTS `zx279133-zte-f7015tv3.dts`）

| 偏移 | 大小 | 分区 | 属性 |
| :--- | :--- | :--- | :--- |
| `0x0000000` | 3 MiB | `u-boot` | 只读；env 位于其内部 `0x280000` |
| `0x300000` | 2 MiB | `others` | 只读 |
| `0x500000` | 4 MiB | `parameter tags` | **只读，必须完整保留**（含光校准主副本、LOID/TagParam） |
| `0x900000` | 16 MiB | `kernel` | 可写，ZWRT FIT 内核镜像 |
| `0x1900000` | 230 MiB | `ubi` | 可写，rootfs/overlay（末尾预留 1 MiB） |

关键点：`parameter tags` 是本机型光口能正常注册的命脉（内含光模块校准数据与 `paramtag`），DTS 明确要求完整保留；而 `kernel@0x900000` + `ubi@0x1900000` 会覆盖原有的 `wlan` / `usercfg` 槽位，因此**原有用户配置与校准备份副本会丢失，回退必须依赖整片备份**。本机型无 Wi-Fi，覆盖 `wlan` 不影响无线。

### 2.2 U-Boot env 偏移 `0x280000` 从哪来

U-Boot env 存放在 `mtd1(u-boot)` 分区内部的一个固定偏移。该值并非推测，而是从**整片备份中扫描 `mtd1`** 得到：在 `mtd1` 内寻找符合 U-Boot env 二进制结构的位置——即**开头 4 字节小端 CRC32 + 其后 128 KiB 全 0 填充、以双 NUL 结尾的 `key=value` 串**，并用 CRC32 自洽校验确认。本机型实测：

- 位置：`mtd1` 内偏移 `0x280000`（即 2.5 MiB 处，落在 3 MiB 的 u-boot 分区内）
- 长度：`0x20000`（128 KiB）
- 校验：首 4 字节小端 CRC32，覆盖其后 `0x1FFFC` 字节

构造新 env 时沿用此结构：先解析原始 env，仅覆写需要改的变量，保留 `ethaddr` / `ipaddr` / `mtdids` / `ethact` 等每机唯一值，末尾强制追加 `initrd_high=0x8f800000`（与 SK-D840L 免 TTL 实机验证教程的 blob 布局逐字节对齐），再重算 CRC32、全 0 补齐、双 NUL 结尾。

### 2.3 三级兜底 `bootcmd`

U-Boot 解析器**不支持 `&&`，只能用 `;` 串联**。一次写定三级启动链：

```text
mtdparts=spi-nand0:256m@0x0(whole flash),3m@0x0(u-boot),2m@0x300000(others),4m@0x500000(parameter tags),16m@0x900000(kernel),230m@0x1900000(ubi)
bootcmd=mtd read kernel 0x88000000; bootm 0x88000000#config-1; tftpboot 0x88000000 test.itb; bootm 0x88000000#config-1; zxboot
serverip=192.168.1.2
bootdelay=2
initrd_high=0x8f800000
```

- **一级**：从 flash 的 `kernel` 分区读到 `0x88000000`，以 FIT 配置 `config-1` 启动（固化后的正式路径）；
- **二级**：一级失败时，从 TFTP 服务器拉 `test.itb` 到 `0x88000000` 启动（首次刷机 / 救砖路径）；
- **三级**：仍失败则退回默认 `zxboot`。

FIT 加载地址 `0x88000000`、内核入口 `0x80200000`，均与官方 DTS/`.mk` 一致。env 写入后经 CRC32 自洽、128 KiB 填充、变量无重复、与教程独立算法逐字节比对等复核，再落到设备。

---

## 3. 完整操作步骤

### 3.1 Step 0 · 整片 MTD 备份（一切的前提）

在刷机前的出厂系统下先备份全部 14 个分区（`mtd0`~`mtd13`）以及整片 256 MiB flash，并生成 `manifest.json` 记录每个分区的偏移、大小与 MD5。

备份方法（逐块落地、校验、清理，避免一次性大文件传输中断）：

```sh
# 在光猫侧按偏移导出到 /tmp 并压缩，记录 MD5
hexdump -v -s <OFF> -n <LEN> -e '1/1 "%c"' /dev/mtdN | gzip -c > /tmp/stage.gz
md5sum /tmp/stage.gz
# 再用 tftp -p 推回主机，主机校验一致后删除临时文件
rm -f /tmp/stage.gz
```

> 中间网络需放行 UDP 69（TFTP）。若主机在 NAT 之后，需在路由上配 dstnat/srcnat/forward。
> 校验发现 `mtd0` 的 16 个块中有 15 块与设备端 MD5 一致，仅 `usercfg` 可写区那一块随运行时动态变化，属正常。
> **交叉验证**：备份中 `mtd1` 的 env 区 CRC32 与设备端实时读取值吻合，确认备份可信。

### 3.2 Step 1 · 备份 LOID 与业务凭据

系统自带查询命令在 SSH shell 下容易异常退出，可直接用 `setmac show` 从 TagParam 读到设备参数定义：

- PON LOID、PON 密码、EPON SN / OUI / SN / INDIVKEY 等（**本文全部脱敏，不列出具体值**）。

进一步用开源工具 `zte-cfgs` 从 `/tagparam/paramtag` 派生 user key，解密本机备份的 `db_user_cfg.xml`（version 4 AES-CBC，`--strict-crc` 通过），得到明文配置（含宽带/ITMS/VoIP/Wi-Fi 等，已脱敏）。原始导出与摘要一并打包保存，供日后恢复备份时使用。

### 3.3 Step 2 · 本地自编译官方 ZWRT

在 Ubuntu 环境按官方 `build-guide.md` 编译**官方仓库 `master` 分支**（不使用任何第三方固件）：

```bash
git clone https://github.com/fxfall/ZWRT.git
cd ZWRT && ./scripts/feeds update -a && ./scripts/feeds install -a
cat > .config <<'EOF'
CONFIG_TARGET_zte=y
CONFIG_TARGET_zte_zx279133=y
CONFIG_TARGET_zte_zx279133_DEVICE_zte_f7015tv3=y
EOF
make defconfig && make download -j$(nproc) && make -j$(nproc)
```

产出两个约 16 MiB 的镜像：`zwrt-initramfs.itb`（内存引导，TFTP 用，重命名为 `test.itb`）与 `zwrt-sysupgrade.bin`（正式固化包）。核对 FIT 配置名为 `config-1`。

### 3.4 Step 3 · 构造并校验 env

用 Python 脚本 `env_tool.py` 解析 `env_orig.bin`，覆写 `mtdparts` / `bootcmd` / `serverip` / `bootdelay` / `initrd_high`，保留每机唯一变量，重算 CRC32 生成 `env_new.bin`，并与免 TTL 实机教程的独立算法做逐字节交叉比对，确认一致后备用。

### 3.5 Step 4 · 解除只读保护写入 env（核心难点）

**首次尝试全部被 safemode 拦截**（设备仍完好无损，env 区 MD5 恒定不变，无变砖风险）：

- `/sbin/mtd_debug` 编译为仅支持 `info`/`read`，无 `erase`/`write`；
- `nand kerase` / `nand kwrite` 报 `issafemode,1303`；
- `/dev/mtdblock1` 写入返回 `Operation not permitted`，`/dev/mtd1` 字符设备不可写。

原因：本机型开启了 `factorymode=0` 只读保护，与部分创维机型（`mtd_debug` 可直接写）不同。经检索公开社区资料，确认需先打开**两个开关**：

```sh
echo 2 > /proc/zteinfo/factory/factorymode
mount -o remount,rw /userconfig
touch /userconfig/nanddebug
```

随后经 TFTP 把 `env_new.bin` 拉到 `/tmp` 并校验 MD5，执行擦写：

```sh
nand kerase /dev/mtd1 0x280000 0x20000
nand kwrite /dev/mtd1 0x280000 0x20000 /tmp/env_new.bin
# 回读校验 MD5 一致后清理
mtd_debug read /dev/mtd1 0x280000 0x20000 /tmp/env_check.bin
rm /userconfig/nanddebug; echo 0 > /proc/zteinfo/factory/factorymode
```

回读 MD5 与新 env 逐字节一致，写入成功。**此时尚未重启，仅 env 已更新。**

### 3.6 Step 5 · 重启进入内存版 ZWRT

**重启踩坑**：系统自带 `/bin/busybox reboot` 强制写 `/opt/upt/apps/info/reboot_info`，而 `/opt/upt/apps` 只读且 `info` 目录不存在导致失败，`reboot -f` 同样被拦。最终用内核级 sysrq 重启成功：

```sh
sync; echo b > /proc/sysrq-trigger
```

重启前需就位：TFTP 服务运行、主机 `192.168.1.2`、RouterOS→TFTP 的 NAT 放行、拔光纤、网线接千兆口。

重启后 U-Boot 首轮 `RRQ test.itb` 因网络未就绪超时，自动循环重试；第二轮完整传完约 3 万块后拉起内存版 ZWRT（`Linux ZWRT 7.3.10` / `ZWRT 25.12-SNAPSHOT`），SSH 可用。

### 3.7 Step 6 · sysupgrade 固化到 flash

内存版 ZWRT 无 `tftp` 客户端，改用 scp 经 SSH 推送 `sysupgrade.bin` 到 `/tmp` 并校验 MD5，然后：

```sh
sysupgrade -n -v /tmp/sysupgrade.bin
```

设备重启约 55 秒后恢复。**关键佐证**：固化后重启，TFTP 日志无任何新的 `RRQ`，证明 `bootcmd` 第一级 `mtd read kernel; bootm ...#config-1` 已成功从 flash 启动 ZWRT，不再依赖 TFTP/NAT。免 TTL 刷机全流程完成。

验证结果：`/dev/root` 为 squashfs（`/rom`，只读）+ `/dev/ubi0_2` 为 ubifs（`/overlay`，可写）+ overlayfs 根；分区表为 `u-boot / others / parameter tags / kernel 16M / ubi 230M`；`br-lan=192.168.1.1`；dropbear + uhttpd + netifd 正常；448M RAM 可用、overlay 约 103M。

---

## 4. 刷后配置：PON 注册、光桥接与 PPPoE 排障

### 4.1 PON 自动注册

ZWRT 自动从保留的 `parameter tags` 读出 LOID 与模式参数（`10gepon_asym` / `CTC`），光口成功注册：`EPON_LINK_UP`、`authenticated`、光功率正常（约 -13 dBm）。**无需手动重填 LOID。**

### 4.2 桥接踩坑：OLT 实际是 untagged（VLAN 0）

起初按官方 `zte-pon-mgr bind-bridge vid=1 mode=untagged ports="lan1 lan2"` 建桥，硬件卸载已激活（`ppu_armed=1`），但**下游路由器 PPPoE 一直无响应**。抓包定位（临时 nft bridge 规则抓 `0x8863`/`0x8864` 到 dmesg，抓完即删）：

- `vid=1` 会生成 `pon.1`（8021q 子接口），发出的 PADI **带 VLAN 1 tag**；
- 而 OLT/BRAS 回的 PADO 是 **untagged（VLAN 0）**，进不了 `pon.1` 子接口被丢弃；
- 核对本机备份的宽带配置，宽带业务 `VLANID=0`，印证宽带为 untagged；换 `vid=41` 同样无效。

### 4.3 最终方案：标准 UCI untagged 桥

```sh
uci -q delete network.br_pon_untag
uci set network.br_pon_untag=device
uci set network.br_pon_untag.name=br-pon-untag
uci set network.br_pon_untag.type=bridge
uci set network.br_pon_untag.bridge_empty=1
uci set network.br_pon_untag.ipv6=0
uci add_list network.br_pon_untag.ports=pon
uci add_list network.br_pon_untag.ports=lan1
uci add_list network.br_pon_untag.ports=lan2
uci set network.if_pon_untag=interface
uci set network.if_pon_untag.proto=none
uci set network.if_pon_untag.device=br-pon-untag
uci -q delete network.@device[0].ports
uci add_list network.@device[0].ports=lan3
uci add_list network.@device[0].ports=lan4
uci commit network; /etc/init.d/network restart
```

- `br-pon-untag` = `pon + lan1 + lan2`（untagged 直通），下游路由器接 lan1/lan2 拨号；
- `br-lan` 缩为 `lan3 + lan4`，保留管理地址 `192.168.1.1`。

**验证通过**：抓到 `IN=pon` 的 PADO，PPPoE 会话帧 `0x8864` 双向持续收发（数百帧/10s），FDB 学到下游与 BRAS 的 MAC。配置已 commit 到 overlay，重启保留。

**说明**：当前 NNP 架构下，光口透明桥（含 `bind-bridge` 生成的 `br-pon-*` 以及上述 untagged 透明桥 `br-pon-untag`）均由 Linux 软桥转发，日常宽带桥接吞吐充足；有线多桥/FTTR/Wi-Fi 转发与三层路由（IPv4/IPv6/PPPoE）由 NNP 硬件卸载接管。`bind-bridge` 仅支持带数值 VID（1–4094）的 `pon.<VID>`，因此光口 untagged 场景使用上述手动配置。

---

## 5. 踩坑与排错速查

| # | 现象 | 根因 | 解法 |
| :--- | :--- | :--- | :--- |
| 1 | `mtd_debug` 无 erase/write、`nand kwrite` 报只读保护 | `factorymode=0` 只读保护 | `echo 2 > factorymode` + `touch /userconfig/nanddebug` |
| 2 | `reboot` / `reboot -f` 均失败 | 写只读路径失败 | `sync; echo b > /proc/sysrq-trigger` |
| 3 | U-Boot 首轮 `RRQ test.itb` 超时 | 启动瞬间网络未就绪 | 依赖 bootcmd 自动循环重试（约第二轮成功） |
| 4 | 内存版无 `tftp` 客户端 | initramfs 精简 | 改用 scp 推送 sysupgrade.bin |
| 5 | `getloid` 等命令段错误 | 业务进程在 LXC 容器 | 用 `setmac show` + `zte-cfgs` 解密配置 |
| 6 | `bind-bridge vid=1` 后 PPPoE 无 PADO | 宽带实际 untagged(VLAN 0)，发出的 PADI 带 tag 而 PADO 无 tag | 改用标准 UCI untagged 桥 `br-pon-untag` |
| 7 | `unbind-bridge` 后端口冲突 | lan1/lan2 回到 `br-lan` 与新桥冲突 | 把 `br-lan` 缩为 lan3/lan4 管理口 |

---

## 6. 回退与风险

- **唯一可靠回退**：因 `kernel@0x900000` 与 `ubi@0x1900000` 覆盖原有槽位，且免 TTL 无法进 U-Boot 命令行，回退只能依靠 **Step 0 的整片 256 MiB 备份**（配合 TTL 或编程器写回）。因此整片备份 + MD5 校验是强制前提。
- **env 不可直接回退到旧值**：若把 env 改回旧值，ZWRT 的 `mtdparts`/`bootcmd` 将失效，设备起不来。当前 env 保持 ZWRT 版本。
- **PON 校准**：主校准保存在只读 `parameter tags`，按 DTS 覆盖 `wlan`/`usercfg` 不影响光口注册；丢失的是旧用户配置与校准备份副本，已由备份覆盖。
- **性能取舍**：untagged 桥为软件转发，家用足够；要线速硬件卸载需 OLT 改 tagged VLAN。

---

## 7. 参考资源

- ZWRT 官方仓库：`fxfall/ZWRT`（`master` 分支），`build-guide.md`、`docs/flashing/README.md`、DTS `zx279133-zte-f7015tv3.dts`、`.mk` `zte_f7015tv3.mk`
- 免 TTL 实机验证教程：SK-D840L 版（env 布局与 `initrd_high` 依据）、F7005TV3 / F7015UV3b 版
- 中兴光猫免 TTL 写 MTD 开关与工厂模式相关资料（本型号相关论坛帖、开源 `zte-cfgs` 等）

---

*本文为脱敏后的技术复盘，仅供同型号设备爱好者参考。刷机有风险，操作需谨慎，务必先完整备份。*

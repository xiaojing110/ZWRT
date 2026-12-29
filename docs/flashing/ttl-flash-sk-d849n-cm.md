# Skyworth SK-D849N CM（中国移动 Wi-Fi 6 光猫）TTL / TFTP 刷机教程

- **适用机型**：Skyworth SK-D849N CM（中国移动，`vid=2`，双频 MT7916AN Wi-Fi 6）— **🟢 已验证（闪存持久化与救砖回退均已在真机通过）**
- **Target Profile**：`skyworth_sk-d849n-cm`
- **硬件规格**：`ZX279133`（双核 A53 @ 1.0 GHz）、512 MiB DDR3（含 32 MiB Wi-Fi WOE 预留 @ `0x93000000` 与 576 KiB EL3 secmon @ `0x9ff70000`）、256 MiB SPI-NAND、GPON/XG-PON + 1× 2.5G (`RTL8226/RTL8221B` C45 @ MDIO1 PHY5) + 3× 1G（内部 GE PHY `0xb..0xd`）+ 双 USB + 双路 PCIe MT7916AN Wi-Fi 6
- **引导特点**：原厂 `zxboot` 纯 FIT `kernel1` 槽（`32 MiB @ 0x02200000`）+ 196 MiB 跨段拼接动态 UBI（`ubiconcat0` `32M @ 0x00200000` 回收原 `kernel0` + `ubiconcat1` `164M @ 0x05c00000` 合并 `phoneapp0/1`、`osgi0/1`、`plugin_data`、`awifi`），分区偏移与 SK-D847N 完全一致；`kernel0` 被格式化为 UBI 后原厂 `zxboot` 自动跳过并直启 `kernel1`，**无需修改 U-Boot 环境变量**
- **当前阶段说明**：真机已完成 U-Boot TFTP 写入、系统内 `sysupgrade` 升级与系统还原/救砖回退验证，`zwrt-ppu-selftest --all --json` 为 9 PASS / 0 FAIL / 1 SKIP；现已开放 `initramfs.itb` 与 `squashfs-sysupgrade.bin`

---

## 一、所需固件文件

| 用途 | 文件名 |
| :--- | :--- |
| **1. 内存引导包**（放进 TFTP 目录） | `immortalwrt-zte-zx279133-skyworth_sk-d849n-cm-initramfs.itb` |

> [!NOTE]
> 首次刷写请先用 `initramfs.itb` 内存引导确认硬件正常，再在系统内通过 `squashfs-sysupgrade.bin` 写入 NAND；请勿使用其他机型的 `sysupgrade.bin` 写入本机。

---

## 二、硬件连接与网络准备（TTL + TFTP）

1. **TTL 串口接线**：`3.3V` USB-TTL（严禁接 `VCC`），参数 **`115200 8N1`**，流控 `None`。
2. **电脑网络配置**：静态 IP `192.168.1.100/24`（网关 `192.168.1.1`），启动 TFTP 服务端并放行 UDP 69 端口。
3. **网口连接**：网线直连电脑与光猫 LAN1（2.5G 口，RTL8226/RTL8221B）或 LAN2–LAN4（千兆口）。

---

## 三、TTL + TFTP 内存引导步骤

### 第 1 步：中断进入 U-Boot，留档原厂环境

通电瞬间连续按回车 / 空格 / `Ctrl+C` 进入 U-Boot 命令行后，先留档原厂环境与分区表（**切勿执行 `saveenv`**）：

```text
printenv
mtd list
```

### 第 2 步：TFTP 引导内存版（不写闪存）

```text
setenv ipaddr 192.168.1.1
setenv serverip 192.168.1.100
tftpboot 0x88000000 immortalwrt-zte-zx279133-skyworth_sk-d849n-cm-initramfs.itb
bootm 0x88000000#config-1
```

等待跑码进入内存版 ZWRT（`http://192.168.1.1`，`root` 无密码）。内存版运行过程中**不会写入任何闪存分区**，断电重启即可恢复原厂系统。

### 第 3 步：核对分区并备份原厂只读 / 校准分区

进入内存版后执行 `cat /proc/mtd`，核对分区与第四节一致，并将以下 6 个只读分区完整备份到电脑（用于救砖与光/Wi-Fi 校准恢复）：

```bash
for p in u-boot others "parameter tags" usercfg middleware wlan; do
  n=$(grep "\"$p\"" /proc/mtd | sed 's/mtd\([0-9]*\):.*/\1/')
  dd if=/dev/mtd$n of=/tmp/mtd${n}_${p// /_}.bin
done
```

---

## 四、DTS 分区布局与防变砖红线（严禁擦除的只读分区）

| MTD | 分区名 | 起始偏移 | 大小 | 属性与说明 |
| :--- | :--- | :--- | :--- | :--- |
| `mtd0` | `u-boot` | `0x00000000` | `2 MiB` | **RO，严禁擦除**（原厂引导） |
| `mtd1` | `ubiconcat0` | `0x00200000` | `32 MiB` | 回收原厂 `kernel0`，并入 196 MiB 拼接 UBI |
| `mtd2` | `kernel` | `0x02200000` | `32 MiB` | 原厂 `kernel1` 槽，ZWRT 裸 FIT `config-1` 内核槽 |
| `mtd3` | `others` | `0x04200000` | `6 MiB` | **RO，严禁擦除**（原厂扩展区 / 区域码） |
| `mtd4` | `parameter tags` | `0x04800000` | `4 MiB` | **RO，严禁擦除**（MAC / SN / 光模块校准） |
| `mtd5` | `usercfg` | `0x04c00000` | `8 MiB` | **RO，严禁擦除**（原厂配置与校准备份） |
| `mtd6` | `middleware` | `0x05400000` | `4 MiB` | **RO，严禁擦除**（`/important_bak` 备份区） |
| `mtd7` | `wlan` | `0x05800000` | `4 MiB` | **RO，严禁擦除**（MT7916 Wi-Fi 与光校准数据） |
| `mtd8` | `ubiconcat1` | `0x05c00000` | `164 MiB` | 回收原厂 `phoneapp0/1`、`osgi0/1`、`plugin_data`、`awifi`，并入 196 MiB 拼接 UBI |
| `mtd9` | `ubi` | `—` | `196 MiB` | `mtd-concat` 拼接分区（`ubiconcat0` + `ubiconcat1`，`0x0c400000`），共享动态 UBI |

> [!CAUTION]
> 本机与 SK-D849N CU（联通版）**物理分区完全不同**，严禁套用 CU 的 `22M kernel + 224M UBI` 偏移；本机唯一可写入区域为 `kernel`（`0x02200000`，32 MiB）与拼接 UBI，其余 6 个原厂分区必须保持只读。

---

## 五、板级识别信息（来自本机原厂 DTB 与采集）

| 项目 | 值 |
| :--- | :--- |
| 机型 / 版本 | Skyworth SK-D849N CM（中国移动，`vid=2`） |
| SoC / 内存 / 闪存 | `ZX279133` 双核 A53 / 512 MiB DDR3 / 256 MiB SPI-NAND |
| 网口 | LAN1：1× 2.5G `RTL8226/RTL8221B`（C45 @ `&mdio1` PHY 5 → `&nppt`）；LAN2–LAN4：3× 1G 内部 GE PHY `0xb..0xd`（`&mdio0`） |
| 光口 | `GN28L97` BOSA，`&pon_i2c`（gpio0.7/0.8）；`txp` = gpio2.2（低有效），`opsd` = gpio2.1（高有效） |
| 无线 | MediaTek `MT7916AN` DBDC（双 PCIe `pcie0`+`pcie1`，32 MiB WOE @ `0x93000000`） |
| USB | 双路 xHCI（`&usb2` + `&usb3`） |
| LED | 13 路 GPIO（`power` g0.10、`pon` g3.15、`los` g0.9、`net` g1.8、`lan1..4` g4.2..4.5、`wlan` g4.1、`wps` g0.13、`usb1` g1.5、`usb2` g2.3、`phone1` g1.10，均低有效） |
| 按键 | 3 个：`reset` gpio0.0、`wps` gpio1.7、`wlan` gpio1.6（均低有效） |
| 校准 / 只读区 | `u-boot`、`others`、`parameter tags`、`usercfg`、`middleware`、`wlan`（6 个，原位只读） |

---

## 六、当前状态与后续验证

- 本机型为**新增社区适配**：DTS 的分区表、LED/按键映射与光口极性依据本机原厂 DTB（`leds_2` / `keys` / `pon_plat`）整理；真机已完成 U-Boot TFTP 写入、系统内升级与系统还原/救砖回退验证，`/proc/mtd` 与 DTS 分区偏移逐项一致，6 个原厂只读分区未被改写。
- 欢迎继续反馈 PON 注册、Wi-Fi 校准与各 LED/按键在实机上的表现（提交日志请先脱敏 SN / LOID / MAC / 宽带密码）。

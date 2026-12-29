# ZTE ZXHN G7615（CU / CT / CMCC）TTL 引导与 Syzygy 双 UBI 持久化说明

- **适用机型**：ZTE ZXHN G7615 V1（兼容联通 CU `vid=57` / 电信 CT `vid=91,105,141` / 移动 CMCC）— **🔵 待更多真机反馈**
- **Target Profile**：`zte_g7615`
- **硬件规格**：**`ZX279132`**（四核 A53 @ 250..1100 MHz）、512 MiB DDR（含 32 MiB WOE 预留）、256 MiB SPI-NAND、多制式自适应 10G PON（`&i2c0`）+ 1× 2.5G (`RTL8221B`) + 3× 1G + 双 USB 3.0 + MT7976CN/MT7916AN Wi-Fi 6（0-CPU WOE 已启用）
- **当前主线状态（`next`）**：已升级为 **Syzygy `prod-single-104` 双 UBI 持久化方案**（`13 MiB` 只读校准保护区 + `12 MiB` 64-bit FIT `kernel` + `1 MiB` RO `bootmeta` + `104 MiB` 单卷 `rootfs` UBI + `125 MiB` 独立 `rootfs_data` UBIFS + `1 MiB` RO `bbt_reserved`），同时产出 `initramfs.itb` 与 `squashfs-sysupgrade.bin`（`platform.sh` 会自动检测 `mtd0` 签名：若设备仍运行原厂 ZTE `U-Boot 2016.01` 且未刷入现代 Syzygy `M6.16-OPEN` U-Boot，将拒绝直刷 `sysupgrade.bin` 以防软砖）。

---

## 一、当前固件产物

| 用途 | 文件名 |
| :--- | :--- |
| **内存引导测试包**（64-bit FIT `conf@132SG`，兼容原厂与 Syzygy U-Boot） | `zwrt-zte-zx279133-zte_g7615-initramfs.itb` |
| **正式持久化包**（Syzygy `prod-single-104` 双 UBI，需先刷入现代 Syzygy U-Boot） | `zwrt-zte-zx279133-zte_g7615-squashfs-sysupgrade.bin` |

---

## 二、串口参数与原厂 SecBoot U-Boot 两大硬约束

- **串口参数**：`3.3V` TTL（禁接 `VCC`），**`115200 8N1`**，流控 `None`。
- **原厂 U-Boot 引导格式**：原厂 U-Boot（`2016.01-rc3`）默认启动命令为 `bootm 0x88000240#conf@132SG`。

### 硬约束 1：必须使用 64-bit FIT 与 `#conf@132SG`

G7615 原厂 U-Boot 会忽略设备树中的 `#address-cells = <1>`，强制按 64-bit 读取 `load` / `entry` 地址。因此本机型必须使用仓库内置的 `fit-64bit` 格式与 `#conf@132SG` 配置节点，切勿混用其他 ZX279133 机型的 `initramfs.itb`（会触发 `do_sync exception` 崩溃）。

### 硬约束 2：原厂 `bootzpon` 会自愈重置 `bootcmd`，但**不触碰自定义环境变量**

原厂 U-Boot 的 `bootzpon`（`do_settings`）在每次冷启动时都会校验 `bootcmd`，若被改动会强制覆回原厂串并 `saveenv`，因此**直接改 `bootcmd` 无法持久化自启**；但 `do_settings` **不会清除用户自定义的宏变量**（例如 `owrt`）。

---

## 三、TTL + TFTP 内存引导与自定义环境变量用法

1. 电脑网线直连光猫，设静态 IP `192.168.1.100/24`，启动 TFTP 服务端（放行 UDP 69）并放入 `immortalwrt-zte-zx279133-zte_g7615-initramfs.itb`。
2. 进入 U-Boot 命令行后，先直接单次 TFTP 内存引导（**切勿执行 `saveenv`**，也不修改原厂 `mtdparts` / `bootcmd`）：
   ```text
   setenv ipaddr 192.168.1.1
   setenv serverip 192.168.1.100
   setenv initrd_high 0x8f800000
   tftpboot 0x88000000 immortalwrt-zte-zx279133-zte_g7615-initramfs.itb
   bootm 0x88000000#conf@132SG
   ```
3. **仅在确认内存版已正常进入系统且需要反复调试时**，才可选将上述命令保存为自定义宏变量 `owrt`（不会被原厂 `do_settings` 清除，且不影响原厂重启自愈回原厂系统）：
   ```text
   setenv owrt 'setenv ipaddr 192.168.1.1; setenv serverip 192.168.1.100; setenv initrd_high 0x8f800000; tftpboot 0x88000000 immortalwrt-zte-zx279133-zte_g7615-initramfs.itb; bootm 0x88000000#conf@132SG'
   saveenv
   ```
   后续进入 U-Boot 后只需执行 `run owrt` 即可一键 TFTP 引导内存版。

---

## 四、防变砖红线与 CU / CT 分区关键差异

DTS 现行方案（Scheme A）将 `0x00000000..0x07700000` 全段及尾部 `bbt_reserved` 设为只读保护，仅规划 `kernel`（`8 MiB @ 0x07700000`）与 `ubi`（`128 MiB @ 0x07f00000`）为可写区：

| 保护区域 | 偏移与大小 | 严禁擦除原因 |
| :--- | :--- | :--- |
| `u-boot` / `others` / `parameter tags` | `0x00000000..0x00700000` (`3M + 2M + 2M`) | 原厂启动链与 CU (`vid=57`) 光校准 |
| `wlan` | `0x00700000` (`2 MiB`) | **CT (`vid=91/105/141`) 的 `bob_GN28L95_gpon.bin` 与 `paramtag` 物理位于 `0x008c0208`（落在本分区尾部）**，且含 MT7916 Wi-Fi 校准 |
| `usercfg` / `preplugin` / `oem_kernel1` / `oem_kernel2` | `0x00900000..0x07700000` (`8M + 6M + 48M + 48M`) | 保留原厂签名系统与用户配置区（SecBoot 保护，RO） |
| `bbt_reserved` | `0x0ff00000` (`1 MiB`) | 闪存尾部坏块表保留区（RO） |

> [!CAUTION]
> **CU 与 CT 机型差异提醒**：电信 CT（`vid=91/105/141`，含 `U-Boot V2.0.0P1N51`）的 BOSA 光校准位于 `wlan` 分区尾部（`0x008c0208`），**`parameter tags`、`wlan`、`usercfg` 三者均严禁擦除**！

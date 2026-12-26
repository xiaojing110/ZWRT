# ZTE G7615 V1（ZX279132）下行 FTTR 光口适配记录

适用机型：ZTE ZXHN G7615 V1（`board_name = zte,g7615`，`cpuname = ZX279132`，`vid = 141`）。
原厂系统：Linux 4.19.136，`/proc/capability/fpgatype = 3`、`/proc/capability/fttrinfo = 1`。

下行 FTTR 是 **外置 FPGA（配置 + mini-OLT MAC）+ UX3326 下行 BOSA**，与
ZX279133 + ZX279201 的 G7615AV5 / G7615V2 方案完全不同。以下数据均从原厂
`bspdriver.ko`、`fpga_download.ko`、`UX3326.ko`、`peripheral.ko`、`xpondrvARM32.bin`
反汇编以及原厂运行时寄存器/设备树读取得到。

## 1. 硬件连接

### 1.1 FPGA 配置引脚（原厂 GPIO 表 `current_board+0x48`，24 字节/项）

| 名称 | GPIO | 说明 |
|---|---|---|
| `FPGA_CFG_PROG_B` | 63（gpio3.15） | 配置复位，1→0→1 脉冲启动加载 |
| `FPGA_CFG_DONE` | 28（gpio1.12） | 加载完成，=1 成功 |
| `FPGA_CFG_CLK` | 24（gpio1.8） | GPIO bit-bang 时钟（`fpga_download.ko` debugsw=1 路径） |
| `FPGA_CFG_DATA` | 22（gpio1.6） | GPIO bit-bang 数据 |
| `FPGA_RST_N` | 66（gpio4.2） | FPGA 复位（低有效，正常为高） |
| `BOB_CHIP_RESET` | 52（gpio3.4） | UX3326 复位（`bsp_ux3326_reset`，do_cmd_set idx 0xa5） |
| `GPIO_BOB_EN` | 53（gpio3.5） | 下行 BoB 供电使能 |
| `PON_POWER_ON` | 3（gpio0.3） | 上行 BoB 供电（已由上游 PON 使用） |

GPIO 编号规则：`GPIO = bank * 16 + line`，gpio0=0..15、gpio1=16..31、gpio2=32..47、
gpio3=48..63、gpio4=64..71。

### 1.2 总线

| 总线 | 设备 | 地址 | 说明 |
|---|---|---|---|
| `i2c1`（`14f04000`） | UX3326 | `0x60`（8 位写地址 0xC0） | 下行 BOSA 控制口；原厂 `/sys/bus/i2c/devices/1-0060`，`i2c1_setup()` 在 adapter 1 上 `i2c_new_device(0x60)` |
| `i2c0`（`14f03000`） | GN28L95 / AT24 | `0x50`/`0x51` | 上行 BOSA / EEPROM |
| `ssp1`（`14f06000`，`spi1.0`） | FPGA config | — | 原厂 `fpga_download.ko` 通过 `spi1.0` 写 bitstream；`silicon@0` 的 compatible 为 `rohm,dh2228fv`（spidev 占位） |

### 1.3 引脚复用（原厂运行时 `pinctrl@10e20000` 实测）

| 引脚 | mux | 功能 |
|---|---|---|
| p0-9 / p0-10 | 0 | **i2c1**（原厂 mux 值为 0；pwm 时 mux=1，已被 ZWRT 锁定） |
| p1-6 / p1-7 / p1-8 / p1-9 | 0 | **ssp1**（CLK/DATA 即 GPIO24/GPIO22 同一组焊盘） |
| p3-9..p3-12 / p4-0 / p4-1 | 0 / 1 | spifc（SPI-NAND） |

原厂 `pinctrl-zx,gpio-range` 中 p0-9/p0-10 的 gpio mux = 2、p1-6..p1-9 的 gpio mux = 3/3/1/2。

## 2. FPGA 加载流程（`fpga_download.ko` 反汇编）

```
fpgadownload_init:
  zte_get_fttr_attr() == 0 -> printk("not fttr!") 返回 -1
  zte_gpio_set_value(63, 1); delay
  zte_gpio_set_value(63, 0); delay
  zte_gpio_set_value(63, 1); delay
  FpgaUpdateFirm():
      fpgatype = zte_get_fpga_type()
      fpgatype == 2 -> /kmodule/fpga_firmware_zg.bin
      fpgatype == 3 -> /kmodule/fpga_firmware_zg_5.bin   (G7615 V1, 3,789,476 B)
      其他          -> /kmodule/fpga_firmware.bin          (3,825,788 B)
      读入 vmalloc(size+1)，大小上限 8 MiB
      SendDataByGpio(buf, size):
          debugsw == 0 -> 走 spi1.0（spi_writebs，每块 1024 B，speed 0x2000000）
          debugsw == 1 -> GPIO bit-bang（GPIO24 CLK / GPIO22 DATA，用 gpio SET/CLEAR 寄存器）
  zte_gpio_get_value(28) == 1 -> printk("download success") 否则 "download failed"
```

ZWRT 侧：`ssp1` 驱动 FIFO 深度 16，`g7615-fttr-load` 以 16 字节为单位写入
`/dev/spidev1.0`（mode 0，8 bit，默认 8 MHz），随后读 GPIO28 判 DONE。

## 3. UX3326 初始化（`UX3326.ko` 反汇编）

```
bob_init:
  bsp_ux3326_reset(1)  (do_cmd_set idx 0xa5 -> GPIO52 = 1)
  delay × 0x6f
  bsp_ux3326_reset(0)  -> GPIO52 = 0
  delay × 0xb
  bob_i2c1_reads_UX3326(0x60, reg 0, buf, 1)   读 reg0 != 0xff 即在线
  init_UX3326():
      依次尝试校准文件（0x540 = 1344 字节）:
        /tagparam/bob_ux3326.bin
        /userconfig/bob_ux3326.bin
        /userconfig/bobdefault_ux3326.bin (0x538 B)
        /etc/BOB_UX3326.bin
      取 0x28 字节写入 0x60 的 reg 0x00..0x27
  注册字符设备 /dev/bob_olt_dev (major 0xa3 = 163)
```

`/dev/bob_olt_dev` ioctl 参数为 0x108 字节；常用命令：
`0x8004512e` 读单寄存器、`0x8004512f` 写单寄存器、`0x80045130/31` 连续读/写、
`0x80045178` 复位。

`g7615-fttr-load` 默认从 `/etc/zte-fttr-g7615/bob_ux3326.bin` 取校准（该文件
从原厂 `/tagparam/bob_ux3326.bin` 提取，同型号模块通用；如设备自己的参数分区
有更新，覆盖该文件即可）。

## 4. ZWRT 侧改动

- `target/linux/zte/patches-7.3/111-pinctrl-zx279133-132-i2c1-ssp1.patch`
  - zx279132 增加 `i2c1`（p0-9/p0-10，mux 0）与 `ssp1`（p1-6..p1-9，mux 0）功能
  - p0-9/p0-10 的 PWM 锁定保留：只放行 mux 0（i2c1），其他 mux 仍返回 `-EPERM`
- `target/linux/zte/patches-7.3/101-clk-zx279133-ssp1.patch`
  - LSP1 增加 SSP1 时钟：`SSP1_PCLK=22`、`SSP1_WCLK=23`、`RESET_SSP1=11`
  - 寄存器偏移 `0x18`（SSP0 `0x14` 的下一个），位布局与 SSP0 相同：
    pclk gate bit0、wclk gate bit1、wclk mux bit9、one-based 分频 [16:11]、reset bit4
- `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279132.dtsi`
  - 新增 `i2c1_pins`、`ssp1_pins` 两个 pin group 与 `ssp1: spi@14f06000` 节点
- `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279132-zte-g7615.dts`
  - 启用 `&i2c1`（pinctrl-0 = `<&i2c1_pins>`）
  - 启用 `&ssp1`（pinctrl-0 = `<&ssp1_pins>`），子节点 `fpga: spidev@0`
    （`rohm,dh2228fv`，8 MHz）
- `target/linux/zte/zx279133/config-7.3`
  - `CONFIG_SPI_ZX279133_SSP=y`、`CONFIG_SPI_SPIDEV=y`
- `package/zte/zte-fttr-g7615/`
  - `g7615-fttr-load`：加载 `fpga_firmware_zg_5.bin`（GPIO63 脉冲 → spidev1.0 →
    GPIO28 DONE），再复位 UX3326 并写 0x28 字节校准
  - `/etc/init.d/g7615-fttr-load` 开机执行（`board_name = zte,g7615` 且
    `zte_fttr_g7615.global.enabled != 0`）
  - `/usr/lib/firmware/fpga_firmware_zg_5.bin`、`/etc/zte-fttr-g7615/bob_ux3326.bin`

## 5. 上机验证

```sh
# 1) 模块与设备
ls /dev/spidev1.0 /dev/i2c-1
cat /sys/class/gpio/gpio28/value     # 加载后应为 1 (FPGA DONE)
dmesg | grep -iE 'ssp|i2c'

# 2) 手动跑一次加载
g7615-fttr-load            # 或 g7615-fttr-load -s 4000000 降速
# 期望输出:
#   fpga: /usr/lib/firmware/fpga_firmware_zg_5.bin, 3789476 bytes
#   fpga: DONE=1, bitstream loaded
#   ux3326: present, reg0=0x..

# 3) 观察下行光
#   下行口接子光猫，子光猫 LOS 灭、开始注册即成功
```

## 6. 尚未完成

- 下行 mini-OLT MAC/数据面：原厂由 `plat_132.ko` / `netdriver.ko` / `switch.ko` 创建
  `mini-olt` 网口并通过 `tm_miniolt_*`（`np.ko`）做 NPPT 分流，用户态
  `miniolt` / `xpondrvARM32.bin` 是 32 位闭源管理/协议栈，依赖 60+ 个原厂闭源库
  （`libcmapi`/`libcfapi`/`liboss`/`libdb`…），不能直接搬。
- 当前 ZWRT 侧只完成光层（FPGA + UX3326 + 激光使能），mini-OLT 网口与 ONU 注册
  需继续从 `plat_132.ko` 的 `cpu_net_init`（`"mini-olt"` netdev）与
  `tm_miniolt_table_add/port_set` 寄存器序列里提取。

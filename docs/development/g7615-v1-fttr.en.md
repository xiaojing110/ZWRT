# G7615 V1 downstream FTTR bring-up on China Telecom VID 105

[中文](g7615-v1-fttr.md) · [G7615 boot notes](../flashing/ttl-flash-g7615.md)

A modified Linux 7.3.10 RAM image booted via Syzygy M6.19-OPEN on one
ZX279132 unit with stock firmware V2.0.0P1N53. The prototype loaded the FPGA,
read UX3326 diagnostics and initialized XMAC0 with optical TX inhibited.
Optical output, ONU registration and subscriber traffic remain unverified.
The default image is unchanged. Other VIDs, G7615A, V2 and AV5 were not tested.

## Optional drivers and integration

The [package](../../package/kernel/g7615-fttr/Makefile) splits the prototype's
hardware probes into SPI and I2C clients. The new loader uses GPIO descriptors
in place of the prototype's direct register access. These modules have been
compiled and checked offline but have not run on the board.

1. On the ZTE ZX279133 subtarget select `CONFIG_PACKAGE_kmod-g7615-fttr=m`
   and run `make package/kernel/g7615-fttr/compile V=s`. No startup script is
   installed.
2. Use [ct105.dtsi](../../package/kernel/g7615-fttr/examples/ct105.dtsi)
   only in a dedicated RAM test tree after verifying wiring and power mux
   ownership. Leave spidev off SSP0 CS0. No shared DTS includes the example.
   Arrange independent recovery and keep the optical port safely enclosed.
   The prototype's rollback timer is outside this package.
3. `g7615-fpga` defaults to status reads. An unconfigured FPGA may fail probe.
   Only the explicit module parameter `load=1` requests the local firmware
   `zte/g7615/pg2l100h-zg.bin`. The driver checks the length and SHA-256 of
   the tested `fpga_firmware_zg.bin` before requesting configuration GPIOs.
   Post-load TX inhibit and readiness checks cannot guarantee optical safety
   during configuration.
4. `g7615-ux3326` reads 0x2e through 0x35 and logs four uncalibrated raw
   values. It performs no calibration or TX control. The calibration, NPU
   mapping and ONU service described below belong to the separate prototype.

## Board wiring and upstream coexistence

The [current DTS](../../target/linux/zte/files/arch/arm64/boot/dts/zte/zx279132-zte-g7615.dts)
reserves p0-9/p0-10 for CPU supply PWM. On this unit, enabling I2C1
(0x14f04000) without adding pinctrl-0 preserved the bootloader mux and
allowed UX3326 reads at 7-bit address 0x60. Keep this disabled on unidentified
boards. Avoid forcing the mux or probing GPIOs indiscriminately. Even an input
request can switch the mux and releasing the line may leave it changed.

| Function | Observed path | Integration notes |
| --- | --- | --- |
| Upstream XG-PON | I2C0 and p2-3 (pon_ben) | Leave the upstream driver bound and avoid using p2-3 as FPGA DONE |
| Pango serial configuration | PROG_B p4-7, DIN p1-7, CCLK p1-9 | Use only these configuration lines and preserve the network LED on p1-8 |
| FPGA status | SSP0 CS0 p1-0, MOSI p1-2, MISO p1-3, SCLK p1-4 | Match controller and chip select. This unit enumerated spi1.0 |
| Downstream Ethernet | XMAC0, XPCS0, Uni-SerDes lane 0, hardware port 5 | Prototype used 2500BASE-X. LAN1 stays on XMAC1, XPCS1, lane 1, port 6 |

## Validation sequence

1. Check upstream PON, PPPoE and LAN1 before loading a bitstream specific to
   the identified board. The prototype used the unit's own bitstream,
   calibration and vendor control software. None are included here.
2. Verify readiness over SSP0. These **SPI word addresses** come from one
   TX-inhibited boot. Multiply by four for byte offsets. Require two matching
   version reads and reject all zeros or all ones. Versions vary by bitstream.

   | Word address | Check | Observed |
   | --- | --- | --- |
   | 0x0000 | version_data | 0x20230703 twice |
   | 0x0005 | init_sta | 0x15, all bits in mask 0x15 set |
   | 0x4035 | gpon_initial_done | 0x01, bit 0 set |
   | 0x4400 | dtx_tx_cfg | 0x05, TXEN clear and soft disable set |

3. Use only per-unit UX3326 calibration. The tested 0x540-byte record ends
   with a little-endian CRC32 over the first 0x53c bytes. On service restart,
   compare registers 0x00 through 0x27 first. Skip reinitialization when the
   entire block matches, diagnostics are valid and bias is zero. Stop on
   failed integrity, readback or TX inhibit checks. All 40 bytes matched on
   restart with readings near 52 °C, 3.23 V and 0 mA bias. Optical power
   requires independent measurement.
4. Keep the external FPGA port separate from the ZX279201 path. The prototype
   used hardware port 5 for NPU ingress demultiplexing and egress selection,
   handling mini-OLT control frames separately. XMAC0/XPCS0 reported
   `link_status=0x00000002`. The driver created `fttr0` with `fttr_enable=1`
   while `fttr_up_hw_active=0`. Ranging, OMCI, GEM mapping and bidirectional
   counters still need testing with an ONU.

## Follow-up

Gate support on positive board identification. Review FPGA and optical
control, NPU port mapping and userspace management separately. Stop downstream
initialization on upstream loss or unexpected hardware state. The RAM trial
returned to the installed system with a 600-second userspace timer. This
cannot recover a hang before userspace starts.

Future driver changes should follow the [PR guide](new-device-and-pr-guide.en.md)
and test PPU, LAN1 and upstream regressions. Verify optical power, fault
shutdown and G1612 service before changing the support matrix.

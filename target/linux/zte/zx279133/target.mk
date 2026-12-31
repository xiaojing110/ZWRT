ARCH:=aarch64
SUBTARGET:=zx279133
BOARDNAME:=ZX279133 based boards
CPU_TYPE:=cortex-a53
FEATURES+=audio
KERNELNAME:=Image dtbs

define Target/Description
	Build squashfs firmware and initramfs FIT images for the ZTE ZX279133 SoC family
	with NPPT NPU flowtable offload and BTTL SEC/TRNG hardware crypto acceleration enabled.
endef

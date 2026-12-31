ARCH:=aarch64
SUBTARGET:=zx279132
BOARDNAME:=ZX279132 based boards
CPU_TYPE:=cortex-a53
KERNELNAME:=Image dtbs

define Target/Description
	Build squashfs firmware and initramfs fit-64bit images for the ZTE ZX279132 SoC family
	with unified NNP NPU offload, BTTL SEC/TRNG hardware crypto, and ZX279132 CPUFreq.
endef

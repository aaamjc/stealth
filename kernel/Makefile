# ghost/kernel/Makefile —— 外部模块构建
#
# 本地（WSL/Linux）用法：
#   make KDIR=../kernel-src ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
#
# CI 用法见 .github/workflows/build-kmod.yml

obj-m += ghost_hello.o

KDIR ?= /lib/modules/$(shell uname -r)/build
ARCH ?= arm64
CROSS_COMPILE ?= aarch64-linux-gnu-
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) clean

# 打印模块实际带的 vermagic，用来和 uname -r 对齐
vermagic:
	@python3 $(PWD)/../tools/fix_vermagic.py --check $(PWD)/*.ko

.PHONY: all clean vermagic

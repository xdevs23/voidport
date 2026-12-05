# SPDX-License-Identifier: GPL-2.0
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all modules fs-module crates wire-crate session-crate mount-abi-crate clean

all: modules

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

fs-module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/voidport modules

crates: wire-crate session-crate mount-abi-crate

wire-crate:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/voidport voidport_proto.o

session-crate:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/voidport voidport_session.o

mount-abi-crate:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/voidport voidport_mount_abi.o

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

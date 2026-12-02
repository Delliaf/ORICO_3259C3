# Host projections only. No linker or SPI output for target firmware.
CC ?= gcc
BUILD ?= build
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
BASE := ../../phase15/project
.PHONY: host target-probe
host:
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -fPIC -shared -I$(BASE)/include -Iinclude $(BASE)/src/jm_models.c src/jm_transport.c -o "$(BUILD)/jm_combined.so"
# Existing isolated ABI probe; deliberately no new target link.
target-probe:
	$(MAKE) -C $(BASE) target-probe BUILD="$(abspath $(BUILD))/target"

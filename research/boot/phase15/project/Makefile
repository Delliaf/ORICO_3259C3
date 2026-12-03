# Research only. No target firmware image, flash operation or deployment target.
CC ?= gcc
SDCC ?= sdcc
SDAS ?= sdas8051
BUILD ?= build
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
.PHONY: host target-probe clean
host:
	mkdir -p "$(BUILD)"
	$(CC) $(CFLAGS) -fPIC -shared -Iinclude src/jm_models.c -o "$(BUILD)/jm_models.so"
target-probe:
	@command -v $(SDCC) >/dev/null || { echo 'BLOCKED: SDCC MCS51 compiler unavailable'; exit 2; }
	@command -v $(SDAS) >/dev/null || { echo 'BLOCKED: sdas8051 unavailable'; exit 2; }
	mkdir -p "$(BUILD)"
	$(SDCC) --version
	$(SDCC) -mmcs51 --model-small --std-c11 -DJM_TARGET_COMPILE_ONLY=1 -Iinclude -c src/jm_models.c -o "$(BUILD)/jm_models.rel"
	$(SDCC) -mmcs51 --model-small --std-c11 -DJM_TARGET_COMPILE_ONLY=1 -Iinclude -c target/abi_probe.c -o "$(BUILD)/abi_probe.rel"
	$(SDAS) -plosgff "$(BUILD)/abi_probe_asm.rel" target/abi_probe.asm
	$(SDCC) -mmcs51 --model-small --code-loc 0x0000 --code-size 0x0800 --iram-size 0x100 -o "$(BUILD)/abi_probe.ihx" "$(BUILD)/abi_probe.rel" "$(BUILD)/abi_probe_asm.rel"
	@echo 'Probe only: inspect map/assembly and test ABI before any integration. Modules intentionally not linked.'
clean:
	rm -rf "$(BUILD)"

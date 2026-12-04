#ifndef ORICO_EMU_CPU_H
#define ORICO_EMU_CPU_H
#include "w1_cpu.h"
/* Instruction-level flat CPU only. No timing, IRQ controller or physical map.
 * The caller owns immutable CODE and bus context for the lifetime of the CPU.
 * Bus callbacks return zero on success, otherwise must have no side effects. */
enum emu_reason { EMU_OK, EMU_CODE, EMU_SFR, EMU_XDATA, EMU_PAGE,
                  EMU_RESERVED, EMU_RETI, EMU_DIVZERO, EMU_BAD_ARGUMENT, EMU_MASK_ROM };
enum emu_profile { EMU_FLAT, EMU_DUAL_DPTR_EXPERIMENTAL, EMU_PAGE_A0_HYPOTHESIS, EMU_PAGE_96_HYPOTHESIS };
enum emu_space { EMU_NONE, EMU_CODE_SPACE, EMU_SFR_SPACE, EMU_XDATA_SPACE };
struct emu_fault {
    enum emu_reason reason;
    enum emu_space space;
    uint16_t pc, address;
    uint8_t opcode, opcode_valid, write, ie_access, taskfile_write, taskfile_value;
};
void emu_init(w1_cpu *s, const uint8_t *code, size_t size);
/* Returns EMU_OK or a trap, leaves CPU unchanged on trap. */
enum emu_reason emu_step(w1_cpu *s, struct emu_fault *fault);
enum emu_reason emu_step_profile(w1_cpu *s, struct emu_fault *fault, enum emu_profile profile);
/* Explicit controller context, not a physical interrupt map. */
enum emu_reason emu_step_context(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,unsigned irq_active);
/* CODE kinds: 0 unmapped, 1 supplied byte, 2 unknown mask ROM.
 * Optional 65536-byte map; native session owns all supplied bytes. */
enum emu_reason emu_step_mapped(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map);
/* Opt-in IE byte/bit latch at A8. IRQ mapping remains caller-owned. */
enum emu_reason emu_step_mapped_ie(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled);
/* Explicit experimental write-only taskfile opcode latch, AA or BA (0 disables). */
enum emu_reason emu_step_mapped_io(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch);
/* Experimental service readback: AB/BB read-only; FC..FF ordinary pointer latches.
 * Zero retains the strict legacy profile. No automatic transfer or SFR side effect. */
enum emu_reason emu_step_mapped_readback(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback);
/* Explicit service queue context: 96/9A/9B read-only, C4/C5 byte latches.
 * These are laboratory fixtures, not a physical selector or busy model. */
enum emu_reason emu_step_mapped_queue(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue);
/* Explicit service dispatch profile: context bytes 96/9A/9B become ordinary
 * latches, not physical bank selection. Queue profile remains read-only. */
enum emu_reason emu_step_mapped_dispatch(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch);
/* Explicit integrity fixture: write-only 8F=10 and read-only FB byte.
 * No CRC, timing or physical engine is inferred by the CPU. */
enum emu_reason emu_step_mapped_integrity(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity);
/* Explicit request gate fixture: write-only F2/F3 and 8F=03.
 * No physical integrity engine or automatic accept is modeled. */
enum emu_reason emu_step_mapped_gate(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate);
/* Explicit deferred service fixtures: B9 read-only, F5=04/0F writes.
 * No interrupt generation or physical readiness inferred. */
enum emu_reason emu_step_mapped_deferred(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred);
/* Explicit gate-tail write latches; exact PCs and values only. */
enum emu_reason emu_step_mapped_event(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred,unsigned service_event);
/* Explicit boot-only SFR latch observations: 0 strict, 1 W1b0, 2 W1b1, 3 W2, 4 W2 UART, 5 W2 UART + bounded AB00 dual DPTR, 6 adds exact DCEF UART.
 * These are PC/opcode-scoped byte latches, not UART/IRQ/clock semantics. */
enum emu_reason emu_step_mapped_startup(w1_cpu *s,struct emu_fault *fault,enum emu_profile profile,
                                unsigned irq_active,const uint8_t *map,unsigned ie_enabled,unsigned taskfile_latch,unsigned service_readback,unsigned service_queue,unsigned service_dispatch,unsigned service_integrity,unsigned service_gate,unsigned service_deferred,unsigned service_event,unsigned startup_latches);
#endif

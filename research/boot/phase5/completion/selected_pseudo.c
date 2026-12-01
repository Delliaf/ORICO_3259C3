/* Semantic sketches from hash-pinned W1 offsets, not buildable target firmware.
 * Names are provisional. XDATA and SFR functions abstract physical access;
 * no hardware operations, no claim of timing, interrupts or physical rails. */
#include <stdint.h>
#include <stdbool.h>
extern uint8_t xread(uint16_t), sfr_read(uint8_t), iram_read(uint8_t);
extern void xwrite(uint16_t,uint8_t), sfr_write(uint8_t,uint8_t);
extern bool bit_read(uint8_t);
extern void bit_write(uint8_t,bool), select_copy_callback(uint16_t);
extern void diagnostic(uint16_t), helper_270C(void), helper_5998(void), helper_9A62(void);
/* W1b0 1F0F, 4D17. */
void store_context_b0(void) {
    xwrite(0xF787,sfr_read(0x96)); xwrite(0xF786,sfr_read(0x97)); sfr_write(0x92,0x20);
}
/* W1b1 1F21..1F58; entry 1F13 is an additional prefix. */
void store_member_context_b1_suffix(void) {
    xwrite(0xF787,sfr_read(0x96)); xwrite(0xF786,0);
    for (unsigned i=0;i<4;i++) xwrite(0xF788+i,0);
    for (unsigned i=0;i<4;i++) xwrite(0xF78C+i,xread(0xF74C+i));
    sfr_write(0x9C,(uint8_t)(sfr_read(0x9C)+1));
}
/* W1b0 7DD1..7DF6, exact short-circuit order. */
void paired_status_gate(void) {
    if ((xread(0xF2FC) && xread(0xF211)) || (xread(0xF3FC) && xread(0xF311))) {
        diagnostic(0x3D8F); helper_5998(); helper_9A62();
    }
}
/* W1b1 1C14..1C69. No assumption about IRAM22/2A meaning. */
void copy_active_callback(void) {
    if (bit_read(0x28) && xread(0xF79F)) bit_write(9,true);
    if (!xread(0xFA9E)) return;
    if (iram_read(0x22) || iram_read(0x2A)) select_copy_callback(0x27BD);
    else {
        if (bit_read(6)) select_copy_callback(0x1D0E);
        if (bit_read(9)) {
            xwrite(0xFA07,0x18); bit_write(0x28,false); diagnostic(0x12F6);
            xwrite(0xFA11,0x18); xwrite(0xFBA0,xread(0xFBA0)&0x7F);
            helper_270C(); select_copy_callback(0x17E0);
        }
    }
    xwrite(0xFA9E,0x19);
}
/* W1b1 1D0E..1D5A. */
void copy_resume_callback(void) {
    if (!xread(0xFA9E)) return;
    if (iram_read(0x22) || iram_read(0x2A)) select_copy_callback(0x27BD);
    else if (bit_read(2)) {
        xwrite(0xD262,xread(0xFA05)); xwrite(0xFA05,0x80); xwrite(0xFC8A,0x32);
        if (!xread(0xFAA5)) {
            bit_write(6,false); xwrite(0xFA07,0x0B); diagnostic(0x1307); select_copy_callback(0x1C14);
        }
        xwrite(0xFA05,xread(0xD262));
    }
    xwrite(0xFA9E,0x19);
}
/* W1b1 2755..275C: computed target only; dispatch not modeled. */
uint16_t copy_callback_target(void) { return ((uint16_t)iram_read(0x1A)<<8)|iram_read(0x1B); }

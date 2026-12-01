/* Semantic sketches, not compilable firmware. W1 block-relative offsets.
 * Names describe observed behavior, never inferred electrical semantics.
 * A: exact local writes/control flow. B: interpretation of linked scheduler. */
void b0_reset_register_prefix(void) { /* A1B8..A1CA */
    XRAM[0xF0F4] = 1; XRAM[0xF1F4] = 1;
    XRAM[0xF2F4] = 0; XRAM[0xF3F4] = 0;
    /* reset then clears IRAM and D000..EFFF; see actual listing */
}
void b1_reset_register_prefix(void) { /* 22B2..22C6 */
    XRAM[0xFC3D] = 0xCF;
    XRAM[0xF0F4] = 1; XRAM[0xF1F4] = 1;
    XRAM[0xF2F4] = 1; XRAM[0xF3F4] = 1;
}
void b0_mode_dispatch(void) { /* A6A2.. */
    f_A7CA(); f_0006();
    switch (XRAM[0xFC02]) {
      case 0: f_8A40(); break; case 1: f_9A62(); break;
      case 2: f_93A2(); break; default: f_AD4D();
    }
}
void b1_mode_dispatch(void) { /* 2282.. */
    f_269A(); f_0006(); log_value(XRAM[0xFC02]);
    switch (XRAM[0xFC02]) {
      case 0: f_19B3(); break; case 1: f_1BBA(); break;
      case 2: f_1DF0(); break; default: f_2779();
    }
}
/* B: BE16 descriptor shape (0 callback, 2 next, 4 prev). */
void b0_dispatch_next(void) { /* 93C3..93EB, sketch not exact stack/flags */
    push_continuation(); EA = 0;
    set_iram_be16(0x2C, xram_be16(iram_be16(0x2C) + 2));
    EA = 1;
    jump_indirect(xram_be16(iram_be16(0x2C)));
}
void b0_callback_A0FB(void) { /* conditional candidate; no physical semantics */
    if (XRAM[0xF69D] != 0) {
        EA = 0; log_3D69(); XRAM[0xF300] = 0x93;
        XRAM[0xF3F4] = 0;
        if (XRAM[0xF311] != 0) XRAM[0xF3DC] = 0x81;
        f_598F(); /* sets EA and F69D=19 */
        set_iram_be16(0x3F, 0x7DC5);
    }
}
/* x86 host DLL 1.19.17.6, VA 10016680. Not firmware or a command implementation. */
bool parse_56x_standby_timer(int running_mode, const uint8_t response[48], int32_t *value) {
    if (running_mode == 0 || running_mode == 1 || running_mode == 3) return false;
    *value = response[0x0F] & 1 ? (int32_t)read_be32(response+0x14)/10 : 0;
    return true; /* assumes earlier read succeeded */
}

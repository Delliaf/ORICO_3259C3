/* Analytical pseudocode only; b0 decoded offsets; not compilable firmware.
 * Names describe software effects; hardware mappings and runtime context not proven.
 */
void dispatch_b3_b2(unsigned context) { /* AB27/AB39/AB4B */
    SFR[0x9B] = context; /* 0,1,2 */
    if (!XDATA[0xEA5B]) indirect_jump(BE16(SFR[0xB3], SFR[0xB2]));
}
void dispatch_14_15(void) { /* ABF1 */
    if (!XDATA[0xEA5B]) indirect_jump(BE16(IRAM[0x14], IRAM[0x15]));
}
void register_e792(void) { /* A87E; init ACD0 sets node callback ABF1 */
    if (!XDATA[0xE79C]) {
        EA = 0; XDATA[0xE79C] = 1;
        IRAM[0x4C] = 0xE7; IRAM[0x4D] = 0x92;
        call_97D7(); EA = 1;
        IRAM[0x14] = 0x99; IRAM[0x15] = 0xA2;
    }
}
void register_e7c2(void) { /* A61A */
    if (!XDATA[0xE7C9]) {
        EA = 0; XDATA[0xE7C9] = 1;
        IRAM[0x4C] = 0xE7; IRAM[0x4D] = 0xC2;
        call_97D7(); EA = 1;
        IRAM[0x5E] = 0x4C; IRAM[0x5F] = 0x1E;
        XDATA[0xF99F] = 0x3F;
    }
}
void unlink_e7c2(void) { /* A8EB */
    XDATA[0xFCDB] |= 0x80;
    EA = 0; XDATA[0xE7C9] = 0;
    IRAM[0x48] = 0xE7; IRAM[0x49] = 0xC2;
    call_9483(); EA = 1;
}
void wait_e7c9(void) { /* AD3A */
    if (!XDATA[0xE7C9]) call_9CB1();
}
void recovery_tail(void) { /* 9CB1; selected effects, helpers not expanded */
    EA = 0;
    /* call_57CE: writes ECAB + SFR96 = 0, returns EC8C + 6*SFR96 */
    set_iram_pair_48_49(call_57CE()); call_9483(); EA = 1;
    XDATA[0xFCD8] &= (unsigned char)~SFR[0xA6];
    XDATA[call_5801()] = 0; /* EBC6 + SFR96 */
    call_921A(); SFR[0xA1] = 0x80;
    XDATA[0xFDFA] = 0xC0; call_AD55(); /* E788 |= SFR A6 */
    A = 0x1F; call_587C(); XDATA[0xFDF4] = 0;
}

/* Analytical pseudocode only, not a buildable firmware.
 * W1 decoded offsets, 105.1.0.7. X[] models byte accesses, not actual MMIO.
 * No claim of physical rail power or complete callback/IRQ behavior.
 */
void event_prefix(unsigned i, bool busy) { // b0 59D3..59FB, b1 0FB3..0FD8
    if (X[0xFDDD] && X[0xFDDC] && !busy && X[0xFD50])
        X[X[0xFD11] ? 0xFDDD : 0xFDDC] = 1;
}
void generation_fragment(void) { // b0 5AE8..5B42; b1 1036..1090
    unsigned gen = X[0xFDF3], i = SFR96;
    if (gen == 1 || gen == 2) {
        print_byte(0x30 + gen);
        if (i < 3) { SFR97=0; X[0xFD45]=0x17;
            SFR97=1; X[0xFD08]=0x24; X[0xFD09]=0xE4; }
    } else if (gen == 3) {
        print_byte(0x33);
        if (i < 2) { SFR97=0; X[0xFD45]=0x17+i; }
    }
}
void reset_gate(void) { // b0 59FC..5A2D, logs omitted
    if (X[0xFDDD] && X[0xFDFC] && SFR_A3 == 0x73 && SFR_A2 == 0x06) {
        X[0xFDF4]=1; X[0xFC8C]=0x64; sub_9A62();
    }
}
void sub_9A62(void) { // b0: log @m srst, actual reset semantics unknown
    EA=0; X[0xFCD8]=0;
    for (SFR96=0; SFR96<4; ++SFR96)
        if (!X[0xFD56] && X[0xFDB8]) X[0xFCD8] |= SFR_A6;
    sub_9FD7(); sub_AA22(); // vendor labels pwr dev on, pwr hst on
    X[0xFC38]=0; X[0xFC02]=2; X[0xFC3C]=0x60;
    for (;;) {} // 9A9F; actual watchdog/hardware outcome unknown
}
void callback_7306_prefix(void) {
    if (X[0xFDA1]) { sub_73D3(); return; } // tail jump in original
    sub_9FD7();
    if (SFR96==3) sub_A939(); // pwr hst off, SFR97 toggling only in examined fragment
    // Remaining original code is not represented here.
}

/* Analytical IR, not recompilable firmware. W1 decoded offsets, 105.1.0.7.
 * Physical semantics and reset retention not established. */
void b0_A189(void) {
    if (XDATA[0xFDA1] != 0) goto b0_8FB7;
    call_921A();
    if (XDATA[0xFCD8] & SFR[0xA6]) goto b0_8FB7;
    if (XDATA[0xFDFE] != 0) goto b0_985B;
    SFR[0xAB] = 0x80;
    XDATA[0xFD17] = 4;
    SFR[0xA3] = 0x91; SFR[0xA2] = 0x1A;
}
void b0_9CBF_fragment(void) { XDATA[0xFCD8] &= (uint8_t)~SFR[0xA6]; }
void b1_1BE8_tail(void) {
    log_1A6F();
    SFR[0x97] = 0;
    XDATA[0xF047] &= 0x7F;
    XDATA[0xF147] &= 0x7F;
    if (SFR[0xE6] == 3) XDATA[0xF247] &= 0x7F;
    XDATA[0xFC38] = 0; XDATA[0xFC02] = 2; XDATA[0xFC3C] = 0x60;
    for (;;) {} /* actual instruction at 1C12, not a suggested change */
}
void b1_0369_fragment(void) {
    log_caller(); BIT[0x06] = 1;
    XDATA[0xFCD7] = 0x4A; XDATA[0xFCD8] = 0x4D; DPTR = 0xFCD9;
}

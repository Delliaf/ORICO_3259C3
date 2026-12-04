/* Manually reconstructed, non-compilable pseudocode. W1 offsets; W2 CPU addresses.
 * Device-specific MMIO semantics unknown. No firmware changes or executable patch. */
void w1b0_irq_9012(void) {
    save_acc_b_dptr_psw(); PSW=0x08;
    XDATA[0xfc17]=SFR[0xe6];
    if (XDATA[0xfc3b]) call_A58C();
    if (XDATA[0xf7f0]) call_3572();
    if (XDATA[0xf3f0]) {SFR[0x96]=3; call_59D3();}
    if (XDATA[0xf0f0]) {SFR[0x96]=0; call_59D3();}
    if (XDATA[0xf1f0]) {SFR[0x96]=1; call_59D3();}
    R7=XDATA[0xfc17]; restore_psw_dptr_b_acc(); RETI();
}
void w1b1_irq_1CBF(void) {
    save_acc_b_dptr_psw(); PSW=0x08;
    XDATA[0xfc17]=0;
    if (XDATA[0xf7f0]) call_0016();
    if (XDATA[0xf0f0]) {SFR[0x96]=0; call_0FB3();}
    if (XDATA[0xf1f0]) {SFR[0x96]=1; call_0FB3();}
    if (XDATA[0xf2f0]) {SFR[0x96]=2; call_0FB3();}
    R7=XDATA[0xfc17]; restore_psw_dptr_b_acc(); RETI();
}
void w2_save_callback_DCA2(uint8_t hi,uint8_t lo) {
    BIT[0x15]=1; XDATA[0x3422]=hi; XDATA[0x3423]=lo;
}
void w2_restore_callback_DA0E(void) {
    BIT[0x15]=0; IRAM[0x68]=XDATA[0x3422]; IRAM[0x69]=XDATA[0x3423];
}
void w2_vbus_D2DB(void) {
    if (BIT[0x15]) {w2_restore_callback_DA0E(); log_char_DCD9(0x24);}
    else {IRAM[0x68]=0xbb; IRAM[0x69]=0x21; log_char_DCD9(0x40);}
}
void w2_vbus_D53F(void) {
    if (BIT[0x10]) return;
    call_DF21(); log_char_DCD9(0x7a); XDATA[0x346c]=0;
    call_D4EF(); call_DDC2(); XDATA[0x7cdc]=1;
    IRAM[0x68]=0xc4; IRAM[0x69]=0x28;
}
void w2_D4EF(void) {
    if (BIT[0]) {if (XDATA[0x346c]) call_D48A(); else call_CC4F();}
    tail_CD42();
}
void w2_DC55(void) { SFR[0xe8]=2; NOP(); BIT[0xa8]=0; NOP(); BIT[0xaf]=0; NOP(); }
void w2_002E(void) {if (BIT[0]) SFR[0xe8]=3; else BIT[0xa8]=1; BIT[0xaf]=1;}

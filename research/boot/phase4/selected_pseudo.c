/* W01 phase4 selected pseudocode, research only. X[] describes observed XDATA effects,
 * NOT runnable firmware. Hardware semantics/side effects, exact ABI and timing unknown.
 * Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f.
 */
/* W2 CPU CC4F..CC6E, vendor diagnostic label u3_enter_iddq_all */
void u3_enter_iddq_all_observed(void) {
    if (!(X[0x7280] & 0x20)) {
        X[0x7072] &= 0xFC;
        X[0x7280] |= 0x20;
        unknown_DDAE();
        log_code_pointer(0xAFBB);
    }
}
/* W2 CPU D0D9..D0F1 */
void u3_exit_iddq_all_observed(void) {
    unknown_DDAE();
    log_code_pointer(0xAFCD);
    X[0x7072] |= 0x03;
    X[0x7280] &= 0xDF;
}
/* W2 CPU D8C3..D8D2; reads/writes must not be collapsed in a hardware model */
void usb_ctrl_7072_sequence(void) {
    X[0x7072] |= 0x03;
    X[0x7072] &= 0xFC;
    X[0x7072] |= 0x03;
}
/* W1 bank0 offset 844B..84E2. Names describe evidence, not actual pin specification. */
void gpio_bonding_check_observed(void) {
    X[0xFB03]=6;
    X[0xFB08]=0x13;
    unsigned char saved3=X[0xFA06], saved8=X[0xFA13];
    X[0xFA06]=0; X[0xFA13]=0; X[0xFC8A]=0x32;
    log_code_pointer(0x8610); log_code_pointer(0x862D);
    print_value(X[0xFBFF]); print_char(' ');
    if ((X[0xFBFF]&3)!=3) {
        log_code_pointer(0x863C); halt_at_849E();
        return; /* observed self-loop, not a real return */
    }
    log_code_pointer(0x865B);
    print_value(X[0xFAA6]); print_char(' ');
    print_value(X[0xFAB3]); print_char(' ');
    if (X[0xFAA6] || X[0xFAB3]) {
        log_code_pointer(0x866B); halt_at_84D4();
        return; /* observed self-loop */
    }
    X[0xFA06]=saved3; X[0xFA13]=saved8;
}
/* W1 bank0 offset 921A..926A, g led s / sts=.
 * SFR96 is context index, not proven port number. Lookup tables may change asynchronously.
 * Repeat reads rather than caching values if emulating actual hardware ordering.
 */
void led_status_observed(unsigned char index) {
    log_code_pointer(0x868D); print_index(index); log_code_pointer(0x8697);
    print_value(X[0xEBC6+index]);
    if (X[0xEBC6+index]==0) {
        X[0xFA00+X[0xEC86+index]]=9;
    } else if (X[0xEBC6+index]==1) {
        X[0xFA00+X[0xEC86+index]]=8;
    } else {
        X[0xFA00+X[0xEC86+index]]=9;
    }
    X[0xFA00+X[0xECA4+index]]=9;
}

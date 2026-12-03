/* W01 phase3 — explanatory pseudo-C, not buildable or a patch.
 * Addresses are W1 decoded offsets, or W2 CPU addresses as marked.
 * XRAM and SFR are distinct. Physical semantics unknown. */

/* W1 b0 93C3, b1 1E0F. Actual fragment pushes self as continuation. */
void callback_dispatch_model(void) {
    push_return_address(self);
    EA = 0;
    current_node = xram_be16(current_node + 2);
    EA = 1;
    tail_jump(xram_be16(current_node));
}

/* W1 b0 9FD7: vendor label pwr dev on; not proven rail control. */
void vendor_dev_on_label(void) {
    serial_log_at(0x3DE7);
    uint8_t saved = SFR[0x97];
    if (XRAM[0xFC03] != 0x60) {
        SFR[0x97] = 1;
        XRAM[0xF041] &= 0xBF;
        XRAM[0xF141] &= 0xBF;
    }
    SFR[0x97] = 0;
    XRAM[0xF047] &= 0x7F;
    XRAM[0xF147] &= 0x7F;
    SFR[0x97] = saved;
}

/* W1 b0 A939, AA22: original labels are evidence, not GPIO polarity. */
void vendor_hst_off_label(void) {
    serial_log_at(0x3DC5);
    uint8_t saved = SFR[0x97];
    SFR[0x97] = 0;
    if (XRAM[0xFC03] != 0x60) SFR[0x97] = 1;
    SFR[0x97] = saved;
}
void vendor_hst_on_label(void) {
    serial_log_at(0x3DB8);
    uint8_t saved = SFR[0x97];
    if (XRAM[0xFC03] != 0x60) SFR[0x97] = 1;
    SFR[0x97] = 0;
    SFR[0x97] = saved;
}

/* W1 b0 95A5: supplemental entry; caller not proven. */
void vendor_s1_mode_label(void) {
    if (!XRAM[0xF69D]) return;
    EA = 0;
    if (!(XRAM[0xF2FC] && XRAM[0xF211]) && !(XRAM[0xF3FC] && XRAM[0xF311])) {
        serial_log_at(0x3D7C);
        XRAM[0xF100] = 0x93;
        XRAM[0xF1F4] = 0;
        if (XRAM[0xF111]) XRAM[0xF1DC] = 0x81;
    }
    EA = 1; XRAM[0xF69D] = 0x19;
    callback_3f40 = 0x7DC5;
}

/* W2 CPU D903: read and derive flags; physical pin/polarity unknown. */
bool vbus_sample_candidate(void) {
    bit07 = !(XRAM[0x0002] & 0x10);
    CY = bit07;
    return CY;
}

/* W2 CPU B899: strings vbus_debounce_1/0 refer to this path. */
void vbus_debounce_callback_candidate(void) {
    if (XRAM[0x7E27] == 0) {
        if (vbus_sample_candidate()) {
            call_DD40(); call_D735();
            callback_6869 = 0xD53F;
            return;
        }
        call_DDAE(); serial_log_at(0xC598);
        callback_6869 = 0xD2DB;
    } else if (!vbus_sample_candidate()) {
        call_DDAE(); serial_log_at(0xC5AC);
        callback_6869 = 0xD2DB;
    }
}

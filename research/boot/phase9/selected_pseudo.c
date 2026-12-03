/* Analytical pseudocode only; original code effects, not deployable firmware.
 * Baseline 105.1.0.7 Window2, phase9. XDATA addresses; hardware semantics uncertain. */
/* 8A2E (prefix): tag-only lookup, stop before A2DA. */
int find_tag_prefix(void) {
    X[0x4233]=3; X[0x3FE2]=0;
    if (!X[0x78E0]) return -1;
    for (int i=0;i<32;i++) {
        X[0x351A]=i; X[0x7806]=i;
        X[0x351B]=X[0x780D]>>5;
        if ((X[0x780C]&1) && X[0x7905]==X[0x780F] && X[0x7906]==X[0x780E]) return i;
    }
    X[0x351A]=32; return -1;
}
/* A6DA: tag+LUN, result 0/8. */
void find_tag_lun(void) {
    X[0x4233]=3; X[0x3FE2]=0;
    for (int i=0;i<32;i++) {
        X[0x7806]=i;
        if ((X[0x780C]&1) && X[0x7906]==X[0x780E] && X[0x7905]==X[0x780F] && (X[0x780D]>>5)==X[0x7908]) {
            X[0x3FE2]=8; return;
        }
    }
}
/* 7391: gated subpath only; excludes other IRQ branches/register preservation. */
void event_snapshot(void) {
    if ((X[0x7000]&1) && (X[0x7018]&2)) {
        X[0x7018]=2;
        for(int j=0;j<4;j++) X[0x4B00+j] |= X[0x634C+j];
        X[0x4B04]=X[0x7096]; X[0x4B05]=X[0x7097]; X[0x78E4]=0x40;
    }
}
/* B8D0 local FLUSH continuation selection; no claim of disk persistence. */
void flush_snapshot_gate(void) {
    if (X[0x7098]&1) {
        snapshot_CC8E();
        if ((X[0x343A]&0xE1)==0x40) callback_6C6D=0xD883;
        else {X[0x3414]|=0x40; callback_6C6D=0xCBAD;}
    } else if (X[0x7E2D]==0) {X[0x3414]|=0x20; callback_6C6D=0xCBAD;}
}

/* Manually reconstructed effects; not firmware source; X is synthetic XDATA.
 * Addresses are W1 offsets, physical register roles unknown. */
void b0_restore_pad_config(void) { /* A009..A039 */
    X[0xFB20]=0;
    if (SFR_E6==2 || SFR_E6==3) {
        unsigned pad = SFR_E6==2 ? 0x0C : 0x0E;
        X[0xFB0F]=pad; X[0xEC88+SFR_E6-2]=pad;
        X[0xFA00+pad]=9;
    }
    X[0xFB0D]=0x0D;
    X[0xFA0A]=X[0xFCD2]; X[0xFA0B]=X[0xFCD3];
    X[0xFA10]=X[0xFCD4]; X[0xFA02]=X[0xFCD1]; X[0xFA12]=X[0xFCD0];
}
void b1_indexed_pad_write(void) { /* 14C3..14D3; index range not proven */
    X[0xFA00+2u*X[0xF787]]=0x0A;
}
void b0_conditional_pad13(void) { /* A480..A4A6 */
    if (X[0xF19F]) {
        X[0xFA0D]=(X[0xF211] || X[0xF311]) ? 0x18 : 0x08;
        X[0xF19F]=0x0A;
    }
}
void b1_pair(unsigned base, unsigned state_addr) { /* 2450..2474 */
    if (!X[state_addr]) { X[base]=8; X[base+1]=0x18; }
    else X[base]=0x18;
}
/* Actual copy-start path 17FF..1858 is tested with two stubs; not complete
 * reconstructed copy operation. Keep hardware helpers and error semantics. */

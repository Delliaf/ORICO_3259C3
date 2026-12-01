/* Descriptive low-level pseudocode, NOT compilable firmware or patch.
 * X[] and BIT[] denote observed XDATA/bit accesses; SFR mapping not proven.
 * Original fragment offsets: W2 CPU addresses; W1 decoded offset only.
 */
void record_table_init_B10B(void) {
    for (unsigned i=0; i<64; i++) {
        unsigned p=0x3FE3+8*i;
        X[p]=0; X[p+1]=0xFF; X[p+4]=0;
    }
    X[0x4B07]=0xFF;
}
void record_select_6DBB(void) {
    unsigned p=0x3FE3+8*(X[0x7808]&31);
    store_be16_X(0x3FE0,p);
    if (X[p]) { X[p+4]=1; p+=0x100; store_be16_X(0x3FE0,p); }
    X[p]=1; X[p+1]=X[0x7806]; X[p+4]=0;
    X[p+2]=X[0x780F]; X[p+3]=X[0x780E];
    if (BIT[0x1A]) { BIT[0x1B]=1; IRAM[0x3C]=IRAM[0x3D]=IRAM[0x3E]=IRAM[0x3F]=0; }
    /* Original next instruction waits on 7043 bit0; not simulated. */
}
void xdata_copy_AB00(unsigned dst, unsigned src, uint8_t count) {
    bool ea=EA; EA=0;
    /* Original uses DPTR0/1 and SFR86=0/1, count=0 means 256. */
    unsigned n=count?count:256;
    while(n--) X[dst++]=X[src++];
    SFR[0x86]=0; EA=ea;
}
void stage_C27D(void) {
    irq_save_D4B3(); X[0x7018]=0x21;
    xdata_copy_AB00(0x6300,0x342C,12);
    X[0x6310]=8; X[0x6311]=0; X[0x6312]=X[0x3513]; X[0x6313]=0x27;
    irq_restore_D724();
}
void snapshot_CC8E(void) {
    irq_save_D4B3(); xdata_copy_AB00(0x342C,0x6300,16);
    X[0x343C]=X[0x6312];
    for(unsigned i=0;i<19;i++) X[0x6300+i]=0;
    X[0x7018]=0x21; irq_restore_D724();
}
void response_8D26(uint8_t response,uint8_t hi,uint8_t lo) {
    X[0x3518]=response; X[0x3519]=hi; X[0x351A]=lo; irq_disable_DC55();
    unsigned p;
    if(BIT[0]) { X[0x5074]=lo; X[0x5075]=hi; p=0x5400; }
    else { X[0x0068]=8; p=0x1480; }
    X[p]=4; X[p+1]=0; X[p+2]=hi; X[p+3]=lo;
    X[p+4]=0; X[p+5]=0; X[p+6]=0; X[p+7]=response;
    if(BIT[0]) X[0x5037]=0x80; else X[0x006B]=0;
    irq_enable_002E();
}
/* Snapshot semantics for original IRQ 7391 (DEB4 and C98E are separate). */
void irq_7391_body(void) {
    uint8_t global=X[0x7000]; if(global&0x80) sub_DEB4();
    if(!(global&1)) return;
    uint8_t events=X[0x7018];
    if(events&0x80) { X[0x7018]=0x80; if(IRAM[0x34]==3) { sub_C98E(); if(BIT[0x7D]) {BIT[0x7C]=1; BIT[0x75]=1;} } }
    if(events&2) { X[0x7018]=2; for(unsigned i=0;i<4;i++) X[0x4B00+i]|=X[0x634C+i]; X[0x4B04]=X[0x7096]; X[0x4B05]=X[0x7097]; X[0x78E4]=0x40; }
    if(events&8) {X[0x7018]=8; X[0x78E3]=0x40;}
}
/* W1 b0/b1 event prefix; busy predicate differs, actual status semantics unknown. */
void w1_event_prefix(bool busy) {
    if (X[0xFDDD] && X[0xFDDC] && !busy && X[0xFD50])
        X[X[0xFD11]?0xFDDD:0xFDDC]=1;
}

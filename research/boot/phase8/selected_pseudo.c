/* Analytical pseudocode only; not compilable firmware. W2 CPU addresses,
 * baseline 105.1.0.7. XDATA is synthetic byte-addressed memory in tests.
 * Do not change the original state machine or assume physical delivery. */
#define RECORD(i) (0x3fe3u + 8u*(i))
/* 6841..68C9, entered with index i and pointer to main record;
 * exact byte effects for +0==3, not entire hardware path. */
void release_main_fragment(unsigned i) {
    unsigned p=RECORD(i);
    if (X[p] != 3) return;
    X[p]=0; X[p+1]=0xff;
    X[0x4b08]=i>>3; X[0x4b09]=1u<<(i&7);
    irq_gate_DC55();
    X[0x4b00+(i>>3)] &= ~(1u<<(i&7));
    irq_enable_002E();
    if (X[p+4]) copy_8_bytes_AB00(p,p+0x100);
    X[0x78e5]=0x80;
}
/* C685 first byte with pending events, FF if none. */
unsigned first_event_byte(void) {
    for (unsigned i=0;i<4;i++) if (X[0x4b00+i]) return i;
    return 0xff;
}
/* A178 exact priority; CCAC sets result and error flags. */
void status_error_fragment(unsigned status,unsigned error,unsigned bit02) {
    unsigned code;
    if (status&0x80) code=0x2c;
    else if (status&0x20) code=0x26;
    else if (!(status&1)) return;
    else if (error&0x80) code=0x2b;
    else if (error&0x40) code=bit02?0x15:0x23;
    else if (error&0x20) code=0x20;
    else if (error&0x10) code=0x03;
    else if (error&0x08) code=0x27;
    else if (error&0x04) code=0x28;
    else if (error&0x02) code=0x01;
    else code=0x2e;
    CCAC(code);
}
/* D16B local completion bookkeeping: only zero flag permits result clearing. */
void completion_bookkeeping(void) {
    if (IRAM[0x42]==0) CCAC(0);
    DC01(); BIT[0x14]=BIT[0x11]=BIT[0x16]=0;
    IRAM[0x54]=0xdf; IRAM[0x55]=0x5e;
}

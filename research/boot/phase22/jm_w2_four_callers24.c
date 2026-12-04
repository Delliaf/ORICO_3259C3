/* W01 Phase24W: bounded original W2 four remaining D4B3 direct callsites.
 * These functions model ordered XDATA accesses in isolated synthetic context.
 * Callers must separately execute / check the D4B3 + DC55 + D724 IE/E8 gate.
 * Does not imply real IRQ, DMA ownership, or SCSI/USB completion. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
static void copy_xdata(uint16_t from,uint16_t to,uint8_t n){
    uint8_t i,x;
    for(i=0;i<n;++i){x=R(from+i);W(to+i,x);}
}
static void zero_xdata(uint16_t to,uint8_t n){
    uint8_t i;
    for(i=0;i<n;++i)W(to+i,0u);
}
/* C27D: DED0, 12-byte AB00 copy, header with dynamic 3513 owner. */
void jm_c27d_stage(void){
    uint8_t owner;
    W(0x7018u,0x21u);
    copy_xdata(0x342cu,0x6300u,12u);
    W(0x6310u,8u);W(0x6311u,0u);
    owner=R(0x3513u);W(0x6312u,owner);W(0x6313u,0x27u);
}
/* CC8E reverses AB00 direction: 6300..630F -> 342C..343B, unlike C27D.
 * Then copy 6312 -> 343C BEFORE D3CD zeros old 6300..6312. */
void jm_cc8e_stage(void){
    uint8_t owner;
    copy_xdata(0x6300u,0x342cu,16u);
    owner=R(0x6312u);W(0x343cu,owner);
    zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);
    W(0x7018u,0x21u);
}
/* D211: D3CD initialization, then 04 0F 27 in 6311..6313. */
void jm_d211_stage(void){
    zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);
    W(0x7018u,0x21u);
    W(0x6311u,4u);W(0x6312u,15u);W(0x6313u,0x27u);
}
/* D5ED: same D3CD, but 6311 stays ZERO; 0F 27 in 6312..6313. */
void jm_d5ed_stage(void){
    zero_xdata(0x6300u,16u);zero_xdata(0x6310u,3u);
    W(0x7018u,0x21u);
    W(0x6312u,15u);W(0x6313u,0x27u);
}

/* Original W2 short 673B path after initial 4-byte AB00 copy.
 * This is a bounded semantic model of XDATA writes, not hardware DMA.
 * The common 12-byte descriptor and D4B3/DC55/D724 are modeled separately.
 */
#include <stdint.h>
extern void jm_xwrite(uint16_t,uint8_t);
#define W jm_xwrite
void jm_short_submit_preset(uint8_t port1){
    uint16_t p=port1?0x5044u:0x0104u;
    W(p+0u,0);W(p+1u,0x64u);W(p+2u,0);W(p+3u,0);
}
void jm_short_final_enable(uint8_t port1){
    if(port1){W(0x5050u,0x52u);}
    else{W(0x008au,0xa0u);W(0x0084u,0xffu);}
}

/* Original W2 B2EA/B30E bounded data staging between D4B3 and D724.
 * No status delivery, DMA or actual interrupt producer is modeled.
 */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
void jm_b2ea_stage(void){
    uint8_t i,a;
    W(0x7018u,0x21u);
    for(i=0;i<12u;i++){a=R((uint16_t)(0x342cu+i));W((uint16_t)(0x6300u+i),a);}
    W(0x6310u,8u);W(0x6311u,0);W(0x6312u,0x0fu);W(0x6313u,0x27u);
}

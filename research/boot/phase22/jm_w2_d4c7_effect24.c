/* W01 Phase24R: original D4C7 callback, separate from D4B3.
 * These are four ordered isolated-XDATA writes; not external ACK proof.
 */
#include <stdint.h>
extern void jm_xwrite(uint16_t,uint8_t);
void jm_d4c7_effect(void){
    jm_xwrite(0x632cu,0x0cu);
    jm_xwrite(0x632fu,0u);
    jm_xwrite(0x632cu,0u);
    jm_xwrite(0x632fu,0u);
}

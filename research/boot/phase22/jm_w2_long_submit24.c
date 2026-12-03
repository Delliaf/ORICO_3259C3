/* Bounded original W2 0x67B5..0x67D8 command-staging path.
 * Encodes only observed MOVX writes, not controller acceptance/completion. */
#include <stdint.h>
extern void jm_xwrite(uint16_t,uint8_t);
#define W jm_xwrite
void jm_long_submit(uint8_t port1){
    W(0x637c,0);
    W(0x637d,port1?0x58:0x11);
    W(0x637e,0);
    W(0x637f,0);
    if(port1)W(0x5051,0x75);
    else W(0x007a,0x80);
    W(0x6387,port1?3:1);
}

/* Original W2 local taskfile setup and non-data completion contracts.
 * Logical XDATA only: interrupt guard and UART are not modeled here. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
uint16_t jm_setup(uint16_t entry, uint8_t *state){
    uint8_t i;
    for(i=0;i<18;i++)W(0x342c+i,0);
    switch(entry){
    case 0xce0f: W(0x342e,0xef);W(0x342f,7);break;
    case 0xd0a7: W(0x342e,0xe1);break;
    case 0xd042: W(0x342e,0xef);W(0x342f,2);break;
    case 0xc922: W(0x342e,0xb0);W(0x342f,0xd8);W(0x3431,0x4f);W(0x3432,0xc2);break;
    case 0xc8fe: W(0x342e,0xef);W(0x342f,3);W(0x342c,R(0x345e)|0x40);break;
    default: return 0;
    }
    if(entry==0xce0f || entry==0xd0a7){W(0x7e2d,30);*state=2;}
    else W(0x7e2d,5);
    return 0xdd9a;
}
uint16_t jm_setup_submit(void){
    uint8_t i;W(0x7018,0x21);
    for(i=0;i<12;i++){uint8_t v=R(0x342c+i);W(0x6300+i,v);}
    W(0x6310,8);W(0x6311,0);W(0x6312,R(0x3513));W(0x6313,0x27);
    return 0xb8d0;
}
uint16_t jm_setup_poll(void){
    uint8_t i;
    if(R(0x7098)&1){
        for(i=0;i<16;i++){uint8_t v=R(0x6300+i);W(0x342c+i,v);}
        W(0x343c,R(0x6312));
        for(i=0;i<19;i++)W(0x6300+i,0);
        W(0x7018,0x21);
        if((R(0x343a)&0xe1)==0x40)return 0xd883;
        W(0x3414,R(0x3414)|0x40);return 0xcbad;
    }
    if(R(0x7e2d))return 0xb8d0;
    W(0x3414,R(0x3414)|0x20);return 0xcbad;
}

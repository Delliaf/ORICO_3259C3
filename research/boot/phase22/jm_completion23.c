/* Logical W1 completion producer steps, not physical ATA status or IRQ ABI. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void token(uint8_t a,uint16_t v){T(a,v>>8);T(a+1,v);}
static uint16_t gettoken(uint8_t a){return ((uint16_t)S(a)<<8)|S(a+1);}
void jm_fd_completion_turn(void){
    uint8_t m;
    T(0x96,X(0xec85));
    if(!X(0xfd11)||X(0xfdfe)||X(0xfd38))token(0x41,0xad99);
    switch(gettoken(0x41)){
    case 0xabe1:
        W(0xec0f,0xf0);token(0x41,0x83b0);W(0xfd98,10);break;
    case 0x83b0:
        if(!X(0xfd98)||S(0xe1))break;
        m=X(0xec83);
        if(m==2||m==4)W(0xfda5,1);
        T(0xda,S(0x96));T(0xdb,X(0xec26)?15:0);
        W(0xfd34,8);(void)X(0xf9f3);
        if(X(0xf9e0)){
            m=X(0xec83);
            switch(m){
            case 1:token(0x41,0xa430);break;
            case 2:case 3:W(0xebfe,0);token(0x41,0x8c1a);break;
            case 4:W(0xf89d,0xfa);token(0x41,0x8839);break;
            case 5:token(0x41,0xa91f);break;
            default:token(0x41,0xad99);break;
            }
        }else if(X(0xf9e1)||X(0xf9e2)){
            m=X(0xec0f);
            if(m)W(0xec0f,m-1);else token(0x41,0xad99);
        }
        W(0xf9f2,1);break;
    case 0xa430:
        if(X(0xfd38))token(0x41,0xad99);
        else if(!X(0xfdcb))token(0x41,X(0xfdc3)&&!X(0xfdca)?0xadab:0xad99);
        break;
    default:break; /* caller must stop on unimplemented or terminal states */
    }
}
void jm_f7_completion_turn(void){
    uint8_t m;
    T(0x9a,X(0xeb56));T(0x9b,X(0xeb40));
    if(X(0xeaab))token(0x54,0xada9);
    switch(gettoken(0x54)){
    case 0x89c3:
        m=X(0xeb29);if(m==2)W(0xf7ac,1);
        switch(m){
        case 1:W(0xf709,0x80);T(0xb1,9);token(0x54,0xa7aa);break;
        case 2:case 3:W(0xf721,0xc0);W(0xf709,0x80);T(0xb1,X(0xeb6f)|(m==2?0x41:0x51));token(0x54,0x9920);break;
        case 4:case 6:W(0xf89f,m==6?6:0);token(0x54,0x96c4);break;
        case 7:token(0x54,0xa3b8);break;
        case 8:token(0x54,0x92bc);break;
        default:token(0x54,0xada9);break;
        }break;
    case 0xa7aa:
        if(!X(0xf7cb))token(0x54,X(0xf7c3)&&!X(0xf7ca)?0xada8:0xada9);
        break;
    default:break;
    }
}

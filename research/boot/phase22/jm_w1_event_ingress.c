#include "jm_w1_event_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void put16(uint16_t a,uint16_t v){W(a,v>>8);W(a+1,v);}
static void direct16(uint8_t a,uint16_t v){T(a,v>>8);T(a+1,v);}
static uint16_t get16(uint16_t a){uint16_t hi=X(a);return (hi<<8)|X(a+1);}
static void insert(uint16_t cursor,uint16_t node){
    uint16_t next;
    direct16(0x4c,node);
    put16(node+2,cursor);next=get16(cursor+4);
    put16(node+4,next);put16(next+2,node);put16(cursor+4,node);
}
static void event9356(void){
    if(X(0xf8e2)){W(0xf7ab,1);W(0xf8e2,1);return;}
    if(X(0xf7c8)&&!X(0xf8c8))W(0xf7a8,1);
    else{
        if(X(0xf8c8)){
            W(0xf7a9,1);
            if(X(0xf705)==S(0x9b)&&!X(0xf704)){W(0xf702,0);T(0xc6,1);}
        }
        W(0xf774,1);
    }
    W(0xf8e1,1);
}
/* 7D0C; real software queue publisher selected by 67A2. */
static void event7d0c(uint16_t cursor){
    if(!X(0xfc3a)&&X(0xf8f5)==15&&!(S(0x80)&4)){
        W(0xfcd5,X(0xfcd5)|1);W(0xfc38,0xd1);
    }
    if(X(0xe7ae)){
        insert(cursor,0xe7a8);W(0xf8f0,0);return;
    }
    W(0xe7b5,X(0xf8f5));
    if(X(0xf8e2)){
        W(0xfd34,1);W(0xe7ae,1);insert(cursor,0xe7a2);
        direct16(0x4e,0x467d);W(0xf8e2,1);return;
    }
    if(X(0xfdc8)&&!X(0xf8c8)){
        if(!(S(0x80)&4)||X(0xfd36)){
            W(0xe7ae,1);insert(cursor,0xe7a2);direct16(0x4e,0x9d22);
        }else{W(0xfd34,2);W(0xf932,1);}
        W(0xe7e5,0);
    }else{
        W(0xfd34,1);W(0xf932,1);
        if(S(0x80)&4)W(0xe7e5,X(0xf8c8));
    }
    W(0xf8e1,1);
}
/* 67A2; common tail acknowledgment paths retain D1, D2, D3 values. */
static void event67a2(uint16_t cursor){
    if(X(0xf8f2)){
        if(X(0xf8e1)&&(X(0xf8a0)||X(0xe7e5))&&!X(0xf8f5)){
            W(0xe7e5,X(0xf8c8));W(0xf8e1,1);return;
        }
        if(X(0xf8e2)||X(0xf8e1)){
            if(X(0xf8a1)){event7d0c(cursor);return;}
            if(X(0xf8a3)){event9356();return;}
            W(0xf8e2,1);W(0xf8e1,1);return;
        }
        if(X(0xf8e0)){
            W(0xf8e0,1);if(!X(0xf893))T(0xd1,0x89);return;
        }
        if(X(0xf8e7)){
            if((X(0xf8f5)==15&&X(0xfcf0))||!X(0xfc3a))W(0xfd34,0x40);
            else T(0xd3,2);
            T(0xd1,0);W(0xf8e7,1);return;
        }
        if(X(0xf8ea)){T(0xd3,2);T(0xd1,9);W(0xf8ea,1);return;}
    }else{
        if(X(0xf8e3)||X(0xf8e5)||X(0xf8e6)){
            if(S(0xd2)<4)W(0xfd34,1);
            else{T(0x9b,X(0xf705));T(0x9a,X(0xf704));W(0xf774,1);}
            T(0xd1,8);T(0xd2,0x68);return;
        }
        if(X(0xf8e0)){
            W(0xf8e0,1);
            if(S(0xd2)<4?X(0xfda5):X(0xf7ac))return;
            T(0xd1,0x89);return;
        }
        if(X(0xf8e7)){
            if(X(0xfcf0))W(0xfd34,0x40);else T(0xd3,2);
            T(0xd1,0);W(0xf8e7,1);return;
        }
        if(X(0xf8ea)){T(0xd3,2);T(0xd1,9);W(0xf8ea,1);return;}
    }
    W(0xf800,0);W(0xf800,0x8f);
}
void jm_w1_irq0_event(uint16_t cursor){
    uint8_t ctx;
    W(0xf737,X(0xf8ff));T(0x9a,0);
    if(X(0xf8f3)){
        W(0xf774,1);ctx=S(0x9b);
        if(!(X(0xeb70+ctx)&0x70)&&X(0xf730)){
            T(0xf5,1);W(0xf8e2,1);
        }else event9356();
        if(!X(0xf7e4)){W(0xeaac+2u*ctx,0);W(0xeaad+2u*ctx,0);W(0xea5d+ctx,0);}
    }else if(X(0xf8f0)){
        W(0xfc17,S(0xd2));event67a2(cursor);(void)X(0xfc17);
    }
    (void)X(0xf737);
    /* Actual constant read from CODE974B is 10h. */
    if(X(0xfbe1)&0x10){
        W(0xfbe1,X(0xfbe1)&0xef);W(0xfbd4,255);
        if(X(0xfbdc)&1){
            if(X(0xf2fc)&&X(0xf211))W(0xfbe0,X(0xfbe0)|0x10);
            else W(0xfcd9,0x80);
        }
    }
}
uint8_t jm_w1_irq13_prefix(uint16_t cursor){
    W(0xfc17,S(0xe6));
    if(X(0xfc3b)){
        if(!X(0xe7b7)){
            W(0xe7b7,1);insert(cursor,0xe7af);direct16(0x50,0x930a);W(0xf69c,10);
        }
        W(0xfc3b,0x81);
    }
    if(X(0xf7f0))return 1;
    if(X(0xf3f0)){T(0x96,3);return 2;}
    if(X(0xf0f0)){T(0x96,0);return 3;}
    if(X(0xf1f0)){T(0x96,1);return 4;}
    (void)X(0xfc17);return 0;
}
uint8_t jm_w1_initial_task(uint16_t current){
    if(current!=0xac0f&&current!=0xa0fb)return 2;
    if(!X(0xf69d))return 0;
    if(current==0xac0f){W(0xf69d,0);direct16(0x3f,0xa0fb);}
    else{
        T(0xa8,S(0xa8)&0x7f);
        W(0xf300,0x93);W(0xf3f4,0);
        if(X(0xf311))W(0xf3dc,0x81);
        T(0xa8,S(0xa8)|0x80);W(0xf69d,0x19);direct16(0x3f,0x7dc5);
    }
    return 1;
}

/* Bounded original W2 status construction and scheduling (A58D).
 * Memory callbacks are logical simulation interfaces, not hardware access.
 * Assumes explicit immediate-ready engine observation on the admitted path.
 */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
extern uint8_t jm_cread(uint16_t);
extern uint8_t jm_foreground_ready(uint8_t);
extern uint8_t jm_status_ready(uint8_t);
extern uint8_t jm_engine_busy(void);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground;uint8_t logical,error,flag20,flag24;} jm_status;
static void copy(uint16_t dst,uint16_t src,uint8_t n){uint8_t i,a;for(i=0;i<n;i++){a=R(src+i);W(dst+i,a);}}
static void clear(uint16_t dst,uint8_t n){uint8_t i;for(i=0;i<n;i++)W(dst+i,0);}
uint8_t jm_status_prepare(jm_status*s){
    uint8_t a,b,hi,lo,n,i;
    if(!jm_foreground_ready(s->flag20&1u)||!jm_status_ready(s->flag20&1u)||jm_engine_busy())return 0;
    W(0x5051,0x80);s->flag24&=0xbf;W(0x4b0d,0);W(0x4b0e,0xff);
    if(!(s->flag24&0x20)&&!(s->flag20&4)){
        if(s->flag20&1)W(0x50ec,4);else{a=R(0x0082);W(0x0082,(a&0x3f)|0x40);}
    }
    clear(0x4b10,16);W(0x4b10,3);hi=R(0x35d1);lo=R(0x35d2);W(0x4b12,hi);W(0x4b13,lo);W(0x4b16,s->error?2:0);
    a=R(0x3488u+s->logical);
    if(a){
        clear(0x3a00,128);W(0x3a00,0x70);W(0x3a07,0x0a);
        a=R(0x3488u+s->logical);W(0x3a02,jm_cread(0x5bebu+3u*a));W(0x3a0c,jm_cread(0x5becu+3u*a));
        a=R(0x3488u+s->logical);W(0x3a0d,jm_cread(0x5bedu+3u*a));
        for(i=0;i<4;i++){a=R(0x4c0bu+i);W(0x3a03u+i,a);}
        for(i=0;i<4;i++){a=R(0x4c0fu+i);W(0x3a08u+i,a);}
        W(0x341c,0);W(0x341d,18);copy(0x4b20,0x3a00,48);
        hi=R(0x341c);lo=R(0x341d);W(0x4b1e,hi);W(0x4b1f,lo);
    }else{W(0x4b1e,0);W(0x4b1f,0);}
    /* A001 always generates length 0 or 18 on stable memory fixtures. */
    (void)R(0x4b1f);(void)R(0x4b1e);n=(uint8_t)(R(0x4b1f)+16);
    if(s->flag20&1){
        hi=R(0x4b12);lo=R(0x4b13);W(0x5074,lo);W(0x5075,hi);
        W(0x7028,n);W(0x7029,0);W(0x5061,n);W(0x5062,0);W(0x5051,0x17);W(0x7026,2);
        while(R(0x7026)&1u){} W(0x4c44,0);
    }else{W(0x0068,n);copy(0x1480,0x4b10,(uint8_t)((n+3u)&0xfcu));W(0x006b,0);}
    if(s->logical<15)W(0x3488u+s->logical,0);
    a=R(0x4b0c);W(0x4b0c,a&0xfe);
    hi=R(0x4b12);lo=R(0x4b13);W(0x780a,lo);W(0x780b,hi);
    a=R(0x781b);if(!(a&0x20)){a=R(0x781b);W(0x7806,a&31);}
    a=R(0x780d)>>5;W(0x78e0,0x80);b=R(0x41e3u+a);W(0x41e3u+a,(uint8_t)(b-1));
    if(R(0x780c)&2)W(0x78e1,0x80);
    W(0x780c,0);W(0x780d,0xff);W(0x780e,0xff);W(0x780f,0xff);W(0x7808,31);
    s->foreground=0xb974;return 1;
}

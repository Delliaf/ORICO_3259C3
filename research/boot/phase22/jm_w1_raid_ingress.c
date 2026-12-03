#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void copy(uint16_t dst,uint16_t src){W(dst,X(src));}
static void reverse_copy(uint16_t dst,uint16_t src,uint8_t n){
    uint8_t j;for(j=0;j<n;++j)copy(dst-j,src+j);
}
static void put16(uint16_t dst,uint16_t v){W(dst,v>>8);W(dst+1,v);}
static uint16_t get16(uint16_t a){uint16_t hi=X(a);return (hi<<8)|X(a+1);}
static void length(uint16_t n){W(0xfc84,n);W(0xfc85,n>>8);}
static void dstptr(uint16_t p){T(0xfe,p);T(0xff,p>>8);}
static void srcptr(uint16_t p){T(0xfc,p);T(0xfd,p>>8);}
static void increment_record_counter(uint8_t ctx){
    uint16_t p=0xeab8+4u*ctx;
    uint32_t v=0;uint8_t j;
    for(j=0;j<4;++j)v=(v<<8)|X(p+j);
    ++v;
    for(j=0;j<4;++j){W(p+j,v>>24);v<<=8;}
}
static void enqueue(uint16_t cursor,uint16_t node){
    uint16_t next;
    put16(node+2,cursor);next=get16(cursor+4);
    put16(node+4,next);put16(next+2,node);put16(cursor+4,node);
}
static void begin_raid(uint16_t root,uint16_t completion){
    W(0xea63,0);W(0xea60,0);
    T(0xa8,S(0xa8)&0x7f);W(0xeb60,1);
    enqueue(root,0xeae7);
    T(0xa8,S(0xa8)|0x80);
    T(0x56,0x83);T(0x57,0x11);T(0x14,completion>>8);T(0x15,completion);
}
static void pack_descriptor(uint8_t i,uint8_t k,uint16_t source,uint16_t tail,uint8_t fill,uint8_t tail_enable){
    uint16_t dest=0xe5a4+60u*k;
    uint8_t j,pos=0,used=0,field,sel,v;
    W(0xec18,0xe5);W(0xec19,0xa4);W(0xec19,dest);W(0xec18,dest>>8);
    for(j=0;j<60;++j)W(dest+j,j<40?32:fill);
    while(used<40){
        v=X(source+pos++);
        if(!v){if(pos>1){W(dest+(used^1),32);++used;}break;}
        W(dest+(used^1),v);++used;
    }
    for(field=0;field<3;++field){
        while(pos<123){
            v=X(source+pos++);if(!v)break;
            sel=X(0xeae4+i);
            if(field==sel&&used<40){W(dest+(used^1),v);++used;}
        }
        if(field==X(0xeae4+i))break;
    }
    if(tail_enable)for(j=0;j<20;++j)copy(dest+40+j,tail+j);
}
uint8_t jm_w1_create_raid(uint16_t packet,uint16_t root,uint16_t source,uint16_t tail,uint8_t fill,uint8_t tail_enable){
    uint8_t i,n=0,k,j,v;uint16_t p;
    if(X(0xeb60))return 0;
    W(0xe785,1);
    for(i=0;i<6;++i){
        p=packet+16+16u*i;v=X(p);if(!v)continue;
        W(0xebc0+n,v);copy(0xeb4f+n,p+1);copy(0xea98+n,p+2);
        copy(0xeb37+n,p+4);copy(0xeac6+n,p+5);
        copy(0xeaa0+2u*n,p+6);copy(0xea9f+2u*n,p+7);
        reverse_copy(0xebaa+4u*n,p+8,4);reverse_copy(0xea0f+4u*n,p+12,4);++n;
    }
    W(0xeb61,n);
    for(i=0;i<3;++i){
        p=packet+0x150+32u*i;if(!X(p))continue;
        k=(uint8_t)(2u*X(p+4));W(0xeb3d+i,k);
        k=X(0xeb3d+i)|X(p+5);W(0xeb3d+i,k);
        copy(0xeae4+i,p+1);copy(0xea2b+i,p+2);copy(0xeb26+i,p+3);
        copy(0xeafa+2u*i,p+6);copy(0xeaf9+2u*i,p+7);
        reverse_copy(0xea03+4u*i,p+12,4);
        copy(0xeb86+2u*i,p+10);copy(0xeb85+2u*i,p+11);
        reverse_copy(0xeaf0+4u*i,p+20,4);
        for(j=0;j<8;++j)copy(0xeb8b+8u*i+j,p+24+j);
        k=X(0xeb3d+i);
        if(!X(0xec10+k)){W(0xec81,i);pack_descriptor(i,k,source,tail,fill,tail_enable);}
    }
    if(!n||n>6){W(packet+11,4);return 1;}
    copy(0xeba6,packet+12);if(!(X(0xfc31)&8))W(0xeba6,1);
    begin_raid(root,0xa23f);return 2;
}
uint8_t jm_w1_collect_raid_members(uint8_t ctx){
    uint8_t slot,n=0,valid=1,v;
    uint16_t p;
    W(0xea49+2u*ctx,0);W(0xea4a+2u*ctx,0);
    T(0x9c,0);
    for(slot=0;slot<X(0xf7df);++slot){
        if(X(0xf786))W(0xea4a+2u*ctx,X(0xea4a+2u*ctx)|S(0xbe));
        if(X(0xf780)){
            if(X(0xf781)&&(X(0xf7dc)&15)!=slot)valid=0;
            T(0x96,X(0xf787));
            W(0xebc0+n,X(0xfda9)|0x22);
            copy(0xeb37+n,0xf787);copy(0xeac6+n,0xf786);
            W(0xea9f+2u*n,0);W(0xeaa0+2u*n,0);
            W(0xeb4f+n,ctx);W(0xea98+n,slot);
            if(S(0xc9)==2)W(0xebc0+n,X(0xebc0+n)&0xdf);
            ++n;
        }else if(!X(0xf781)){
            if(X(0xf7a3)){
                W(0xf781,1);W(0xe78c,X(0xe78c)|S(0xb6));
                p=(uint16_t)(0xde00+512u*ctx+64u*slot)|1;
                dstptr(p);length(64);increment_record_counter(ctx);
            }else valid=0;
        }
        v=(uint8_t)(slot+1);T(0x9c,v);
    }
    W(0xeb61,n);return valid;
}
uint8_t jm_w1_modify_raid(uint16_t packet,uint16_t root){
    uint8_t ctx,flags,j;
    T(0xf1,0);
    if(X(0xfca2)||X(0xe7c9)||X(0xeb60))return 0;
    ctx=X(packet+12);T(0x9b,ctx);
    if(!S(0xb9)||!jm_w1_collect_raid_members(ctx)){T(0xc6,1);W(packet+11,4);return 1;}
    flags=X(packet+13);
    if(flags&1){srcptr(packet+16);T(0xe5,64);length(60);}
    if(flags&2)for(j=0;j<8;++j)copy(0xeb05+8u*ctx+j,packet+0x50+j);
    if(X(packet+13)&4){W(0xf790,5);copy(0xf794,packet+0x58);copy(0xf795,packet+0x59);}
    if(X(packet+13)&8){
        copy(0xeb21+2u*ctx,packet+0x5a);copy(0xeb20+2u*ctx,packet+0x5b);
    }
    W(0xeba6,0);begin_raid(root,0x9dc7);return 2;
}

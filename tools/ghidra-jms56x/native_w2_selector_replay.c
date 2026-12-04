/* Local original W2 byte-selector and post-PIO callers, native ABI15.
 * Synthetic RAM and UART readiness; no IRQ, device I/O or reset claim. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint8_t code[0xdf65];
static unsigned key, nread, nwrite, ncode, nstep, cases, total_read,total_write,total_code,total_step;
static char trace[16384];static size_t used;
static void event(char type,unsigned pc,unsigned a,unsigned v){
    int n=snprintf(trace+used,sizeof trace-used,"%c%04X:%04X:%02X,",type,pc,a,v);
    assert(n>0 && (size_t)n<sizeof trace-used);used+=(size_t)n;
}
static unsigned pc_now,mode;
static int rd(void *ctx,uint16_t a,uint8_t *v){
    (void)ctx;
    if(mode==1 && a==0x35df)*v=(uint8_t)key;
    else if(mode==2 && a>=0x347a && a<=0x347d){
        unsigned values[]={key,key^0x55,key^0xaa,255-key};*v=(uint8_t)values[a-0x347a];
    }else return 1;
    event('X',pc_now,a,*v);nread++;return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){(void)ctx;(void)a;(void)v;return 1;}
static unsigned word(w1_cpu *s,unsigned a){return direct_get(s,a)|((unsigned)direct_get(s,a+1)<<8);}
static unsigned target(unsigned p,unsigned k){
    for(;p+3<sizeof code;p+=3){
        if(!code[p]&&!code[p+1])return ((unsigned)code[p+2]<<8)|code[p+3];
        if(code[p+2]==k)return ((unsigned)code[p]<<8)|code[p+1];
    }assert(0);return 0;
}
static void run(FILE *f,unsigned m,unsigned k,unsigned bank,unsigned sp,unsigned ie){
    key=k;mode=m;nread=nwrite=ncode=nstep=0;used=0;trace[0]=0;
    w1_cpu s;emu_init(&s,code,sizeof code);s.pc=m==0?0x246a:m==1?0x48ea:0x2439;
    s.xread=rd;s.xwrite=wr;
    for(unsigned i=0;i<256;i++)s.iram[i]=(uint8_t)(i*17+k);
    direct_put(&s,0xe0,(uint8_t)k);direct_put(&s,0xf0,0x53);
    direct_put(&s,0xd0,(uint8_t)(bank*8));direct_put(&s,0x81,(uint8_t)sp);
    direct_put(&s,0xa8,(uint8_t)ie);direct_put(&s,0x98,0x50);direct_put(&s,0x99,0);
    direct_put(&s,0x82,0x34);direct_put(&s,0x83,0x12);
    direct_put(&s,0x84,0x54);direct_put(&s,0x85,0x76);direct_put(&s,0x86,0);
    unsigned polls=0, stop=target(m==1?0x48f1:0x246d,k);
    for(;nstep<4096;){
        pc_now=s.pc;unsigned addr=0,op=code[s.pc];
        if(s.pc==0xdcd9 && ++polls>k%3){direct_put(&s,0x98,direct_get(&s,0x98)|2);polls=0;}
        if(op==0x93){addr=(word(&s,0x82)+direct_get(&s,0xe0))&65535;assert(addr<sizeof code);}
        struct emu_fault fault;enum emu_reason reason=emu_step_mapped_startup(&s,&fault,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4);
        if(reason!=EMU_OK){fprintf(stderr,"trap m=%u k=%u pc=%04X reason=%u address=%04X\n",m,k,pc_now,reason,fault.address);assert(0);}
        nstep++;
        if(op==0x93){assert(direct_get(&s,0xe0)==code[addr]);event('C',pc_now,addr,code[addr]);ncode++;}
        if(pc_now==0xdce1){event('U',pc_now,0x99,direct_get(&s,0x99));nwrite++;}
        if(pc_now==0x5aad)break;
    }
    assert(nstep<4096&&s.pc==stop&&direct_get(&s,0x81)==sp&&direct_get(&s,0xe0)==0&&word(&s,0x82)==stop&&direct_get(&s,0xa8)==ie);
    assert(nread==(m==0?0:m==1?1:5)&&nwrite==(m==2?26:0));
    fprintf(f,"%u|%u|%u|%u|%u|%04X|%u|%02X%02X%02X%02X%04X%04X%02X%02X%02X%02X|",m,k,bank,sp,ie,s.pc,nstep,direct_get(&s,0xe0),direct_get(&s,0xf0),direct_get(&s,0xd0),direct_get(&s,0x81),word(&s,0x82),word(&s,0x84),direct_get(&s,0x86),direct_get(&s,0xa8),direct_get(&s,0x98),direct_get(&s,0x99));
    for(unsigned i=0;i<256;i++)fprintf(f,"%02X",s.iram[i]);
    fprintf(f,"|%s\n",trace);cases++;total_step+=nstep;total_code+=ncode;total_read+=nread;total_write+=nwrite;
}
int main(int argc,char **argv){
    assert(argc==3);FILE *f=fopen(argv[1],"rb");assert(f&&fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);fclose(f);
    f=fopen(argv[2],"wx");assert(f);
    for(unsigned m=0;m<2;m++)for(unsigned k=0;k<256;k++)run(f,m,k,k%4,k&4?0xaf:0x5f,k&8?0x85:5);
    unsigned keys[]={0,28,31,32,55,98,127,140,157,161,191,194,200,239,254,255};
    for(unsigned i=0;i<sizeof keys/sizeof keys[0];i++)for(unsigned j=0;j<2;j++)run(f,2,keys[i],(i+j*2)%4,j?0xaf:0x5f,j?0x85:5);
    assert(!fclose(f));printf("W2_SELECTOR_NATIVE_PASS cases=%u steps=%u code=%u xdata=%u uart=%u\n",cases,total_step,total_code,total_read,total_write);
}

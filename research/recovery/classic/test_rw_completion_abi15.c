/* W05: native original READ/WRITE completion and split status observations.
 * No host transmission, physical lane mapping, or simulated success event.
 * Run original scheduler until 6A93 (before asynchronous event dispatch). */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint16_t a;uint8_t v,w;} event;
typedef struct {uint8_t x[65536];event t[2048];unsigned n,reads,peak;uint8_t first,second;} fixture;
static int ok(unsigned a){
 return a==0x7096||a==0x7097||a==0x7098||a==0x6387||a==0x7019||
 a==0x5050||a==0x5051||a==0x5054||a==0x5056||a==0x8a||a==0x7a||a==0x6920||
 a==0x3513||a==0x3514||a==0x351e||a==0x351f||a==0x632c||a==0x632f||
 (a>=0x3488&&a<=0x3496)||a==0x50e5||a==0x50e6||a==0x6b||a==0x7b||
 a==0x7026||a==0x714c||a==0x4b0c||a==0x4b0d||a==0x4b0e||a==0x50ec||a==0x82||
 (a>=0x4b10&&a<=0x4b5f)||(a>=0x3a00&&a<=0x3a7f)||(a>=0x1480&&a<=0x14cf)||
 a==0x35d1||a==0x35d2||a==0x341c||a==0x341d||(a>=0x4c0b&&a<=0x4c12)||a==0x4c43||a==0x4c44||
 a==0x5074||a==0x5075||a==0x7028||a==0x7029||a==0x5061||a==0x5062||a==0x68||
 (a>=0x7806&&a<=0x780f)||a==0x781b||a==0x78e0||a==0x78e1||
 (a>=0x41e3&&a<=0x41ea)||a==0x3fcf||a==0x50e2||a==0x502f||a==0x8b;
}
static void rec(fixture *f,unsigned a,unsigned v,unsigned w){assert(f->n<2048);f->t[f->n++]=(event){a,v,w};}
static int rd(void *ctx,uint16_t a,uint8_t *v){
 fixture *f=ctx;if(!ok(a))return -1;
 if(a==0x7096){assert(f->reads<2);*v=f->reads++?f->second:f->first;}
 else *v=f->x[a];
 rec(f,a,*v,0);return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!ok(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static void init(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned mode,unsigned first,unsigned second,unsigned err,unsigned dir,unsigned active,unsigned prior,unsigned lane){
 emu_init(c,code,0xdf65);c->ctx=f;c->xread=rd;c->xwrite=wr;
 direct_put(c,0x81,0x6f);direct_put(c,0xd0,rb<<3);direct_put(c,0xa8,0x80);
 c->iram[0x34]=3;c->iram[0x40]=7;c->iram[0x41]=2;c->iram[0x42]=prior;c->iram[0x47]=14;c->iram[0x51]=1;
 c->iram[0x58]=0xdf;c->iram[0x59]=0x58;c->iram[0x5c]=0xab;c->iram[0x5d]=0xd3;
 c->iram[0x6c]=0xdf;c->iram[0x6d]=0x5d;
 bit_put(c,0,mode);bit_put(c,0x0f,1);bit_put(c,0x7b,1);bit_put(c,2,dir);
 f->first=first;f->second=second;f->x[0x7097]=err;f->x[0x7098]=1;
 f->x[0x6387]=active;f->x[0x7019]=0xe9;f->x[0x5056]=0x91;f->x[0x3513]=0x66;
 f->x[0x348f]=prior?0x26:0;f->x[0x3488]=0x55;
 f->x[0x35d1]=0x12;f->x[0x35d2]=0x34;f->x[0x780d]=lane<<5;
 f->x[0x41e3]=9;f->x[0x41ea]=11;f->x[0x50e5]=1;f->x[0x50e6]=8;
 f->x[0x6b]=0x80;f->x[0x7b]=1;
}
static unsigned cb(w1_cpu *c){return c->iram[0x5c]*256u+c->iram[0x5d];}
static unsigned run(w1_cpu *c,unsigned budget,unsigned end){
 struct emu_fault fault;unsigned n=0;unsigned sp=direct_get(c,0x81);c->pc=0x6a76;push_pc(c,0xeff0);
 while(c->pc!=end&&n<budget){
  enum emu_reason rc=emu_step_mapped_ie(c,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
  if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;fixture *f=c->ctx;unsigned now=direct_get(c,0x81);if(now>f->peak)f->peak=now;
 }
 if(c->pc==end)assert(direct_get(c,0x81)==sp+2);
 return n;
}
static void turn(w1_cpu *c,unsigned long long *steps){*steps+=run(c,4000,0x6a93);assert(c->pc==0x6a93);}
static void unwind(w1_cpu *c){/* return from actual tail before next invocation */
 struct emu_fault f;unsigned n=0;
 while(c->pc!=0xeff0&&n++<100){
  if(emu_step_mapped_ie(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1)!=EMU_OK){fprintf(stderr,"unwind trap %04x/%04x/%d\n",f.pc,f.address,f.reason);exit(2);}
 }
 assert(c->pc==0xeff0&&direct_get(c,0x81)==0x6f);
}
static unsigned classify(unsigned s,unsigned e,unsigned d){
 if(s&128)return 0x2c;
 if(s&32)return 0x26;
 if(!(s&1))return 0;
 if(e&128)return 0x2b;
 if(e&64)return d?0x15:0x23;
 if(e&32)return 0x20;
 if(e&16)return 3;
 if(e&8)return 0x27;
 if(e&4)return 0x28;
 if(e&2)return 1;
 return 0x2e;
}
static void compare(w1_cpu c[2],fixture f[2],unsigned experimental,unsigned changed){
 assert(c[0].pc==c[1].pc&&direct_get(&c[0],0x81)==direct_get(&c[1],0x81));
 if(!changed){
  assert(!memcmp(c[0].sfr,c[1].sfr,128));
  unsigned sp=direct_get(&c[0],0x81),peak=f[0].peak>f[1].peak?f[0].peak:f[1].peak;
  assert(f[1].peak<=f[0].peak);
  for(unsigned i=0;i<256;i++)if(!experimental||i<=sp||i>peak)assert(c[0].iram[i]==c[1].iram[i]);
  assert(f[0].n==f[1].n&&f[0].reads==f[1].reads&&!memcmp(f[0].x,f[1].x,65536));
  for(unsigned i=0;i<f[0].n;i++)assert(f[0].t[i].a==f[1].t[i].a&&f[0].t[i].v==f[1].t[i].v&&f[0].t[i].w==f[1].t[i].w);
 }else{
  assert(f[0].reads==f[1].reads&&f[1].peak<=f[0].peak);
  /* Whole XDATA outside the documented error/response buffers and
     response length fields must remain equal. No other recovery edits. */
  for(unsigned a=0;a<65536;a++)if(!(a==0x348f||(a>=0x4b10&&a<=0x4b5f)||(a>=0x3a00&&a<=0x3a7f)||
    (a>=0x1480&&a<=0x14cf)||a==0x341c||a==0x341d||a==0x7028||a==0x5061||a==0x68))assert(f[0].x[a]==f[1].x[a]);
  /* Exact ordered bus prefix through both status observations and error byte.
     Later local sense construction intentionally diverges. */
  unsigned i=0;
  for(;i<f[0].n;i++){event a=f[0].t[i],b=f[1].t[i];assert(a.a==b.a&&a.v==b.v&&a.w==b.w);
    if(a.a==0x7097&&!a.w)break;}
  assert(i<f[0].n);
  assert(f[1].t[i+1].a==0x348f&&f[1].t[i+1].w&&f[1].t[i+1].v==0x2b);
 }
}
static void load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");assert(f&&fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(!fclose(f));}
int main(int argc,char **argv){
 assert(argc==3||argc==4);unsigned experimental=argc==4;unsigned latch=experimental&&!strcmp(argv[3],"latch");static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
 const unsigned ss[][2]={{0,0},{16,16},{0x41,0x40},{0x41,0},{0,0x41},{0x41,0x41},{0x40,0},{0x80,0x20},{0x20,0x80},{0x40,0x40},{0x41,16},{0,0x40}};
 const unsigned errs[]={0,0x40,0x80};
 unsigned long long pairs=0,good=0,check=0,recovery_good=0,changed_good=0,active_good=0,blocked=0,fixed=0,overrides=0,candidate_good=0,candidate_check=0,candidate_recovery_good=0,steps=0,wait=0,tail=0,hold=0;
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned m=0;m<2;m++)
 for(unsigned i=0;i<sizeof ss/sizeof ss[0];i++)for(unsigned e=0;e<3;e++)for(unsigned d=0;d<2;d++)
 for(unsigned ac=0;ac<2;ac++)for(unsigned pr=0;pr<2;pr++)for(unsigned l=0;l<2;l++){
  fixture f[2]={0};w1_cpu c[2];unsigned first=ss[i][0],second=ss[i][1],reject=(first&0xe1)!=0x40;
  unsigned ec=reject?classify(second,errs[e],d):0,expected=ec?ec:pr?0x26:0;
  unsigned status=expected?2:0,lane=l?7:0;unsigned fallback=experimental&&reject&&!ec&&(!latch||!pr);
  for(unsigned v=0;v<2;v++){
   unsigned want=v&&fallback?0x2b:expected,st=want?2:0;
   const uint8_t *code=image[v]+0x10000+0x20000*b;
   init(&c[v],&f[v],code,rb,m,first,second,errs[e],d,ac,pr,lane);
   turn(&c[v],&steps);
   assert(cb(&c[v])==0xa58d&&f[v].reads==1+reject&&f[v].x[0x348f]==want&&c[v].iram[0x42]==!!want);
   if(reject&&ac)assert(bit_get(&c[v],0x10)&&f[v].x[0x6387]==0&&c[v].iram[0x6c]==0xdb&&c[v].iram[0x6d]==0x3a);
   /* Complete unchanged tail without invoking standby (gate bit1A is zero). */
   unwind(&c[v]);
   turn(&c[v],&steps);
   if(!reject&&ac){assert(cb(&c[v])==0xa58d&&f[v].x[0x6387]==1&&f[v].x[0x348f]==expected);continue;}
   assert(cb(&c[v])==0xb974&&f[v].x[0x4b16]==st&&f[v].x[0x4b12]==0x12&&f[v].x[0x4b13]==0x34);
   assert(f[v].x[0x4b1f]==(want?18:0)&&f[v].x[0x348f]==0&&f[v].x[0x3488]==0x55);
   if(want){
    unsigned a=0x5beb+((3*want)&255);
    assert(f[v].x[0x4b20]==0x70&&f[v].x[0x4b22]==code[a]&&f[v].x[0x4b2c]==code[a+1]&&f[v].x[0x4b2d]==code[a+2]);
   }
   assert(f[v].x[0x41e3]==9-(lane==0)&&f[v].x[0x41ea]==11-(lane==7));
   assert(f[v].x[m?0x7028:0x68]==16+(want?18:0));
  }
  compare(c,f,experimental,fallback);pairs++;fixed+=fallback&&!expected;overrides+=fallback&&expected;if(!reject&&ac){blocked++;continue;}good+=!status;check+=!!status;candidate_good+=f[1].x[0x4b16]==0;candidate_check+=f[1].x[0x4b16]==2;candidate_recovery_good+=reject&&f[1].x[0x4b16]==0;recovery_good+=reject&&!status;
  changed_good+=reject&&!status&&first!=second;active_good+=reject&&!status&&ac;
 }
 /* Link clear and not-ready independently verify actual callback behavior. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned link=0;link<2;link++){
  fixture f[2]={0};w1_cpu c[2];for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,1,0x41,0,0,0,0,0,7);
   bit_put(&c[v],0x7b,link);f[v].x[0x7098]=0;
   turn(&c[v],&steps);assert(f[v].reads==0&&cb(&c[v])==(link?0xabd3:0xa58d));
   assert(f[v].x[0x348f]==(link?0:0x2b));if(link)assert(f[v].n==1&&f[v].t[0].a==0x7098&&!f[v].t[0].w);
  }compare(c,f,experimental,0);wait++;
 }
 /* Real B974 callback follows a locally constructed response. No USB ack
    inferred from returned routine or from the synthetic status read. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned busy=0;busy<2;busy++){
  fixture f[2]={0};w1_cpu c[2];for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,1,0x41,0,0,0,0,0,7);
   turn(&c[v],&steps);unwind(&c[v]);turn(&c[v],&steps);unwind(&c[v]);
   assert(f[v].x[0x4b16]==(v&&experimental?2:0)&&cb(&c[v])==0xb974);
   f[v].x[0x50e2]=busy?1:0;unsigned n=run(&c[v],180,0x6a93);steps+=n;
   assert(cb(&c[v])==0x551c&&f[v].x[0x3fcf]==0xff);
   if(busy){assert(n==180&&c[v].pc>=0xb994&&c[v].pc<=0xb9a1&&(f[v].x[0x502f]&128));}
   else assert(c[v].pc==0x6a93);
   assert(f[v].x[0x4b16]==(v&&experimental?2:0));
  }compare(c,f,experimental,experimental);if(busy)hold++;else tail++;
 }
 printf("{\"response_pairs\":%llu,\"local_good\":%llu,\"local_check_condition\":%llu,\"recovery_good\":%llu,\"changed_status_good\":%llu,\"active_recovery_good\":%llu,\"blocked_response_pairs\":%llu,\"wait_link_pairs\":%llu,\"b974_return_pairs\":%llu,\"b974_stall_pairs\":%llu,\"fixed_local_good_pairs\":%llu,\"prior_error_overrides\":%llu,\"candidate_good\":%llu,\"candidate_check_condition\":%llu,\"candidate_recovery_good\":%llu,\"counted_instructions_both\":%llu}\n",pairs,good,check,recovery_good,changed_good,active_good,blocked,wait,tail,hold,fixed,overrides,candidate_good,candidate_check,candidate_recovery_good,steps);
 return 0;
}

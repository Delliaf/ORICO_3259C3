/* Native W2 original scheduler, post-transfer fixture only. Distinguish
 * sampled header rejection from synthetic accepted parser; no physical DMA. */
#define main older_completion_matrix
#include "test_rw_completion_abi15.c"
#undef main
static int permitted(unsigned a){
 return (a>=0x3424&&a<=0x343d)||(a>=0x3600&&a<0x3a00)||
 (a>=0x637c&&a<=0x637f)||(a>=0x4c00&&a<=0x4c07)||
 (a>=0x3e08&&a<=0x3e13)||(a>=0x3f18&&a<=0x3f37)||
 (a>=0x4cfe&&a<=0x4d03)||(a>=0x4d76&&a<=0x4d7b)||(a>=0x7a00&&a<=0x7a0f)||
 a==0x3513||a==0x3464||a==0x6387||a==0x3414||a==0x3415||a==0x34f7||
 a==0x345d||a==0x345e||a==0x3fa6||a==0x3fa7||a==0x3fa9||a==0x3faa||
 a==0x3ef8||a==0x3ef9||a==0x3f00||a==0x3f01||a==0x3f08||a==0x3f09||a==0x3f10||a==0x3f11;
}
static int read_cb(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!permitted(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;}
static int write_cb(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!permitted(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static unsigned callback(w1_cpu *c){return c->iram[0x6c]*256u+c->iram[0x6d];}
static void setcb(w1_cpu *c,unsigned v){c->iram[0x6c]=v>>8;c->iram[0x6d]=v;}
static unsigned slot(fixture *f,unsigned i){return f->x[0x3424+2*i]*256u+f->x[0x3425+2*i];}
static unsigned long long steps,uart,waits;
static void turn_native(w1_cpu *c){
 unsigned sp=direct_get(c,0x81),budget=20000;
 enum emu_profile profile=callback(c)==0x5ccb?EMU_DUAL_DPTR_EXPERIMENTAL:EMU_FLAT;
 assert(direct_get(c,0x86)==0);c->pc=0x7cc0;
 while(c->pc!=0x7ced&&budget--){
  struct emu_fault f;
  if(c->pc==0xdcd9){
   assert(profile==EMU_FLAT);
   direct_put(c,0x98,0x50);
   for(unsigned i=0;i<2;i++){
    assert(emu_step_mapped_startup(c,&f,profile,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(emu_step_mapped_startup(c,&f,profile,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(c->pc==0xdcd9);steps+=2;waits+=2;
   }
   direct_put(c,0x98,0x52);
  }
  unsigned before=c->pc,byte=rn_get(c,7);
  enum emu_reason rc=emu_step_mapped_startup(c,&f,profile,0,NULL,1,0,0,0,0,0,0,0,0,4);
  if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d cb=%04x\n",f.pc,f.address,rc,callback(c));exit(2);}
  if(before==0xdce1){assert(direct_get(c,0x98)==0x50&&direct_get(c,0x99)==byte);uart++;}
  steps++;fixture *x=c->ctx;unsigned now=direct_get(c,0x81);if(now>x->peak)x->peak=now;
 }
 assert(c->pc==0x7ced&&direct_get(c,0x81)==sp);
}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
 const unsigned words[]={0x0000,0x0001,0x0400,0x0401,5400,7200,0xffff};
 unsigned pairs=0,valid=0,observed_reject=0,bit_reject=0,initial=0,word_reads=0,rpm_access=0,parser_runs=0;
 for(unsigned bank=0;bank<2;bank++)for(unsigned rb=0;rb<4;rb++)for(unsigned ctx=0;ctx<2;ctx++)
 for(unsigned scenario=0;scenario<4;scenario++)for(unsigned rpm=0;rpm<sizeof words/sizeof words[0];rpm++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],images[v]+0x10000+0x20000*bank,rb,1,0x40,0x40,0,0,0,0,ctx);
   c[v].xread=read_cb;c[v].xwrite=write_cb;c[v].iram[0x47]=14;c[v].iram[0x34]=scenario==3?1:2;
   c[v].iram[0x68]=0xdf;c[v].iram[0x69]=0x58;bit_put(&c[v],0x10,1);bit_put(&c[v],0x0f,0);
   setcb(&c[v],0xc452);f[v].x[0x3513]=ctx;direct_put(&c[v],0x98,0x50);
   turn_native(&c[v]);assert(callback(&c[v])==0xa11d&&c[v].iram[0x45]==1&&slot(&f[v],0)==0x5ccb);
   /* External payload fixture AFTER staging, not an actual accepted DMA. */
   setcb(&c[v],0xb907);f[v].x[0x6387]=0;f[v].x[0x3464]=0;f[v].x[0x34f7]=1;
   f[v].x[0x3600]=scenario==1?0x22:scenario==2?0x44:0x40;
   f[v].x[0x3604]=scenario==1?0x78:0x8c;f[v].x[0x3605]=scenario==1?0:0x73;
   f[v].x[0x36af]=0x40;f[v].x[0x36ad]=4;f[v].x[0x36b0]=0x40;f[v].x[0x36b1]=0x40;
   f[v].x[0x3752]=1;f[v].x[0x37b2]=words[rpm]&255;f[v].x[0x37b3]=words[rpm]>>8;
   for(unsigned i=0;i<6;i++)f[v].x[0x36c8+i]=(7814037168ULL>>(8*i))&255;
   for(unsigned i=0;i<4;i++)f[v].x[0x4c00+i]=0xa0+i;
   turn_native(&c[v]);assert(callback(&c[v])==0xd883);
   turn_native(&c[v]);assert(callback(&c[v])==0x5ccb&&c[v].iram[0x45]==0);
   unsigned at=f[v].n;turn_native(&c[v]);parser_runs++;
   for(unsigned j=at;j<f[v].n;j++){unsigned a=f[v].t[j].a;word_reads+=(a==0x37b2||a==0x37b3)&&!f[v].t[j].w;rpm_access+=(a>=0x4c00&&a<=0x4c03);}
   for(unsigned i=0;i<4;i++)assert(f[v].x[0x4c00+i]==0xa0+i);
   if(scenario==0){
    assert(callback(&c[v])==0x4b5d&&f[v].x[0x3fa9+ctx]==1);
    for(unsigned i=0;i<6;i++){unsigned b=(7814037168ULL>>(8*i))&255;assert(f[v].x[0x3e08+6*ctx+i]==b&&f[v].x[0x4cfe +120*ctx+i]==b);}
   }else if(scenario==1){assert(callback(&c[v])==0xcbad&&(f[v].x[0x3415]&2));}
   else if(scenario==2){assert(callback(&c[v])==0xcbad&&(f[v].x[0x3415]&1));}
   else{assert(callback(&c[v])==0xce0f&&c[v].iram[0x45]==3&&slot(&f[v],0)==0xd042);}
  }
  compare(c,f,0,0);pairs++;valid+=scenario==0;observed_reject+=scenario==1;bit_reject+=scenario==2;initial+=scenario==3;
 }
 assert(!word_reads&&!rpm_access);
 printf("{\"pairs\":%u,\"accepted_parser_pairs\":%u,\"observed_header_rejected_pairs\":%u,\"bit2_rejected_pairs\":%u,\"initial_branch_pairs\":%u,\"parser_runs\":%u,\"word217_reads\":%u,\"rpm_cache_accesses\":%u,\"uart_tx\":%llu,\"explicit_wait_steps\":%llu,\"instructions\":%llu}\n",pairs,valid,observed_reject,bit_reject,initial,parser_runs,word_reads,rpm_access,uart,waits,steps);
 return 0;
}

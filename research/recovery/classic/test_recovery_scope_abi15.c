/* W05: native scoped recovery, UART opt-in, no execution across unknown E8.
 * Real 7CC0 callback dispatcher. Seeded old continuations do not prove
 * simultaneous ownership or physical port independence. */
#define main older_completion_matrix
#include "test_rw_completion_abi15.c"
#undef main
static int extra(unsigned a){
 return ok(a)||(a>=0x3424&&a<=0x343d)||(a>=0x349c&&a<=0x349f)||
 a==0x3417||a==0x3416||a==0x3414||a==0x6922||a==0x7e11||a==0x7e2d||
 a==0x350d||a==0x350e||a==0x3f9e||a==0x3f9f||a==0x3fa5||a==0x3feb;
}
static int xr(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!extra(a))return -1;if(a==0x7096)return rd(ctx,a,v);*v=f->x[a];rec(f,a,*v,0);return 0;}
static int xw(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!extra(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static unsigned recover_cb(w1_cpu *c){return c->iram[0x6c]*256u+c->iram[0x6d];}
static void set_cb(w1_cpu *c,unsigned v){c->iram[0x6c]=v>>8;c->iram[0x6d]=v;}
static unsigned slot(fixture *f,unsigned i){return f->x[0x3424+2*i]*256u+f->x[0x3425+2*i];}
static void seed_stack(w1_cpu *c,fixture *f){
 c->iram[0x45]=3;const unsigned old[]={0xd38b,0xd375,0xd349};
 for(unsigned i=0;i<3;i++){f->x[0x3424+2*i]=old[i]>>8;f->x[0x3425+2*i]=old[i];}
}
static void unchanged_stack(w1_cpu *c,fixture *f){assert(c->iram[0x45]==3&&slot(f,0)==0xd38b&&slot(f,1)==0xd375&&slot(f,2)==0xd349);}
static void base(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned mode,unsigned ctx,unsigned active,unsigned count){
 init(c,f,code,rb,1,0x41,0x41,0x40,0,active,0,7);
 c->xread=xr;c->xwrite=xw;c->iram[0x40]=ctx;c->iram[0x44]=count;c->iram[0x47]=mode;
 c->iram[0x4a]=1;c->iram[0x4b]=0;c->iram[0x68]=0xdf;c->iram[0x69]=0x58;
 f->x[0x3488]=0;f->x[0x3489]=0;f->x[0x348a]=0x55;f->x[0x3feb]=2;f->x[0x6922]=0x81;f->x[0x632f]=0x44;
 f->x[0x3417]=0x80;f->x[0x3513]=0x5a;f->x[0x350d]=2;f->x[0x350e]=2;
 seed_stack(c,f);
 direct_put(c,0x98,0x50);
}
static unsigned long long instructions,uart_tx,uart_wait_steps,strict_e8;
static void step(w1_cpu *c,unsigned profile){
 struct emu_fault f;
 enum emu_reason rc=emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,profile);
 if(rc!=EMU_OK){unsigned sp=direct_get(c,0x81);fprintf(stderr,"trap %04x/%04x/%d profile=%u cb=%04x sp=%02x top=%02x%02x\n",f.pc,f.address,rc,profile,recover_cb(c),sp,c->iram[sp],c->iram[sp-1]);exit(2);}
 fixture *x=c->ctx;unsigned sp=direct_get(c,0x81);if(sp>x->peak)x->peak=sp;
 instructions++;
}
/* A bounded observed TI=0 wait, followed by explicit TI=1. The native
 * profile executes every UART instruction; no synthesized return. */
static void uart_step(w1_cpu *c){
 if(c->pc==0xdcd9){
  direct_put(c,0x98,0x50);
  for(unsigned i=0;i<4;i++){step(c,4);step(c,4);assert(c->pc==0xdcd9);uart_wait_steps+=2;}
  direct_put(c,0x98,0x52);
 }
 unsigned before=c->pc,byte=rn_get(c,7);
 step(c,4);
 if(before==0xdce1){assert(direct_get(c,0x98)==0x50&&direct_get(c,0x99)==byte);uart_tx++;}
}
static void run_until(w1_cpu *c,unsigned start,unsigned end,unsigned call,unsigned uart){
 unsigned sp=direct_get(c,0x81);c->pc=start;if(call)push_pc(c,0xeff0);
 unsigned n=0;while(c->pc!=end&&n++<2000){if(uart)uart_step(c);else step(c,0);}
 assert(c->pc==end);if(end==0xeff0||end==0x7ced)assert(direct_get(c,0x81)==sp-((end==0xeff0&&!call)?2:0));
}
static void async_turn(w1_cpu *c,unsigned uart){run_until(c,0x7cc0,0x7ced,0,uart);}
static void check_trap(w1_cpu *c){
 struct emu_fault f;w1_cpu before=*c;fixture *x=c->ctx;unsigned n=x->n;
 assert(emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_SFR);
 assert(f.pc==0xd4c0&&f.address==0xe8&&!f.write&&c->pc==before.pc&&
   !memcmp(c->iram,before.iram,256)&&!memcmp(c->sfr,before.sfr,128)&&x->n==n);strict_e8++;
}
int main(int argc,char **argv){
 assert(argc==3||argc==4);unsigned experimental=argc==4;
 static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
 unsigned scope=0,group=0,selected=0,invalid=0,idle=0,rw_group=0,rw_selected=0,rw=0,producer=0,uart_strict=0,stop_producer=0,owner_mismatch=0,owner_matched=0;
 const unsigned contexts[]={0,1,14,15,16,255};
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
 for(unsigned i=0;i<6;i++)for(unsigned count=0;count<=2;count+=2){
  fixture f[2]={0};w1_cpu c[2];unsigned ctx=contexts[i],m=mode?14:0,g=ctx==16||!mode,valid=g||ctx<15;
  unsigned chosen=g?0:valid?(ctx==0?1:ctx==1?0:0xdf):0x5a;
  for(unsigned v=0;v<2;v++){
   base(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb,m,0,0,count);
   rn_put(&c[v],7,ctx);run_until(&c[v],0xb18f,0xeff0,1,0);
   assert(f[v].x[0x3513]==chosen&&f[v].x[0x3514]==(g?16:valid?0:255)&&recover_cb(&c[v])==0xdb3a&&bit_get(&c[v],0x10));
   unchanged_stack(&c[v],&f[v]);
   async_turn(&c[v],0);assert(recover_cb(&c[v])==0xdb47&&f[v].x[0x7e11]==2);
   async_turn(&c[v],0);assert(recover_cb(&c[v])==0xdb47);
   f[v].x[0x7e11]=0;async_turn(&c[v],0);assert(recover_cb(&c[v])==0xaa9e);
   if(!valid||(g&&!count)){async_turn(&c[v],0);assert(recover_cb(&c[v])==(!valid?0xcbad:0xd19b));unchanged_stack(&c[v],&f[v]);continue;}
   async_turn(&c[v],1);assert(recover_cb(&c[v])==0xc1a3&&f[v].x[0x3513]==chosen+1);
   unchanged_stack(&c[v],&f[v]);unsigned at=f[v].n;async_turn(&c[v],0);
   assert(recover_cb(&c[v])==0xd31d&&c[v].iram[0x45]==1&&slot(&f[v],0)==0xc2fe&&slot(&f[v],1)==0&&slot(&f[v],2)==0);
   unsigned clear=0;for(unsigned j=at;j<f[v].n;j++)if(f[v].t[j].w&&f[v].t[j].a>=0x3424&&f[v].t[j].a<=0x3429&&f[v].t[j].v==0)clear++;
   assert(clear>=6&&f[v].x[0x349f]==chosen&&f[v].x[0x342c]==1&&f[v].x[0x348a]==0x55&&f[v].x[0x3feb]==2);
   run_until(&c[v],0x7cc0,0xd4c0,0,0);assert(f[v].x[0x342e]==0xe8&&f[v].x[0x3433]==chosen);check_trap(&c[v]);
  }compare(c,f,0,0);scope++;if(!valid||(g&&!count))invalid++;else if(g)group++;else selected++;
 }
 /* RW error path on the same CPU into recovery. Stable41/41 is a
    classified failure and E2 must not alter any live recovery state. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
 for(unsigned ctx=0;ctx<2;ctx++)for(unsigned active=0;active<2;active++){
  fixture f[2]={0};w1_cpu c[2];unsigned chosen=mode?(ctx^1):0;
  for(unsigned v=0;v<2;v++){
   base(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb,mode?14:0,ctx,active,2);
   run_until(&c[v],0x6a76,0x6a93,1,0);
   assert(cb(&c[v])==0xa58d&&f[v].reads==2&&f[v].x[0x3488+ctx]==0x23&&c[v].iram[0x42]==1);
   unchanged_stack(&c[v],&f[v]);run_until(&c[v],0x6a93,0xeff0,0,0);
   assert(direct_get(&c[v],0x81)==0x6f);
   if(!active){assert(!bit_get(&c[v],0x10)&&recover_cb(&c[v])==0xdf5d);continue;}
   assert(recover_cb(&c[v])==0xdb3a&&f[v].x[0x3513]==chosen&&f[v].x[0x3514]==(mode?0:16));
   async_turn(&c[v],0);f[v].x[0x7e11]=0;async_turn(&c[v],0);async_turn(&c[v],1);async_turn(&c[v],0);
   assert(recover_cb(&c[v])==0xd31d&&slot(&f[v],0)==0xc2fe&&slot(&f[v],1)==0&&slot(&f[v],2)==0&&c[v].iram[0x45]==1);
   assert(f[v].x[0x3488+ctx]==0x23&&f[v].x[0x348a]==0x55&&f[v].x[0x3feb]==2);
  }compare(c,f,experimental,0);rw++;if(!active)idle++;else if(mode)rw_selected++;else rw_group++;
 }
 /* Real administrative stack producer BA4C: same continuation words
    for two selectors. The stack itself has no encoded owner. No claim
    that a new RW is permitted while this sequence is busy. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned lane=0;lane<2;lane++)for(unsigned ready=0;ready<2;ready++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   base(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb,14,lane,0,2);
   f[v].x[0x3513]=lane;f[v].x[0x3f9e + lane]=ready;bit_put(&c[v],0x10,1);set_cb(&c[v],0xba4c);
   async_turn(&c[v],0);
   assert(f[v].x[0x3513]==lane&&bit_get(&c[v],0x10));
   if(ready){assert(recover_cb(&c[v])==0xd883);unchanged_stack(&c[v],&f[v]);}
   else{assert(recover_cb(&c[v])==0xd349&&c[v].iram[0x45]==3&&slot(&f[v],0)==0xd375&&slot(&f[v],1)==0xd38b&&slot(&f[v],2)==0xc329);
    set_cb(&c[v],0xd883);async_turn(&c[v],1);assert(recover_cb(&c[v])==0xd375&&slot(&f[v],0)==0xd38b&&c[v].iram[0x45]==2&&f[v].x[0x3513]==lane);}
  }compare(c,f,0,0);producer++;
 }
 /* Actual CD06 producer -> D38B taskfile preparation. Two independent
    continuations from a pre-submission snapshot: strict DD9A/E8 stop,
    and explicit post-response D883 entry. No assumed physical response.
    Changing 3513 between them is an artificial ownership counterexample. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned lane=0;lane<2;lane++)
 for(unsigned changed=0;changed<2;changed++)for(unsigned response=0;response<2;response++){
  fixture f[2]={0};w1_cpu c[2];unsigned target=lane^changed;
  for(unsigned v=0;v<2;v++){
   base(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb,14,lane,0,2);
   c[v].iram[0x43]=lane;bit_put(&c[v],0x10,1);set_cb(&c[v],0xcd06);
   f[v].x[0x3f9e]=0xa5;f[v].x[0x3f9f]=0x5a;
   async_turn(&c[v],0);
   assert(f[v].x[0x3513]==lane&&recover_cb(&c[v])==0xd38b&&c[v].iram[0x45]==2&&slot(&f[v],0)==0xc329&&slot(&f[v],1)==0xba4c&&slot(&f[v],2)==0);
   async_turn(&c[v],0);assert(recover_cb(&c[v])==0xdd9a&&f[v].x[0x342e]==0xe5&&f[v].x[0x7e2d]==5);
   fixture tf=f[v];w1_cpu tc=c[v];tc.ctx=&tf;
   run_until(&tc,0x7cc0,0xd4c0,0,0);check_trap(&tc);
   /* Post-response fixture starts before DD9A, not after the trap. */
   f[v].x[0x342c]=response;f[v].x[0x3513]=target;set_cb(&c[v],0xd883);
   async_turn(&c[v],1);assert(recover_cb(&c[v])==0xc329&&c[v].iram[0x45]==1&&slot(&f[v],0)==0xba4c);
   async_turn(&c[v],0);assert(recover_cb(&c[v])==0xd883&&f[v].x[0x3f9e + target]==!response);
   assert(f[v].x[0x3f9e + (target^1)]==(target?0xa5:0x5a));
   async_turn(&c[v],1);assert(recover_cb(&c[v])==0xba4c&&c[v].iram[0x45]==0);
   async_turn(&c[v],0);
   if(response){assert(recover_cb(&c[v])==0xd349&&slot(&f[v],0)==0xd375&&slot(&f[v],1)==0xd38b&&slot(&f[v],2)==0xc329);async_turn(&c[v],0);assert(f[v].x[0x342e]==0xea&&f[v].x[0x7e2d]==0x2d&&recover_cb(&c[v])==0xdd9a);}
   else assert(recover_cb(&c[v])==0xd883&&c[v].iram[0x45]==0);
   assert(f[v].x[0x3513]==target&&f[v].x[0x348a]==0x55&&f[v].x[0x3feb]==2);
  }compare(c,f,0,0);stop_producer++;if(changed)owner_mismatch++;else owner_matched++;
 }
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++){
  fixture f={0};w1_cpu c;base(&c,&f,images[0]+0x10000+0x20000*b,rb,14,0,0,2);
  set_cb(&c,0xaa9e);bit_put(&c,0x10,1);f.x[0x3514]=0;run_until(&c,0x7cc0,0xdcd9,0,0);
  struct emu_fault fault;w1_cpu before=c;assert(emu_step_mapped_ie(&c,&fault,EMU_FLAT,0,NULL,1)==EMU_SFR);
  assert(fault.pc==0xdcd9&&fault.address==0x98&&!fault.write&&!memcmp(c.iram,before.iram,256)&&!memcmp(c.sfr,before.sfr,128));uart_strict++;
 }
 printf("{\"scope_pairs\":%u,\"group_stack_replaced\":%u,\"selected_stack_replaced\":%u,\"invalid_or_empty\":%u,\"rw_pairs\":%u,\"rw_idle\":%u,\"rw_group\":%u,\"rw_selected\":%u,\"producer_pairs\":%u,\"stop_producer_pairs\":%u,\"owner_mismatch_pairs\":%u,\"owner_matched_pairs\":%u,\"strict_uart_cases\":%u,\"strict_e8_traps\":%llu,\"uart_tx\":%llu,\"uart_wait_steps\":%llu,\"instructions\":%llu}\n",scope,group,selected,invalid,rw,idle,rw_group,rw_selected,producer,stop_producer,owner_mismatch,owner_matched,uart_strict,strict_e8,uart_tx,uart_wait_steps,instructions);
 return 0;
}

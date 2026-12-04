/* W05: native ingress normalization and error-slot ownership, ABI15.
 * Explicit record and arithmetic observations from W01 Phase23G.
 * No continuous traversal across E8, no host transmission. */
#define main older_completion_matrix
#include "test_rw_completion_abi15.c"
#undef main
static int extra(unsigned a){
 return ok(a)||a==0x3497||(a>=0x3000&&a<0x3400)||(a>=0x341e&&a<=0x3421)||
 (a>=0x343e&&a<=0x3456)||(a>=0x3498&&a<=0x349b)||
 (a>=0x35d0&&a<=0x35ff)||(a>=0x3fad&&a<=0x3fcf)||
 (a>=0x41f2&&a<=0x4235)||(a>=0x4c07&&a<=0x4c12)||
 (a>=0x4c9a&&a<=0x4fea)||a==0x4b0a||a==0x5082||a==0x3508||
 (a>=0x70b0&&a<=0x70b8)||(a>=0x70c0&&a<=0x70c5)||
 (a>=0x7060&&a<=0x7063)||a==0x705c||a==0x705d||a==0x781d||
 a==0x78e2||a==0x78e5||a==0x3f9e||a==0x3fa5||
 (a>=0x5040&&a<=0x5047)||(a>=0x5070&&a<=0x5079)||a==0x5050||
 (a>=0x6318&&a<=0x631b)||(a>=0x638c&&a<=0x638f)||a==0x349c||a==0x349d||a==0x349e||a==0x349f||
 (a>=0x637c&&a<=0x637f)||a==0x3416||a==0x3417||a==0x7e21||a==0x4c43;
}
static int xr(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!extra(a))return -1;if(a==0x7096)return rd(ctx,a,v);*v=f->x[a];rec(f,a,*v,0);return 0;}
static int xw(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!extra(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static void stage_init(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned lane,unsigned op,unsigned prior,unsigned slot_error){
 init(c,f,code,rb,1,0x41,0x40,0x40,0,0,0,lane);
 c->xread=xr;c->xwrite=xw;c->iram[0x42]=prior;c->iram[0x47]=0;c->iram[0x44]=8;
 for(unsigned i=0;i<8;i++){c->iram[0x4a+i]=i;f->x[0x3488+i]=i==lane?slot_error:0x55;}
 c->iram[0x5c]=0x55;c->iram[0x5d]=0x1c;bit_put(c,0x23,1);
 f->x[0x3fcf]=31;f->x[0x3fad]=31;f->x[0x3fce]=31;
 f->x[0x78e0]=1;f->x[0x78e2]=1;f->x[0x7806]=31;f->x[0x780c]=0x21;f->x[0x780d]=lane<<5;
 f->x[0x4231]=(op==0x28)?0x40:0x80;f->x[0x4232]=0;
 unsigned p=0x3000+31*32;
 f->x[p+1]=0x12;f->x[p+2]=0x34;f->x[p+15]=op;
 for(unsigned i=16;i<31;i++)f->x[p+i]=(uint8_t)i;
 f->x[p+16]&=0xfe;f->x[0x4c9a+120*lane]=9;f->x[0x70b7]=1;
 for(unsigned i=0;i<6;i++)f->x[0x70c0+i]=i+1;
 f->x[0x7063]=8;
}
static unsigned run_to_trap(w1_cpu *c){
 struct emu_fault f;unsigned n=0;c->pc=0x6a76;push_pc(c,0xeff0);
 while(n<4000){w1_cpu before=*c;fixture *x=c->ctx;unsigned count=x->n;
  enum emu_reason rc=emu_step_mapped_ie(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
  if(rc!=EMU_OK){if(rc!=EMU_SFR||f.pc!=0xd4c0||f.address!=0xe8||f.write){fprintf(stderr,"unexpected trap %04x/%04x/%d\n",f.pc,f.address,rc);exit(2);}
   assert(c->pc==before.pc&&!memcmp(c->iram,before.iram,256)&&!memcmp(c->sfr,before.sfr,128)&&count==x->n);return n;}
  n++;
 }assert(0);return 0;
}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
 unsigned long long ingress=0,stale_slots_cleared=0,strict=0,steps=0,local=0,good_sense=0,check_no_sense=0,overwrites=0,guarded_slots=0;
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned lane=0;lane<8;lane+=7)
 for(unsigned op=0;op<2;op++)for(unsigned prior=0;prior<2;prior++)for(unsigned stale=0;stale<2;stale++){
  fixture f[2]={0};w1_cpu c[2];unsigned opcode=op?0x2a:0x28,err=stale?0x26:0;
  for(unsigned v=0;v<2;v++){
   stage_init(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,lane,opcode,prior,err);
   turn(&c[v],&steps);
   assert(cb(&c[v])==0x7710&&c[v].iram[0x40]==lane&&c[v].iram[0x43]==lane&&c[v].iram[0x42]==0);
   assert(f[v].x[0x3488+lane]==err&&bit_get(&c[v],0x24));
   assert(f[v].x[0x35df]==opcode&&f[v].x[0x35d1]==0x12&&f[v].x[0x35d2]==0x34);
   unwind(&c[v]);turn(&c[v],&steps);
   assert(cb(&c[v])==0x7ff5&&c[v].iram[0x42]==0&&f[v].x[0x3488+lane]==0);
   for(unsigned j=0;j<8;j++)if(j!=lane)assert(f[v].x[0x3488+j]==0x55);
   unwind(&c[v]);turn(&c[v],&steps);assert(cb(&c[v])==0x673b);
   unwind(&c[v]);steps+=run_to_trap(&c[v]);assert(c[v].pc==0xd4c0);
   assert(c[v].iram[0x42]==0&&f[v].x[0x3488+lane]==0);
  }compare(c,f,0,0);ingress++;stale_slots_cleared+=stale;strict++;
 }
 /* Independently inject inconsistent local error state at ABD3. These
    do not claim ingress creates it. A001 uses flag and slot independently. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
 for(unsigned flag=0;flag<2;flag++)for(unsigned slot=0;slot<2;slot++){
  fixture f[2]={0};w1_cpu c[2];unsigned initial=slot?0x26:0;
  for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,mode,0x41,0x40,0,0,0,flag,7);
   f[v].x[0x348f]=initial;turn(&c[v],&steps);
   unsigned want=v&&!flag?0x2b:initial;
   assert(c[v].iram[0x42]==(v||flag)&&f[v].x[0x348f]==want);
   unwind(&c[v]);turn(&c[v],&steps);
   assert(cb(&c[v])==0xb974&&f[v].x[0x4b16]==(v||flag?2:0)&&f[v].x[0x4b1f]==(want?18:0));
   assert(f[v].x[0x3488]==0x55&&f[v].x[0x348f]==0);
  }
  compare(c,f,1,!flag);
  local++;good_sense+=!flag&&slot;check_no_sense+=flag&&!slot;overwrites+=!flag&&slot;
 }
 /* CCAC's context guard must remain unchanged, including invalid indices.
    Separate local ABD3 -> A58D fixtures, not a physical tag/port claim. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned ctx=14;ctx<=16;ctx++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,1,0x41,0x40,0,0,0,0,7);
   c[v].xread=xr;c[v].xwrite=xw;c[v].iram[0x40]=ctx;
   f[v].x[0x3488+ctx]=0;
   turn(&c[v],&steps);assert(c[v].iram[0x42]==v);
   assert(f[v].x[0x3488+ctx]==(v&&ctx<15?0x2b:0));
   unwind(&c[v]);turn(&c[v],&steps);
   assert(f[v].x[0x4b16]==(v?2:0)&&f[v].x[0x4b1f]==(v&&ctx<15?18:0));
  }guarded_slots+=ctx>=15;
 }
 printf("{\"ingress_pairs\":%llu,\"stale_slot_cleared_pairs\":%llu,\"strict_e8_pairs\":%llu,\"inconsistent_local_pairs\":%llu,\"stock_good_with_sense_pairs\":%llu,\"e2_check_without_sense_pairs\":%llu,\"e2_stale_slot_overwrite_pairs\":%llu,\"out_of_range_context_pairs\":%llu,\"counted_instructions_both\":%llu}\n",ingress,stale_slots_cleared,strict,local,good_sense,check_no_sense,overwrites,guarded_slots,steps);
 return 0;
}

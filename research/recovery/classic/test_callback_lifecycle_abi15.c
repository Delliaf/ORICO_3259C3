/* Bounded actual W2 continuation stack and IDENTIFY administrative producer.
 * No assumed successful SATA/USB transfer, no physical mapping or patch. */
#define main older_completion_matrix
#include "test_rw_completion_abi15.c"
#undef main
static int permitted(unsigned a){
 return (a>=0x3424&&a<=0x343d)||(a>=0x3600&&a<0x3a00)||
  (a>=0x637c&&a<=0x637f)||a==0x3513||a==0x3464||a==0x6387;
}
static int read_cb(void *ctx,uint16_t a,uint8_t *v){
 fixture *f=ctx;if(!permitted(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;
}
static int write_cb(void *ctx,uint16_t a,uint8_t v){
 fixture *f=ctx;if(!permitted(a)||a==0x3513||a==0x3464||a==0x6387)return -1;
 f->x[a]=v;rec(f,a,v,1);return 0;
}
static unsigned callback(w1_cpu *c){return c->iram[0x6c]*256u+c->iram[0x6d];}
static unsigned slot(fixture *f,unsigned i){return f->x[0x3424+i*2]*256u+f->x[0x3425+i*2];}
static void check_stack(w1_cpu *c,fixture *f,unsigned n,unsigned a,unsigned b,unsigned d){
 assert(c->iram[0x45]==n&&slot(f,0)==a&&slot(f,1)==b&&slot(f,2)==d);
}
static unsigned long long steps,uart,strict_wait;
static void run_call(w1_cpu *c,unsigned pc){
 unsigned sp=direct_get(c,0x81),budget=20000;c->pc=pc;push_pc(c,0xeff0);
 while(c->pc!=0xeff0&&budget--){
  struct emu_fault f;
  if(c->pc==0xdcd9){
   direct_put(c,0x98,0x50);
   for(unsigned i=0;i<2;i++){
    assert(emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(c->pc==0xdcd9);steps+=2;strict_wait+=2;
   }
   direct_put(c,0x98,0x52);
  }
  unsigned before=c->pc,byte=rn_get(c,7);
  enum emu_reason rc=emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4);
  if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d entry=%04x\n",f.pc,f.address,rc,pc);exit(2);}
  if(before==0xdce1){assert(direct_get(c,0x98)==0x50&&direct_get(c,0x99)==byte);uart++;}
  steps++;fixture *x=c->ctx;unsigned now=direct_get(c,0x81);if(now>x->peak)x->peak=now;
 }
 assert(c->pc==0xeff0&&direct_get(c,0x81)==sp);
}
static void seed(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned lane){
 init(c,f,code,rb,1,0x41,0x41,0x40,0,0,0,lane);
 c->xread=read_cb;c->xwrite=write_cb;f->x[0x3513]=lane;
 c->iram[0x43]=lane;c->iram[0x40]=lane^1;bit_put(c,0x10,1);
 direct_put(c,0x98,0x50);
}
static void push_cont(w1_cpu *c,unsigned address){rn_put(c,6,address>>8);rn_put(c,7,address&255);run_call(c,0xbe41);}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
 const unsigned ptr[]={0xd38b,0xd375,0xc329,0xba4c};
 unsigned stack_pairs=0,evictions=0,guarded_empty=0,identify_pairs=0,selector_changed=0,selector_same=0,pushes=0,pops=0;
 for(unsigned bank=0;bank<2;bank++)for(unsigned rb=0;rb<4;rb++)for(unsigned lane=0;lane<2;lane++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   seed(&c[v],&f[v],images[v]+0x10000+0x20000*bank,rb,lane);
   c[v].iram[0x45]=3;memset(f[v].x+0x3424,0xa5,6);
   run_call(&c[v],0xd695);check_stack(&c[v],&f[v],0,0,0,0);
   push_cont(&c[v],ptr[0]);check_stack(&c[v],&f[v],1,ptr[0],0,0);
   push_cont(&c[v],ptr[1]);check_stack(&c[v],&f[v],2,ptr[1],ptr[0],0);
   push_cont(&c[v],ptr[2]);check_stack(&c[v],&f[v],3,ptr[2],ptr[1],ptr[0]);
   push_cont(&c[v],ptr[3]);check_stack(&c[v],&f[v],3,ptr[3],ptr[2],ptr[1]);
   /* Original guarded consumer, not direct pop at count=0. */
   run_call(&c[v],0xd883);assert(callback(&c[v])==ptr[3]);check_stack(&c[v],&f[v],2,ptr[2],ptr[1],0);
   run_call(&c[v],0xd883);assert(callback(&c[v])==ptr[2]);check_stack(&c[v],&f[v],1,ptr[1],0,0);
   run_call(&c[v],0xd883);assert(callback(&c[v])==ptr[1]);check_stack(&c[v],&f[v],0,0,0,0);
   run_call(&c[v],0xd883);assert(callback(&c[v])==0xdf5c&&!bit_get(&c[v],0x10));check_stack(&c[v],&f[v],0,0,0,0);
   assert(f[v].x[0x3513]==lane&&c[v].iram[0x43]==lane&&c[v].iram[0x40]==(lane^1));
  }compare(c,f,0,0);stack_pairs++;evictions++;guarded_empty++;pushes+=4;pops+=3;
 }
 /* C452 actually discards stack and clears staged ATA IDENTIFY buffer.
    B907 entry is a separate explicitly supplied post-transfer observation:
    no replay across A11D/B70E/BA82, E8, DMA, or actual acceptance. */
 for(unsigned bank=0;bank<2;bank++)for(unsigned rb=0;rb<4;rb++)for(unsigned lane=0;lane<2;lane++)
 for(unsigned changed=0;changed<2;changed++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   seed(&c[v],&f[v],images[v]+0x10000+0x20000*bank,rb,lane);
   c[v].iram[0x45]=3;
   for(unsigned i=0;i<3;i++){f[v].x[0x3424+2*i]=ptr[i]>>8;f[v].x[0x3425+2*i]=ptr[i];}
   memset(f[v].x+0x3600,0xa5,1024);memset(f[v].x+0x342c,0x5a,18);
   run_call(&c[v],0xc452);
   assert(callback(&c[v])==0xa11d&&f[v].x[0x342c]==1&&f[v].x[0x342e]==0xec);
   for(unsigned i=0;i<1024;i++)assert(f[v].x[0x3600+i]==0);
   for(unsigned i=0;i<18;i++)if(i!=0&&i!=2)assert(f[v].x[0x342c+i]==0);
   assert(f[v].x[0x637c]==0&&f[v].x[0x637d]==0x36&&f[v].x[0x637e]==0&&f[v].x[0x637f]==0);
   check_stack(&c[v],&f[v],1,0x5ccb,0,0);
   assert(f[v].x[0x3513]==lane&&c[v].iram[0x43]==lane&&c[v].iram[0x40]==(lane^1));
   unsigned clear=0;for(unsigned i=0;i<f[v].n;i++)if(f[v].t[i].w&&f[v].t[i].a>=0x3600&&f[v].t[i].a<0x3a00&&f[v].t[i].v==0)clear++;
   assert(clear==1024);
   f[v].x[0x3513]=lane^changed;f[v].x[0x6387]=0;f[v].x[0x3464]=0;
   run_call(&c[v],0xb907);assert(callback(&c[v])==0xd883);check_stack(&c[v],&f[v],1,0x5ccb,0,0);
   run_call(&c[v],0xd883);assert(callback(&c[v])==0x5ccb);check_stack(&c[v],&f[v],0,0,0,0);
   assert(f[v].x[0x3513]==(lane^changed)&&c[v].iram[0x43]==lane&&c[v].iram[0x40]==(lane^1));
  }compare(c,f,0,0);identify_pairs++;if(changed)selector_changed++;else selector_same++;
 }
 printf("{\"stack_pairs\":%u,\"fourth_push_evicts_oldest\":%u,\"guarded_empty_pairs\":%u,\"pushes\":%u,\"pops\":%u,\"identify_pairs\":%u,\"selector_changed_pairs\":%u,\"selector_same_pairs\":%u,\"uart_tx\":%llu,\"explicit_wait_steps\":%llu,\"instructions\":%llu}\n",stack_pairs,evictions,guarded_empty,pushes,pops,identify_pairs,selector_changed,selector_same,uart,strict_wait,steps);
 return 0;
}

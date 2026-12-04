/* Native W2 scheduling witness: foreground RW and admin callback in the
 * same 7CC0 turn. Explicit post-submission fixtures; no physical DMA/IRQ. */
#define main older_completion_matrix
#include "test_rw_completion_abi15.c"
#undef main
static int permitted(unsigned a){
 return ok(a)||(a>=0x3424&&a<=0x343d)||(a>=0x349c&&a<=0x349f)||
 (a>=0x3600&&a<0x3a00)||(a>=0x637c&&a<=0x637f)||
 a==0x3414||a==0x3417||a==0x3416||a==0x3464||a==0x7e19||a==0x7e11||a==0x7e2d||
 a==0x6922||a==0x350d||a==0x350e||a==0x3f9e||a==0x3f9f||a==0x3fa5||a==0x3feb;
}
static int xr(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!permitted(a))return -1;if(a==0x7096)return rd(ctx,a,v);*v=f->x[a];rec(f,a,*v,0);return 0;}
static int xw(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!permitted(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static unsigned rcb(w1_cpu *c){return c->iram[0x6c]*256u+c->iram[0x6d];}
static void setcb(w1_cpu *c,unsigned v){c->iram[0x6c]=v>>8;c->iram[0x6d]=v;}
static unsigned slot(fixture *f,unsigned i){return f->x[0x3424+2*i]*256u+f->x[0x3425+2*i];}
static unsigned long long steps,uart,waits;
static unsigned hit_rw,hit_admin,hit_recover,hit_identify;
static void turn_native(w1_cpu *c){
 unsigned sp=direct_get(c,0x81),budget=20000;c->pc=0x7cc0;
 while(c->pc!=0x7ced&&budget--){
  struct emu_fault f;
  if(c->pc==0x6a76)hit_rw++;
  if(c->pc==0xb907)hit_admin++;
  if(c->pc==0xdb3a)hit_recover++;
  if(c->pc==0x5ccb)hit_identify++;
  if(c->pc==0xdcd9){
   direct_put(c,0x98,0x50);
   for(unsigned i=0;i<2;i++){
    assert(emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4)==EMU_OK);
    assert(c->pc==0xdcd9);steps+=2;waits+=2;
   }
   direct_put(c,0x98,0x52);
  }
  unsigned before=c->pc,byte=rn_get(c,7);
  enum emu_reason rc=emu_step_mapped_startup(c,&f,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,4);
  if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d cb=%04x\n",f.pc,f.address,rc,rcb(c));exit(2);}
  if(before==0xdce1){assert(direct_get(c,0x98)==0x50&&direct_get(c,0x99)==byte);uart++;}
  steps++;fixture *x=c->ctx;unsigned now=direct_get(c,0x81);if(now>x->peak)x->peak=now;
 }
 assert(c->pc==0x7ced&&direct_get(c,0x81)==sp);
}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
 unsigned pairs=0,preempt=0,held=0,completed=0,selected=0,group=0;
 for(unsigned bank=0;bank<2;bank++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
 for(unsigned ctx=0;ctx<2;ctx++)for(unsigned active=0;active<2;active++)
 for(unsigned pending=0;pending<2;pending++)for(unsigned reject=0;reject<2;reject++){
  fixture f[2]={0};w1_cpu c[2];unsigned replacement=pending&&reject&&active;
  for(unsigned v=0;v<2;v++){
   init(&c[v],&f[v],images[v]+0x10000+0x20000*bank,rb,1,reject?0x41:0x40,reject?0x41:0x40,0x40,0,0,0,7);
   c[v].xread=xr;c[v].xwrite=xw;c[v].iram[0x40]=ctx;c[v].iram[0x43]=ctx^1;
   c[v].iram[0x44]=2;c[v].iram[0x47]=mode?14:0;c[v].iram[0x4a]=0;c[v].iram[0x4b]=1;
   c[v].iram[0x68]=0xdf;c[v].iram[0x69]=0x58;bit_put(&c[v],0x10,1);bit_put(&c[v],0x0f,0);
   setcb(&c[v],0xc452);f[v].x[0x3513]=ctx^1;
   memset(f[v].x+0x3600,0xa5,1024);direct_put(&c[v],0x98,0x50);
   turn_native(&c[v]);assert(rcb(&c[v])==0xa11d&&c[v].iram[0x45]==1&&slot(&f[v],0)==0x5ccb);
   /* Do not cross E8/descriptor submission. Separate post-submission
    * observation; the stack is real C452 output, not host-seeded words. */
   setcb(&c[v],0xb907);f[v].x[0x6387]=active;f[v].x[0x3464]=0;f[v].x[0x7e19]=0x64;
   c[v].iram[0x68]=0x6a;c[v].iram[0x69]=0x76;bit_put(&c[v],0x0f,pending);
   f[v].x[0x3488]=0;f[v].x[0x3489]=0;f[v].x[0x348a]=0x55;f[v].x[0x3feb]=2;f[v].x[0x6922]=0x81;f[v].x[0x632f]=0x44;
   unsigned oldrw=hit_rw,oldadmin=hit_admin,oldrecover=hit_recover;
   turn_native(&c[v]);
   assert(hit_rw==oldrw+1&&hit_admin==oldadmin+!replacement&&hit_recover==oldrecover+replacement);
   assert(c[v].iram[0x45]==1&&slot(&f[v],0)==0x5ccb&&f[v].x[0x348a]==0x55);
   if(pending)assert(cb(&c[v])==0xa58d&&f[v].reads==1+reject&&f[v].x[0x3488+ctx]==(reject?0x23:0));
   else assert(cb(&c[v])==0xabd3&&f[v].reads==0);
   if(replacement){
    assert(rcb(&c[v])==0xdb47&&f[v].x[0x7e11]==2&&f[v].x[0x3513]==(mode?ctx:0)&&f[v].x[0x3514]==(mode?0:16));
    /* No further foreground work modeled: explicit idle observation. */
    bit_put(&c[v],0x0f,0);f[v].x[0x7e11]=0;turn_native(&c[v]);assert(rcb(&c[v])==0xaa9e);
    turn_native(&c[v]);assert(rcb(&c[v])==0xc1a3);turn_native(&c[v]);
    assert(rcb(&c[v])==0xd31d&&c[v].iram[0x45]==1&&slot(&f[v],0)==0xc2fe&&slot(&f[v],1)==0&&slot(&f[v],2)==0);
   }else if(active){assert(rcb(&c[v])==0xb907&&f[v].x[0x3513]==(ctx^1));}
   else{assert(rcb(&c[v])==0xd883&&f[v].x[0x3513]==(ctx^1));}
  }
  compare(c,f,1,0);pairs++;preempt+=replacement;held+=active&&!replacement;completed+=!active;selected+=replacement&&mode;group+=replacement&&!mode;
 }
 printf("{\"pairs\":%u,\"same_turn_recovery_replaces_admin\":%u,\"active_admin_wait\":%u,\"inactive_admin_completion_callback\":%u,\"selected_recovery\":%u,\"group_recovery\":%u,\"rw_dispatches\":%u,\"admin_dispatches\":%u,\"recovery_dispatches\":%u,\"identify_parser_dispatches\":%u,\"uart_tx\":%llu,\"explicit_wait_steps\":%llu,\"instructions\":%llu}\n",pairs,preempt,held,completed,selected,group,hit_rw,hit_admin,hit_recover,hit_identify,uart,waits,steps);
 return 0;
}

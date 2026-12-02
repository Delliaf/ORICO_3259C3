/* W05: abort response ownership, original W2, strict E8 boundary.
 * Distinct synthetic tag owner/IRAM40/780D observations are NOT physical port mapping.
 * No successful host response, no continuation across E8. */
#define main older_reset_matrix
#include "test_reset_events_abi9.c"
#undef main
static int extra(unsigned a){return allowed(a)||a==0x3514||(a>=0x3fe0&&a<=0x41ea)||
 (a>=0x4b00&&a<=0x4b0f)||(a>=0x3488&&a<=0x3496)||(a>=0x351e&&a<=0x3543)||
 (a>=0x3600&&a<=0x3603)||a==0x50e5||a==0x50e6||a==0x7b||a==0x6b||
 a==0x3fd0||a==0x5050||a==0x5051||a==0x5054||a==0x5056||a==0x8a||a==0x7a||
 (a>=0x7806&&a<=0x780f)||a==0x781b||a==0x7808||(a>=0x78e0&&a<=0x78e5);}
static int xr(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!extra(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;}
static int xw(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!extra(a)||a==2)return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static unsigned frame(w1_cpu *c,unsigned depth){unsigned sp=direct_get(c,0x81)-2*depth;return ((unsigned)c->iram[sp]<<8)|c->iram[sp-1];}
static void setup(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned cb,unsigned tag,unsigned phase,unsigned ctx,unsigned hw){
 seed(c,f,code,rb);c->xread=xr;c->xwrite=xw;bit_put(c,0,1);bit_put(c,0x0f,1);
 c->iram[0x58]=0xdf;c->iram[0x59]=0x58;c->iram[0x5c]=(uint8_t)(cb>>8);c->iram[0x5d]=(uint8_t)cb;
 c->iram[0x40]=(uint8_t)ctx;f->x[0x780d]=(uint8_t)(hw<<5);
 f->x[0x50e6]=8;f->x[0x50e5]=1;f->x[0x4b06]=1;f->x[0x3600]=(uint8_t)tag;
 f->x[0x3602]=0x41;f->x[0x3603]=0x40;f->x[0x4b07]=(uint8_t)tag;
 for(unsigned j=0;j<32;j++){unsigned p=0x3fe3+8*j;f->x[p]=0;f->x[p+1]=0x5a;f->x[p+2]=(uint8_t)(0x10+j);f->x[p+3]=(uint8_t)(0x80+j);f->x[p+4]=0;f->x[p+5]=0xa5;f->x[p+6]=0x55;f->x[p+7]=0x66;}
 f->x[0x3fe3+8*tag]=(uint8_t)phase;
 for(unsigned j=0;j<15;j++)f->x[0x3488+j]=0x12;
 for(unsigned j=0;j<8;j++)f->x[0x41e3+j]=0x42;
 memset(f->x+0x3522,0xa5,0x22);
}
static unsigned run(w1_cpu *c,unsigned pc,unsigned end,unsigned trap){
 struct emu_fault fault;unsigned n=0;c->pc=(uint16_t)pc;push_pc(c,0xeff0);
 while(c->pc!=end&&n<4000){enum emu_reason rc=emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1);
  if(rc!=EMU_OK){fprintf(stderr,"unexpected trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;}
 assert(n<4000&&c->pc==end);
 if(trap){w1_cpu before=*c;assert(emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1)==EMU_SFR);
 assert(fault.pc==0xdc55&&fault.address==0xe8&&fault.write&&c->pc==before.pc&&
 !memcmp(c->iram,before.iram,256)&&!memcmp(c->sfr,before.sfr,128));}
 return n;
}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
 const unsigned tags[]={0,7,31};
 unsigned long long single=0,scan=0,matched=0,mismatched=0,post=0,gate=0,scan_tail=0,steps=0;
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned t=0;t<3;t++)
 for(unsigned ctx=0;ctx<2;ctx++)for(unsigned hw=0;hw<2;hw++)for(unsigned dir=0;dir<2;dir++){
  fixture f[2]={0};w1_cpu c[2];unsigned tag=tags[t],p=0x3fe3+8*tag,err=dir?0x15:0x23;
  for(unsigned v=0;v<2;v++){
   setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0xdf58,tag,1+dir,ctx,hw);
   steps+=run(&c[v],0xdd7c,0xeff0,0);
   assert(c[v].iram[0x5c]==0x9c&&c[v].iram[0x5d]==0x0d);
   bit_put(&c[v],2,dir);
   steps+=run(&c[v],0x6a76,0xdc55,1);
   assert(frame(&c[v],0)==0x56c6&&frame(&c[v],1)==0x9a83&&frame(&c[v],2)==0x9c6f);
   assert(f[v].x[0x4b0f]==tag&&f[v].x[0x3fe0]==p/256&&f[v].x[0x3fe1]==p%256);
   assert(f[v].x[0x3524]==0x10+tag&&f[v].x[0x3525]==0x80+tag);
   assert(f[v].x[0x3521]==err&&f[v].x[0x3488+ctx]==err&&f[v].x[0x3488+(ctx^1)]==0x12);
   assert(f[v].x[0x3522]==3&&f[v].x[0x3532]==0x70&&f[v].x[0x3528]==2&&f[v].x[0x3531]==0x12);
   unsigned a=0x5beb+3*err;const uint8_t *code=image[v]+0x10000+0x20000*b;
   assert(f[v].x[0x3534]==code[a]&&f[v].x[0x353e]==code[a+1]&&f[v].x[0x353f]==code[a+2]);
   assert(f[v].x[0x3513]==0&&f[v].x[0x3514]==0x10&&cb(&c[v])==0xdb3a&&bit_get(&c[v],0x10));
   assert(f[v].x[0x7019]==0x7f&&f[v].x[p]==1+dir&&f[v].x[0x78e5]==0);
   for(unsigned j=0;j<32;j++)assert(f[v].x[0x3fe3+8*j]==(j==tag?1+dir:0));
  }compare(c,f);single++;if(ctx==hw)matched++;else mismatched++;
 }
 /* Real scan callback with two phase2 descriptors. At first response boundary
    no second descriptor was freed; no claim that scan will preserve it later. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned ctx=0;ctx<2;ctx++)for(unsigned hw=0;hw<2;hw++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0x9f3b,7,2,ctx,hw);
   f[v].x[0x3fe3+8*31]=2;
   steps+=run(&c[v],0x6a76,0xdc55,1);
   assert(frame(&c[v],0)==0x56c6&&frame(&c[v],1)==0x9a83&&frame(&c[v],2)==0x9f72);
   assert(c[v].iram[0x35]==7&&c[v].iram[0x40]==hw&&f[v].x[0x3521]==0x29);
   assert(f[v].x[0x3488+hw]==0x29&&f[v].x[0x3488+(hw^1)]==0x12);
   assert(f[v].x[0x3524]==0x17&&f[v].x[0x3525]==0x87&&f[v].x[0x3532]==0x70);
   assert(f[v].x[0x3fe3+8*7]==2&&f[v].x[0x3fe3+8*31]==2);
  }compare(c,f);scan++;
 }
 /* Independent entry after unknown response submission/002E. Does not
    imply that response was delivered or that host has retired the tag. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned t=0;t<3;t++)
 for(unsigned ctx=0;ctx<2;ctx++)for(unsigned hw=0;hw<2;hw++){
  fixture f[2]={0};w1_cpu c[2];unsigned tag=tags[t],p=0x3fe3+8*tag;
  for(unsigned v=0;v<2;v++){
   setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0x9c0d,tag,2,ctx,hw);
   f[v].x[0x3fe0]=(uint8_t)(p>>8);f[v].x[0x3fe1]=(uint8_t)p;
   f[v].x[0x3488+ctx]=0x15;f[v].x[0x3488+(ctx^1)]=0x23;
   f[v].x[0x3fe3+8*((tag+1)&31)]=2;
   steps+=run(&c[v],0x9a83,0xeff0,0);
   assert(c[v].iram[0x40]==hw&&f[v].x[0x3488+hw]==0);
   assert(f[v].x[0x3488+(hw^1)]==(hw==ctx?0x23:0x15));
   assert(f[v].x[p]==0&&f[v].x[p+1]==0xff&&f[v].x[0x3fe3+8*((tag+1)&31)]==2);
   assert(f[v].x[0x41e3+hw]==0x41&&f[v].x[0x41e3+(hw^1)]==0x42);
   assert(f[v].x[0x4b07]==0xff&&f[v].x[0x78e5]==0x80);
   assert(f[v].x[0x780c]==0&&f[v].x[0x780d]==0xff&&f[v].x[0x7808]==0x1f);
  }compare(c,f);post++;
 }
 /* Actual DD7C busy gate; no callback replacement while active. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned busy=0;busy<2;busy++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0xdf58,7,2,0,0);
   bit_put(&c[v],0x10,busy);steps+=run(&c[v],0xdd7c,0xeff0,0);
   assert(c[v].iram[0x5c]==(busy?0xdf:0x9c)&&c[v].iram[0x5d]==(busy?0x58:0x0d));
   assert(f[v].n==0);check_retained(&c[v],&f[v]);
  }compare(c,f);gate++;
 }
 /* Real scan with no phase2 descriptors. Even when a phase1 neighbor
    remains, the original tail visits every indexed hardware slot.
    Stop before 531A; flat readback is not a hardware slot model. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++){
  fixture f[2]={0};w1_cpu c[2];
  for(unsigned v=0;v<2;v++){
   setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0x9f3b,7,1,0,0);
   f[v].x[0x780c]=0xff;steps+=run(&c[v],0x6a76,0x9f92,0);
   unsigned selectors=0,writes=0;
   for(unsigned j=0;j<f[v].n;j++){
    if(f[v].t[j].w&&f[v].t[j].a==0x7806){assert(f[v].t[j].v==selectors);selectors++;}
    if(f[v].t[j].w&&f[v].t[j].a==0x780c){assert(f[v].t[j].v==0xf1&&selectors==writes+1);writes++;}
   }
   assert(selectors==32&&writes==32&&f[v].x[0x3fe3+8*7]==1);
   check_retained(&c[v],&f[v]);
  }compare(c,f);scan_tail++;
 }
 printf("{\"single_abort_prefix_pairs\":%llu,\"matching_context_pairs\":%llu,\"different_context_pairs\":%llu,\"scan_first_response_pairs\":%llu,\"separate_post_response_pairs\":%llu,\"busy_gate_pairs\":%llu,\"scan_tail_pairs\":%llu,\"instructions_both\":%llu}\n",single,matched,mismatched,scan,post,gate,scan_tail,steps);return 0;
}

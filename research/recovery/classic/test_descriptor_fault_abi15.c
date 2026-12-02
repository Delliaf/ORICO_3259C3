/* W05: original descriptor ingress/phase guards, not a physical ATA fault.
 * Actual W2 callback dispatch, exact packed stock/R1, strict E8 traps. */
#define main older_reset_matrix
#include "test_reset_events_abi9.c"
#undef main
static int extra(unsigned a){return allowed(a)||(a>=0x3fe0&&a<=0x40e2)||
 (a>=0x4b00&&a<=0x4b0c)||a==0x50e5||a==0x50e6||a==0x7b||a==0x6b||
 a==0x704b||a==0x630c||a==0x3543||a==0x3fd0||a==0x5050||a==0x5051||
 (a>=0x5044&&a<=0x5047)||a==0x351f||a==0x3520||
 (a>=0x78e3&&a<=0x78e5);}
static int xr(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!extra(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;}
static int xw(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!extra(a)||a==2)return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static void setup(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned cb){
 seed(c,f,code,rb);c->xread=xr;c->xwrite=xw;bit_put(c,0,1);bit_put(c,0x0f,1);bit_put(c,0x25,1);
 c->iram[0x58]=0xdf;c->iram[0x59]=0x58;c->iram[0x5c]=(uint8_t)(cb>>8);c->iram[0x5d]=(uint8_t)cb;
 f->x[0x3543]=0xa5;f->x[0x3fd0]=0x5a;f->x[0x4b0c]=0xff;
}
static unsigned frame(w1_cpu *c,unsigned depth){unsigned sp=direct_get(c,0x81)-2*depth;return ((unsigned)c->iram[sp]<<8)|c->iram[sp-1];}
static unsigned run(w1_cpu *c,unsigned pc,unsigned end,unsigned expect_trap){
 struct emu_fault fault;unsigned n=0;c->pc=(uint16_t)pc;push_pc(c,0xeff0);
 while(c->pc!=end&&n<500){
    enum emu_reason rc=emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1);
    if(rc!=EMU_OK){fprintf(stderr,"unexpected trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;
 }
 assert(n<500&&c->pc==end);
 if(expect_trap){w1_cpu before=*c;assert(emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1)==EMU_SFR);
    assert(fault.pc==0xdc55&&fault.address==0xe8&&fault.write&&c->pc==before.pc&&
      !memcmp(c->iram,before.iram,256)&&!memcmp(c->sfr,before.sfr,128));}
 return n;
}
int main(int argc,char **argv){
 assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
 const unsigned tags[]={0,1,7,8,31};
 unsigned long long ingress=0,notready=0,valid=0,fatal=0,oldphase=0,advance=0,finishfatal=0,finishvalid=0,steps=0;
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned t=0;t<5;t++)
 for(unsigned ready=0;ready<3;ready++)for(unsigned phase=0;phase<5;phase++){
    fixture f[2]={0};w1_cpu c[2];unsigned tag=tags[t],p=0x3fe3+8*tag;
    for(unsigned v=0;v<2;v++){
      setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0x3c4f);
      memset(f[v].x+0x3fe3,0xa5,32*8);f[v].x[p]=(uint8_t)phase;f[v].x[p+4]=0;
      f[v].x[0x630c]=(uint8_t)(0xe0|tag);f[v].x[0x4b07]=0xff;f[v].x[0x50e6]=(uint8_t)(ready?8:0);
      f[v].x[0x50e5]=(uint8_t)(ready==2);f[v].x[0x704b]=0;
      unsigned fail=ready==2&&phase!=1;
      steps+=run(&c[v],0x6a76,fail?0xdc55:0x6a99,fail);
      if(ready!=2){assert(f[v].x[0x4b07]==0xff&&f[v].x[p]==phase&&f[v].x[0x3543]==0xa5);}
      else{assert(f[v].x[0x4b07]==tag&&f[v].x[0x3fe0]==p/256&&f[v].x[0x3fe1]==p%256);
        assert(f[v].x[0x3543]==(fail?0x20:0xa5)&&f[v].x[0x3fd0]==0x5a);
        assert(f[v].x[p]==(fail?phase:2));
        if(fail)assert(frame(&c[v],0)==0xd6af&&frame(&c[v],1)==0x3d31);
        if(!fail){assert(c[v].iram[0x5c]==0xc7&&c[v].iram[0x5d]==0xb7&&f[v].x[0x78e3]==0x80);}
      }
      for(unsigned j=0;j<32;j++)for(unsigned k=0;k<8;k++)if(j!=tag)assert(f[v].x[0x3fe3+8*j+k]==0xa5);
      check_retained(&c[v],&f[v]);
    }compare(c,f);ingress++;if(ready!=2)notready++;else if(phase==1)valid++;else fatal++;
 }
 /* A pending C7B7 callback tests the selected descriptor's second phase.
    Distinguish ordinary critical-section boundary at 835E from fatal D6A7. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned t=0;t<5;t++)
 for(unsigned phase=0;phase<5;phase++)for(unsigned extra_flag=0;extra_flag<2;extra_flag++){
    fixture f[2]={0};w1_cpu c[2];unsigned tag=tags[t],p=0x3fe3+8*tag,fail=phase!=2||extra_flag;
    for(unsigned v=0;v<2;v++){
      setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0xc7b7);
      memset(f[v].x+0x3fe3,0xa5,32*8);f[v].x[p]=(uint8_t)phase;f[v].x[p+4]=(uint8_t)extra_flag;
      f[v].x[p+2]=0x12;f[v].x[p+3]=0x34;f[v].x[0x4b07]=(uint8_t)tag;
      f[v].x[0x78e5]=1;f[v].x[0x78e3]=1;f[v].x[0x50e6]=8;f[v].x[0x50e5]=1;
      steps+=run(&c[v],0x6a76,0xdc55,1);
      assert(f[v].x[p]==phase&&f[v].x[0x3543]==(fail?0x20:0xa5)&&f[v].x[0x3fd0]==0x5a);
      if(fail)assert(frame(&c[v],0)==0xd6af&&frame(&c[v],1)==(extra_flag?0x7be6:0x7c37));
      else assert(frame(&c[v],0)==0x8369&&frame(&c[v],1)==0x7c1b);
      if(!fail)assert(f[v].x[0x5051]==0x80&&f[v].x[0x351f]==0x12&&f[v].x[0x3520]==0x34);
      else assert(f[v].x[0x5051]==0&&f[v].x[0x351f]==0&&f[v].x[0x3520]==0);
      for(unsigned j=0;j<32;j++)if(j!=tag)for(unsigned k=0;k<8;k++)assert(f[v].x[0x3fe3+8*j+k]==0xa5);
      check_retained(&c[v],&f[v]);
    }compare(c,f);oldphase++;if(fail)finishfatal++;else finishvalid++;
 }
 /* Separate bounded post-DC55 fatal body. No continuous execution across E8. */
 for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++){
    fixture f[2]={0};w1_cpu c[2];for(unsigned v=0;v<2;v++){
      setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0xc7b7);
      f[v].x[0x3543]=0x20;steps+=run(&c[v],0xd6af,0xd6b7,0);
      assert(f[v].x[0x3fd0]==0x20);struct emu_fault fault;
      for(unsigned j=0;j<32;j++){assert(emu_step_mapped_ie(&c[v],&fault,EMU_FLAT,0,NULL,1)==EMU_OK&&c[v].pc==0xd6b7);steps++;}
      check_retained(&c[v],&f[v]);
    }compare(c,f);advance++;
 }
 printf("{\"ingress_pairs\":%llu,\"not_ready_pairs\":%llu,\"valid_phase1_pairs\":%llu,\"invalid_phase1_pairs\":%llu,\"phase2_pairs\":%llu,\"valid_phase2_boundary_pairs\":%llu,\"invalid_phase2_pairs\":%llu,\"post_e8_spin_pairs\":%llu,\"instructions_both\":%llu}\n",ingress,notready,valid,fatal,oldphase,finishvalid,finishfatal,advance,steps);return 0;
}

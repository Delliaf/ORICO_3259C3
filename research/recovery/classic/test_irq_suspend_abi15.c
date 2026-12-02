/* W05: original IRQ producers of bit72 and suspend/reset consumer chain.
 * ABI15, actual packed stock/R1. No physical IRQ semantics or E8 override.
 * Independent post-E8 entry is explicitly distinct from strict IRQ replay. */
#define main older_suspend_matrix
#include "test_reset_events_abi9.c"
#undef main
static int extended2(uint16_t a){return allowed(a)||a==0xe||a==0x17||a==0x4c43||a==0x4c44||a==0x346f||
 a==0x5008||a==0x5009||(a>=0x5004&&a<=0x5006)||a==0x35b5||
 a==0x7e20||a==0x7054||a==0x7058||a==0x7c04||a==0x4ac1||a==0x4ac2||
 a==0x7072||a==0x7280||a==0x7cdc||a==0x7ce1||(a>=0x7cd8&&a<=0x7cdf)||
 (a>=0x3f9e&&a<=0x3fa0)||
 (a>=0x35c0&&a<=0x35c5)||(a>=0x341a&&a<=0x341b)||a==0x3413||
 (a>=0x40&&a<=0x4f)||(a>=0x70&&a<=0x87)||a==0xc;}
static int haslog(fixture *f,const char *s){
 size_t n=strlen(s);for(unsigned i=0;i+n<=f->logs;i++)if(!memcmp(f->log+i,s,n))return 1;return 0;
}
static int r2(void *ctx,uint16_t a,uint8_t *v){
    fixture *f=ctx;if(!extended2(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;
}
static int w2(void *ctx,uint16_t a,uint8_t v){
    fixture *f=ctx;if(!extended2(a)||a==2)return -1;f->x[a]=v;rec(f,a,v,1);return 0;
}
static void init2(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,unsigned mode){
    seed(c,f,code,rb);c->xread=r2;c->xwrite=w2;
    bit_put(c,0,mode);c->iram[0x58]=0xdf;c->iram[0x59]=0x58;
    f->x[2]=16;f->x[0x7e26]=0xfa;f->x[0x7058]=16;
    f->x[0x35b5]=1;f->x[0x17]=0xa5;
}
static unsigned exec2(w1_cpu *c,fixture *f,unsigned pc,unsigned irq,unsigned expect_e8){
    unsigned n=0;unsigned sp=direct_get(c,0x81);struct emu_fault fault;push_pc(c,0xeff0);c->pc=(uint16_t)pc;
    while(c->pc!=0xeff0&&n<2000){
        if(c->pc==0xdcd9||c->pc==0xdce4){assert(f->logs<128);f->log[f->logs++]=rn_get(c,7);c->pc=pop_pc(c);continue;}
        enum emu_reason rc=emu_step_mapped_startup(c,&fault,EMU_FLAT,irq,NULL,1,0,0,0,0,0,0,0,0,3);
        if(rc!=EMU_OK){if(expect_e8&&rc==EMU_SFR&&fault.pc==0xdc55&&fault.address==0xe8)return n;
            fprintf(stderr,"unexpected trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;
    }
    assert(!expect_e8&&c->pc==0xeff0&&direct_get(c,0x81)==sp);return n;
}
static void signal_irq(fixture *f,unsigned mode,unsigned set){
    if(mode){f->x[0x5004]=0;f->x[0x5005]=(uint8_t)(set?0x10:0x80);f->x[0x5006]=0;}
    else{f->x[0xe]=(uint8_t)(set?0x80:0);f->x[0xf]=(uint8_t)(set?0:1);}
}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
    unsigned long long config=0,config_sets=0,config_blocks=0,pairs=0,blocked=0,ready=0,strict=0,chains=0,resets=0,retains=0,steps=0;
    /* USB SET_CONFIGURATION decoded setup fields -> actual producer 35B5.
       Stop at 7448 entry (not execute unmodeled endpoint initialization);
       then independently run IRQ with the actual produced value. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)
    for(unsigned val=0;val<2;val++)for(unsigned speed=0;speed<2;speed++){
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++){
            init2(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,0);
            f[v].x[0x35c1]=9;f[v].x[0x35c3]=(uint8_t)val;f[v].x[0]=(uint8_t)(speed?2:0);
            /* Real dispatcher, exact setup tuple, stop before endpoint setup. */
            push_pc(&c[v],0xeff0);c[v].pc=0x2ced;
            unsigned n=0;struct emu_fault fault;
            while(c[v].pc!=0x7448&&n<100){
                assert(emu_step_mapped_ie(&c[v],&fault,EMU_FLAT,0,NULL,1)==EMU_OK);n++;
            }
            assert(c[v].pc==0x7448&&f[v].x[0x35b5]==(val?(speed?2:1):0));
            assert(f[v].x[0x3413]==val);steps+=n;
            /* Explicit IRQ entry on same CPU state; no success or return
               from the pending setup request is fabricated. */
            signal_irq(&f[v],0,1);steps+=exec2(&c[v],&f[v],3,1,0);
            assert(bit_get(&c[v],0x72)==val&&bit_get(&c[v],0x75)==val);
        }compare(c,f);config++;config_sets+=val;config_blocks+=!val;
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
    for(unsigned gate=0;gate<2;gate++){
        fixture f[2]={0};w1_cpu c[2];unsigned accepted=mode||gate;
        for(unsigned v=0;v<2;v++){
            init2(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,mode);
            f[v].x[0x35b5]=(uint8_t)gate;signal_irq(&f[v],mode,1);
            steps+=exec2(&c[v],&f[v],mode?0x3b:3,1,0);
            assert(bit_get(&c[v],0x72)==accepted&&bit_get(&c[v],0x75)==accepted);
            if(accepted){assert(f[v].logs==1&&f[v].log[0]=='U');}
            steps+=exec2(&c[v],&f[v],0x6a76,0,accepted);
            assert(c[v].pc==(accepted?0xdc55:0xeff0));
            assert(!bit_get(&c[v],0x75)&&cb68(&c[v])==0x1234);
            check_retained(&c[v],&f[v]);
        }compare(c,f);pairs++;ready+=accepted;blocked+=!accepted;strict+=accepted;
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned mode=0;mode<2;mode++)
    for(unsigned clear=0;clear<2;clear++){
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++){
            /* Separate bounded entry after unknown DC55. Actual IRQ supplies
               the held bit; no manual assignment to bit72 or callback target. */
            init2(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb,mode);
            signal_irq(&f[v],mode,1);steps+=exec2(&c[v],&f[v],mode?0x3b:3,1,0);
            assert(bit_get(&c[v],0x72)&&bit_get(&c[v],0x75));
            steps+=exec2(&c[v],&f[v],mode?0x76b8:0x76f1,0,0);
            assert(cb68(&c[v])==0xc746&&f[v].x[0x7e20]==0x5a&&!bit_get(&c[v],0x75));
            /* External timer expiration, not inferred time units. */
            f[v].x[0x7e20]=0;
            steps+=exec2(&c[v],&f[v],cb68(&c[v]),0,0);
            assert(cb68(&c[v])==0xc428&&f[v].x[0x346c]==1&&haslog(&f[v],"u2_go_suspend"));
            if(clear){signal_irq(&f[v],mode,0);steps+=exec2(&c[v],&f[v],mode?0x3b:3,1,0);
                assert(!bit_get(&c[v],0x72)&&f[v].log[f[v].logs-1]=='L');}
            /* New poll observation after IRQ; flat bus does not implement W1C. */
            f[v].x[0xf]=0;f[v].x[0x5008]=0;f[v].x[0x5009]=0;
            steps+=exec2(&c[v],&f[v],cb68(&c[v]),0,0);
            assert(cb68(&c[v])==0x721d&&f[v].x[0x35b3]==0);
            steps+=exec2(&c[v],&f[v],cb68(&c[v]),0,0);
            if(clear){check_reset(&c[v],&f[v],0xc177);assert(f[v].x[0x346c]==0);}
            else{check_retained(&c[v],&f[v]);assert(cb68(&c[v])==0x721d&&f[v].x[0x346c]==1);}
        }compare(c,f);chains++;resets+=clear;retains+=!clear;
    }
    printf("{\"config_producer_pairs\":%llu,\"config_sets_held_pairs\":%llu,\"config_blocks_held_pairs\":%llu,\"irq_foreground_pairs\":%llu,\"gated_out_pairs\":%llu,\"irq_sets_held_pairs\":%llu,\"strict_e8_pairs\":%llu,\"post_e8_chain_pairs\":%llu,\"irq_clear_then_reset_pairs\":%llu,\"held_retains_queue_pairs\":%llu,\"instructions_both\":%llu}\n",config,config_sets,config_blocks,pairs,blocked,ready,strict,chains,resets,retains,steps);return 0;
}

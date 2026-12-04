/* W05: bounded suspend/restore and shared-reset provenance, ABI14.
 * Include the previously qualified reset fixture without changing its source.
 * E8 remains a strict trap; 50EC is a caller-supplied readback sequence.
 * No assumed physical rail, SATA command delivery, or autonomous scheduling. */
#define main previous_reset_matrix
#include "test_reset_events_abi9.c"
#undef main
static unsigned reads50,wait50,hold50,armed50;
static int extended(uint16_t a){
    return allowed(a)||a==0x17||a==0x5008||a==0x5009||a==0x5004||a==0x5005||
        a==0x50ec||a==0x7008||a==0x7072||a==0x7280||a==0x7054||a==0x7058||
        a==0x7e20||a==0x7c04||a==0x4ac1||a==0x4ac2||a==0x7ca0||a==0x7cdc||a==0x7ce1||
        (a>=0x7cd8&&a<=0x7cdf)||(a>=0x3f9e&&a<=0x3fa0)||
        (a>=0x3406&&a<=0x341b)||(a>=0x18&&a<=0x1b)||a==0x35b4||a==0x35b5||
        (a>=0x3488&&a<=0x3496)||(a>=0x4c1c&&a<=0x4c2a)||a==0x4c32||a==0x4c33||
        a==0x4c59||a==0x3457||a==0x3458||a==0x5081||
        (a>=0x5004&&a<=0x5007)||(a>=0x5023&&a<=0x503f&&(a&3)==3);
}
static int xr(void *ctx,uint16_t a,uint8_t *v){
    fixture *f=ctx;if(!extended(a))return -1;
    *v=f->x[a];
    if(a==0x50ec&&armed50){*v=(uint8_t)((hold50||reads50<wait50)?0x80:0);reads50++;}
    rec(f,a,*v,0);return 0;
}
static int xw(void *ctx,uint16_t a,uint8_t v){
    fixture *f=ctx;if(!extended(a)||a==2)return -1;
    f->x[a]=v;if(a==0x50ec)armed50=1;rec(f,a,v,1);return 0;
}
static void setup(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb){
    seed(c,f,code,rb);c->xread=xr;c->xwrite=xw;reads50=armed50=wait50=hold50=0;
}
static unsigned until(w1_cpu *c,fixture *f,unsigned pc,unsigned stop,unsigned budget,unsigned trap){
    struct emu_fault fault;unsigned n=0;
    push_pc(c,0xeff0);c->pc=(uint16_t)pc;
    while(c->pc!=0xeff0&&c->pc!=stop&&n<budget){
        if(c->pc==0xdcd9){assert(f->logs<128);f->log[f->logs++]=rn_get(c,7);c->pc=pop_pc(c);continue;}
        enum emu_reason rc=emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1);
        if(rc!=EMU_OK){
            if(trap&&fault.pc==0xdc55&&fault.address==0xe8&&rc==EMU_SFR)return n;
            fprintf(stderr,"unexpected trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);
        }n++;
    }
    if(!trap&&c->pc==0xeff0)assert(direct_get(c,0x81)==0x6f);
    return n;
}
static int haslog(fixture *f,const char *s){
    size_t n=strlen(s);for(unsigned i=0;i+n<=f->logs;i++)if(!memcmp(f->log+i,s,n))return 1;return 0;
}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
    unsigned long long detach=0,suspend=0,reset=0,retain=0,defer=0,wait=0,stuck=0,cleanup=0,steps=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++){
        /* Genuine disconnect callback: busy return or strict DC55/E8 boundary.
           Never pretend that the hardware interrupt-mode change completed. */
        for(unsigned busy=0;busy<2;busy++){
            fixture f[2]={0};w1_cpu c[2];
            for(unsigned v=0;v<2;v++){
                setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb);bit_put(&c[v],0x10,busy);
                steps+=until(&c[v],&f[v],0xd53f,0,100,!busy);
                assert(c[v].pc==(busy?0xeff0:0xdc55)&&f[v].n==0);check_retained(&c[v],&f[v]);
            }compare(c,f);detach++;
        }
        /* D5DA is shared by D53F after cleanup and C746 with marker=1.
           Run only explicit post-cleanup entry, not a bypass of E8.
           Initial USB2 suspend marker setup and next callback execute original code. */
        for(unsigned mode=0;mode<2;mode++)for(unsigned marker=0;marker<2;marker++)
        for(unsigned held=0;held<2;held++)for(unsigned signal=0;signal<2;signal++)
        for(unsigned speed=0;speed<2;speed++){
            fixture f[2]={0};w1_cpu c[2];
            for(unsigned v=0;v<2;v++){
                setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb);
                bit_put(&c[v],0,mode);bit_put(&c[v],0x72,held);
                f[v].x[0x346c]=0;f[v].x[2]=(uint8_t)(signal?16:0);
                f[v].x[0x17]=0xa5;f[v].x[0x7058]=(uint8_t)(speed?16:0);
                f[v].x[0x7054]=0x21;f[v].x[0x7072]=0xff;f[v].x[0x7073]=0x55;
                f[v].x[0x35b3]=0xff;
                if(marker){
                    /* Original scheduling DADF and C746, explicit timer expiry
                       and held-latch observation (not inferred hardware). */
                    bit_put(&c[v],0x72,1);
                    steps+=until(&c[v],&f[v],0xdadf,0,1000,0);
                    assert(c[v].pc==0xeff0&&cb68(&c[v])==0xc746&&f[v].x[0x7e20]==0x5a);
                    f[v].x[0x7e20]=0;bit_put(&c[v],0x72,held);
                    steps+=until(&c[v],&f[v],0xc746,0,1000,0);
                    assert(f[v].x[0x346c]==1&&bit_get(&c[v],7));
                }else steps+=until(&c[v],&f[v],0xd5da,0,1000,0);
                assert(c[v].pc==0xeff0&&cb68(&c[v])==0xc428&&f[v].x[0x7cdc]==1);
                assert(haslog(&f[v],"u2_go_suspend"));
                assert(f[v].x[0x17]==0xa5&&f[v].x[0x7054]==0x31&&f[v].x[0x7c04]==0x44);
                assert(f[v].x[0x4ac1]==speed&&f[v].x[0x4ac2]==!speed);
                if(mode&&!marker)assert(f[v].x[0x7072]==0xfc&&(f[v].x[0x7280]&0x20));
                if(mode&&marker)assert(f[v].x[0x7073]==0x57);
                steps+=until(&c[v],&f[v],0xc428,0,1000,0);
                assert(c[v].pc==0xeff0&&cb68(&c[v])==0x721d&&f[v].x[0x35b3]==0);
                assert(f[v].x[0x7e26]==0xfa&&f[v].x[0x7ce1]==0x10);
                for(unsigned j=0;j<3;j++)assert(f[v].x[0x3f9e + j]==1);
                check_retained(&c[v],&f[v]);
                steps+=until(&c[v],&f[v],0x721d,0,1000,0);
                assert(c[v].pc==0xeff0);
                if(marker&&!held){check_reset(&c[v],&f[v],0xc177);assert(f[v].x[0x346c]==0);}
                else{check_retained(&c[v],&f[v]);if(!marker&&signal)assert(cb68(&c[v])==0x917e);else assert(cb68(&c[v])==0x721d);}
            }
            compare(c,f);suspend++;reset+=marker&&!held;defer+=!marker&&signal;retain+=!(marker&&!held)&&!(!marker&&signal);
        }
        /* The 9104 branch at 721D is reachable without a 35B3 event.
           Explicit 5008.bit2 observation enters C0C7, which waits for 50EC.bit7.
           Retain actual loop, use finite harness budget only for non-clearing case. */
        for(unsigned delay=0;delay<5;delay++){
            fixture f[2]={0};w1_cpu c[2];
            for(unsigned v=0;v<2;v++){
                setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb);
                bit_put(&c[v],0,1);bit_put(&c[v],0x72,1);
                f[v].x[0x346c]=1;f[v].x[0x7e26]=0xfa;f[v].x[0x5008]=4;f[v].x[0x50ec]=0x15;
                wait50=delay;hold50=delay==4;
                unsigned n=until(&c[v],&f[v],0x721d,0,hold50?180:2000,0);steps+=n;
                assert(f[v].x[0x5004]==(hold50?4:0xff)&&f[v].x[0x7008]==0xff&&!bit_get(&c[v],0x72));
                if(hold50)check_retained(&c[v],&f[v]);
                if(hold50){assert(n==180&&c[v].pc>=0xc0d3&&c[v].pc<=0xc0da&&reads50>4&&f[v].x[0x50ec]==0x80);}
                else {
                    assert(c[v].pc==0xeff0&&reads50==delay+1&&f[v].x[0x50ec]==0);
                    check_reset(&c[v],&f[v],0xc177);assert(cb68(&c[v])==0xcdf2);
                    for(unsigned j=0;j<15;j++)assert(f[v].x[0x3488+j]==0&&f[v].x[0x4c1c + j]==0xee);
                }
            }
            compare(c,f);if(delay==4)stuck++;else wait++;
        }
        /* Independent post-E8 cleanup prefix. Error/context records are
           actually cleared across all 15 slots before further transport reset.
           This is not a continuous replay across the unknown E8 access. */
        {
            fixture f[2]={0};w1_cpu c[2];
            for(unsigned v=0;v<2;v++){
                setup(&c[v],&f[v],image[v]+0x10000+0x20000*b,rb);
                for(unsigned j=0;j<15;j++){f[v].x[0x3488+j]=(uint8_t)(j+1);f[v].x[0x4c1c + j]=0x5a;}
                c[v].iram[0x41]=0x55;bit_put(&c[v],0x0c,1);
                steps+=until(&c[v],&f[v],0xc09b,0xc0a4,1000,0);
                assert(c[v].pc==0xc0a4&&c[v].iram[0x41]==0&&!bit_get(&c[v],0x0c));
                for(unsigned j=0;j<15;j++)assert(f[v].x[0x3488+j]==0&&f[v].x[0x4c1c + j]==0xee);
                check_retained(&c[v],&f[v]);
            }compare(c,f);cleanup++;
        }
    }
    printf("{\"detach_boundary_pairs\":%llu,\"suspend_callback_pairs\":%llu,\"shared_reset_pairs\":%llu,\"retained_pairs\":%llu,\"deferred_reconnect_pairs\":%llu,\"finite_wait_pairs\":%llu,\"nonclearing_wait_pairs\":%llu,\"cleanup_prefix_pairs\":%llu,\"instructions_both\":%llu}\n",detach,suspend,reset,retain,defer,wait,stuck,cleanup,steps);return 0;
}

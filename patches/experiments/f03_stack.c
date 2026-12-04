/* EXP05 packed W2 local stack budget; not a physical stack/IRQ proof.
 * Reuse the qualified sparse-bus fixture, not its fixed-SP entry assumption. */
#define main original_capacity_matrix_main
#include "f03_capacity_matrix.c"
#undef main
static unsigned deny_addr=0xffff;
static int denied_read(void *ctx,uint16_t a,uint8_t*v){
 if(a==deny_addr)return -1;
 return rd(ctx,a,v);
}
static unsigned monitored(w1_cpu*c,unsigned start,unsigned end,unsigned alt,unsigned *peak,unsigned *wrap,struct emu_fault*f){
 c->pc=start;*peak=direct_get(c,0x81);*wrap=0;
 for(unsigned i=0;i<512;i++){
  if(c->pc==end||c->pc==alt)return i;
  unsigned sp=direct_get(c,0x81);
  if(emu_step_profile(c,f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK)return 0;
  unsigned next=direct_get(c,0x81);
  if(sp>=0xfe&&next<=1){*wrap=1;return 0;}
  if(next>*peak)*peak=next;
 }
 return 0;
}
static void fixture(w1_cpu*c,uint8_t*code,struct bus*b,unsigned rb,unsigned lun,unsigned idx,unsigned sp,unsigned k){
 init(c,code,b,rb);
 for(unsigned i=0;i<256;i++)c->iram[i]=(uint8_t)(i*19+sp+rb*7+k);
 c->iram[0x40]=lun;c->iram[0x43]=k==4?8:idx;c->iram[0x41]=0;c->iram[0x42]=0;
 direct_put(c,0x81,(uint8_t)sp);direct_put(c,0xf0,(uint8_t)(sp^0xa5));
 uint64_t cap=0x100000001ULL;
 uint64_t lba=k==2?cap:k==3?0x1000000000000ULL:cap-1;
 unsigned count=k==1?2:k==5?0:1;
 map(b,0x3fa9,1,0);map(b,0x3faa,1,0);map(b,0x3508,2,1);map(b,0x3488+lun,0x99,1);
 for(unsigned i=0;i<8;i++)map(b,0x3a08+i,(uint8_t)(lba>>(56-8*i)),0);
 for(unsigned i=0;i<4;i++)map(b,0x3a10+i,(uint8_t)(count>>(24-8*i)),0);
 for(unsigned i=0;i<12;i++)map(b,0x3558+i,0xa5,1);
 for(unsigned i=0;i<6;i++)map(b,0x4cfe + idx*0x78+i,(uint8_t)(cap>>(8*i)),0);
 c->xread=denied_read;
}
int main(int argc,char**argv){
 static uint8_t mod[SIZE],stock[SIZE];unsigned long long total=0,passed=0,invalid=0,zero=0,traps=0,wraps=0,local_extra=0;
 unsigned peakdelta=0,peakabsolute=0;
 const unsigned sps[]={0x6f,0x7f,0xa0,0xe0,0xf0,0xfc};
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],stock)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++)for(unsigned lun=0;lun<2;lun++)for(unsigned idx=0;idx<8;idx++){
   for(unsigned z=0;z<sizeof sps/sizeof *sps;z++)for(unsigned k=0;k<6;k++){
    unsigned sp=sps[z],peak,wrap;struct bus b={0};w1_cpu c;struct emu_fault f;
    fixture(&c,mod,&b,rb,lun,idx,sp,k);
    uint8_t frame[256];memcpy(frame,c.iram,256);
    unsigned n=monitored(&c,0x496c,0x3168,0x497d,&peak,&wrap,&f);
    if(!n||wrap||direct_get(&c,0x81)!=(sp+(k==0?2:0))||direct_get(&c,0xf0)!=(sp^0xa5))fprintf(stderr,"n=%u wrap=%u sp=%02x B=%02x pc=%04x fault=%u addr=%04x\n",n,wrap,direct_get(&c,0x81),direct_get(&c,0xf0),c.pc,f.reason,f.address);
    CHECK(n&&!wrap&&direct_get(&c,0x81)==sp+(k==0?2:0)&&direct_get(&c,0xf0)==(sp^0xa5));
    /* Explicit frame bytes, well above the direct-variable region. */
    CHECK(!memcmp(c.iram+0x60,frame+0x60,sp-0x60+1));
    CHECK(peak>=sp&&peak-sp<=3);
    if(k==0){
     struct bus orig_bus={0};w1_cpu orig;unsigned orig_peak,orig_wrap;struct emu_fault orig_fault;
     fixture(&orig,stock,&orig_bus,rb,lun,idx,sp,k);
     CHECK(monitored(&orig,0x496c,0x3168,0x497d,&orig_peak,&orig_wrap,&orig_fault)&&!orig_wrap);
     CHECK(c.pc==0x3168&&orig.pc==c.pc&&c.iram[0x42]==0&&peak==sp+3&&orig_peak==sp+2);
     CHECK(!memcmp(c.iram+sp+1,orig.iram+sp+1,2));
     CHECK(!memcmp(c.sfr,orig.sfr,128)&&equal_valid(&orig_bus,&b));
     passed++;local_extra++;
    }
    else if(k==5){CHECK(c.pc==0x497d&&c.iram[0x42]==0);zero++;}
    else{CHECK(c.pc==0x497d&&c.iram[0x42]==1&&get(&b,0x3488+lun)==6);invalid++;}
    if(peak-sp>peakdelta)peakdelta=peak-sp;
    if(peak>peakabsolute)peakabsolute=peak;
    total++;
   }
   for(unsigned i=0;i<6;i++){
    struct bus b={0};w1_cpu c;struct emu_fault f;unsigned peak,wrap;
    fixture(&c,mod,&b,rb,lun,idx,0x6f,0);
    deny_addr=0x4cfe + idx*0x78+i;
    CHECK(!monitored(&c,0x496c,0x3168,0x497d,&peak,&wrap,&f)&&!wrap);
    CHECK(f.reason==EMU_XDATA&&f.address==deny_addr&&!f.write&&direct_get(&c,0x81)==0x72);
    for(unsigned j=0;j<12;j++)if(j!=4&&j!=5)CHECK(get(&b,0x3558+j)==0xa5);
    deny_addr=0xffff;traps++;
   }
   /* A caller arriving at the capacity block with a full stack cannot
    * preserve its context. Stop immediately on the first wrapping push. */
   struct bus b={0};w1_cpu c;struct emu_fault f;unsigned peak,wrap;
   fixture(&c,mod,&b,rb,lun,idx,0xff,0);
   CHECK(!monitored(&c,0x30d4,0x3168,0x497d,&peak,&wrap,&f)&&wrap);
   wraps++;
  }
 }
 printf("{\"cases\":%llu,\"valid\":%llu,\"invalid\":%llu,\"zero\":%llu,\"valid_extra_byte\":%llu,\"peak_delta\":%u,\"peak_absolute\":%u,\"denied_capacity_read_traps\":%llu,\"full_stack_wrap_counterexamples\":%llu}\n",total,passed,invalid,zero,local_extra,peakdelta,peakabsolute,traps,wraps);
 return 0;
}

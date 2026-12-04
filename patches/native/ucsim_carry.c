/* Independent standard 8051 ABI oracle, synthetic XRAM. */
#include <stdint.h>
volatile __data uint8_t marker;
volatile __data uint32_t cases;
volatile __data __at(0x30) uint8_t got_r6;
volatile __data __at(0x31) uint8_t got_r7;
volatile __data __at(0x32) uint8_t got_acc;
volatile __data __at(0x33) uint8_t got_psw;
volatile __data __at(0x34) uint8_t got_dpl;
volatile __data __at(0x35) uint8_t got_dph;
volatile __xdata __at(0x4c07) uint8_t input[4];
static void call_carry(void) __naked {
 __asm
 push 0x06
 push 0x07
 push 0xe0
 push 0xd0
 push 0x82
 push 0x83
 lcall 0xca3c
 mov _got_r6,r6
 mov _got_r7,r7
 mov _got_acc,a
 mov _got_psw,0xd0
 mov _got_dpl,0x82
 mov _got_dph,0x83
 pop 0x83
 pop 0x82
 pop 0xd0
 pop 0xe0
 pop 0x07
 pop 0x06
 ret
 __endasm;
}
void probe_done(void){for(;;){}}
static void check_case(void){
 uint8_t hit=0,nz;
 while(hit<4u&&!input[hit])++hit;
 nz=hit<4u;
 call_carry();
 if(got_r6||got_r7!=nz||got_acc!=(nz?0u:255u)||
    (got_psw&0x80u)!=(nz?0u:0x80u)||got_dpl!=(nz?7u+hit:10u)||got_dph!=0x4c){
  marker=0xe1;probe_done();
 }
 ++cases;
}
void main(void){
 uint8_t i,j,v,mask;
 __asm mov sp,#0x6f __endasm;
 marker=0x11;cases=0;
 for(mask=0;mask<16;mask++){
  for(i=0;i<4;i++)input[i]=(mask&(1u<<i))?255u:0u;
  check_case();
 }
 for(i=0;i<4;i++){
  v=0;
  do{
   for(j=0;j<4;j++)input[j]=j==i?v:0;
   check_case();
  }while(++v);
 }
 marker=0xa5;probe_done();
}

/* Standard 8051 C52 fixture, original and packed W1b0 bodies.
 * No JMicron SFR/MMIO semantics inferred. Check final register and RAM effects.
 * Shim executes with bank0, interrupts disabled and caller-save state.
 */
#include <stdint.h>
volatile __data uint8_t marker;
volatile __data uint32_t cases;
volatile __data __at(0x30) uint8_t got_a;
volatile __data __at(0x31) uint8_t got_l;
volatile __data __at(0x32) uint8_t got_h;
volatile __data __at(0x33) uint8_t got_b;
volatile __data __at(0x34) uint8_t got_psw;
volatile __data __at(0x35) uint8_t got_r6;
volatile __data __at(0x36) uint8_t got_r7;
volatile __data __at(0x37) uint8_t got_sp;
volatile __data __at(0x2c) uint8_t cursor_h;
volatile __data __at(0x2d) uint8_t cursor_l;
volatile __xdata __at(0xe792) uint8_t a_pair[2];
volatile __xdata __at(0xf69d) uint8_t cfg[3];
volatile __xdata __at(0xe7c2) uint8_t b_pair[2];
volatile __xdata __at(0xe7d9) uint8_t ring[6];
volatile __data __at(0x38) uint8_t seed;
volatile __data __at(0x39) uint8_t expected_sp;
static void call_a(void) __naked {
 __asm
 push 0x06
 push 0x07
 push 0xe0
 push 0xd0
 push 0xf0
 push 0x82
 push 0x83
 mov a,0x38
 mov b,0x38
 mov 0x82,0x38
 mov 0x83,0x38
 mov r6,0x38
 mov r7,0x38
 mov 0x39,sp
 lcall 0xacd0
 mov _got_a,a
 mov _got_b,b
 mov _got_psw,0xd0
 mov _got_l,0x82
 mov _got_h,0x83
 mov _got_r6,r6
 mov _got_r7,r7
 mov _got_sp,sp
 pop 0x83
 pop 0x82
 pop 0xf0
 pop 0xd0
 pop 0xe0
 pop 0x07
 pop 0x06
 ret
 __endasm;
}
static void call_b(void) __naked {
 __asm
 push 0x06
 push 0x07
 push 0xe0
 push 0xd0
 push 0xf0
 push 0x82
 push 0x83
 mov a,0x38
 mov b,0x38
 mov 0x82,0x38
 mov 0x83,0x38
 mov r6,0x38
 mov r7,0x38
 mov 0x39,sp
 lcall 0xa999
 mov _got_a,a
 mov _got_b,b
 mov _got_psw,0xd0
 mov _got_l,0x82
 mov _got_h,0x83
 mov _got_r6,r6
 mov _got_r7,r7
 mov _got_sp,sp
 pop 0x83
 pop 0x82
 pop 0xf0
 pop 0xd0
 pop 0xe0
 pop 0x07
 pop 0x06
 ret
 __endasm;
}
static void call_ring(void) __naked {
 __asm
 push 0x06
 push 0x07
 push 0xe0
 push 0xd0
 push 0xf0
 push 0x82
 push 0x83
 mov a,0x38
 mov b,0x38
 mov 0x82,0x38
 mov 0x83,0x38
 mov r6,0x38
 mov r7,0x38
 mov 0x39,sp
 lcall 0xa5d4
 mov _got_a,a
 mov _got_b,b
 mov _got_psw,0xd0
 mov _got_l,0x82
 mov _got_h,0x83
 mov _got_r6,r6
 mov _got_r7,r7
 mov _got_sp,sp
 pop 0x83
 pop 0x82
 pop 0xf0
 pop 0xd0
 pop 0xe0
 pop 0x07
 pop 0x06
 ret
 __endasm;
}
void probe_done(void){for(;;){}}
static void check(uint8_t ok){if(!ok){marker=0xe1;probe_done();}++cases;}
void main(void){
 uint8_t i;
 __asm mov sp,#0x6f __endasm;
 marker=0x11;cases=0;seed=0;
 do{
   a_pair[0]=seed;a_pair[1]=seed;cursor_h=seed;cursor_l=seed;
   call_a();
   check(a_pair[0]==0xab&&a_pair[1]==0xf1&&got_a==0xf1&&got_l==0x93&&got_h==0xe7&&got_b==seed&&got_r6==seed&&got_r7==seed&&got_sp==expected_sp&&cursor_h==seed&&cursor_l==seed);
   for(i=0;i<3;i++)cfg[i]=seed;
   b_pair[0]=seed;b_pair[1]=seed;
   call_b();
   check(cfg[0]==0x32&&cfg[1]==seed&&cfg[2]==0xfa&&b_pair[0]==0xaa&&b_pair[1]==0x8d&&got_a==0x8d&&got_l==0xc3&&got_h==0xe7&&got_b==seed&&got_r6==seed&&got_r7==seed&&got_sp==expected_sp&&cursor_h==seed&&cursor_l==seed);
   for(i=0;i<6;i++)ring[i]=seed;
   call_ring();
   check(ring[0]==0xad&&ring[1]==0xa0&&ring[2]==0xe7&&ring[3]==0xd9&&ring[4]==0xe7&&ring[5]==0xd9&&got_a==0xa0&&got_l==0xda&&got_h==0xe7&&got_b==seed&&got_r6==0xe7&&got_r7==0xd9&&got_sp==expected_sp&&cursor_h==0xe7&&cursor_l==0xd9);
 }while(++seed);
 marker=0xa5;probe_done();
}

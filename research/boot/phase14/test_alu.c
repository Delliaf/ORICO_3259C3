/* Independent arithmetic oracle for the C lift's 8051 ADD/ADDC/SUBB. */
#include "w1_cpu.h"
#include <assert.h>
#include <stdio.h>
static int signed_byte(unsigned n) { return n<128?(int)n:(int)n-256; }
int main(void) {
    unsigned long count=0;
    for (unsigned a=0;a<256;a++) for (unsigned b=0;b<256;b++)
    for (unsigned carry=0;carry<2;carry++) for (unsigned sub=0;sub<2;sub++) {
        w1_cpu c={0};direct_put(&c,0xe0,(uint8_t)a);direct_put(&c,0xd0,0x18);
        alu(&c,(uint8_t)b,carry,sub);parity(&c);
        int v=sub?(int)a-(int)b-(int)carry:(int)a+(int)b+(int)carry;
        int sv=sub?signed_byte(a)-signed_byte(b)-(int)carry:signed_byte(a)+signed_byte(b)+(int)carry;
        int low=sub?(int)(a%16)-(int)(b%16)-(int)carry:(int)(a%16)+(int)(b%16)+(int)carry;
        unsigned res=(uint8_t)v,p=0;for(unsigned bit=0;bit<8;bit++)p^=(res>>bit)&1;
        assert(direct_get(&c,0xe0)==res);
        assert(bit_get(&c,0xd7)==(unsigned)(v<0||v>255));
        assert(bit_get(&c,0xd6)==(unsigned)(low<0||low>15));
        assert(bit_get(&c,0xd2)==(unsigned)(sv< -128||sv>127));
        assert(bit_get(&c,0xd0)==p);
        assert((direct_get(&c,0xd0)&0x18)==0x18);count++;
    }
    printf("%lu exhaustive arithmetic cases PASS\n",count);return 0;
}

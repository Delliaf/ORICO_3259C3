/* Synthetic standard-8051 fixture. No MMIO or vendor firmware. */
#include "jm_lifecycle.h"
volatile __data uint8_t jm_probe_marker;
volatile __data uint32_t jm_probe_cases;
volatile __data uint8_t jm_probe_fail_status, jm_probe_fail_error, jm_probe_fail_dir;
static const __code uint8_t errors[8] = {0x2e,0x01,0x28,0x27,0x03,0x20,0x23,0x2b};
static uint8_t expected(uint8_t status,uint8_t error,uint8_t dir) {
    uint8_t i;
    /* Independent priority oracle, highest relevant error bit. */
    if (status>=128u) return 0x2cu;
    if ((status/32u)%2u) return 0x26u;
    if (!(status%2u)) return 0;
    for (i=7;i>0;--i) {
        if ((error>>i)&1u) return i==6u && dir ? 0x15u : errors[i];
    }
    return errors[0];
}
void jm_probe_done(void) { for (;;) {} }
void main(void) {
    uint8_t s=0,e=0,d;
    jm_probe_marker=0x11u;
    jm_probe_cases=0;
    do {
        do {
            for (d=0;d<2u;++d) {
                if (jm_w2_status_code(s,e,d)!=expected(s,e,d)) {
                    jm_probe_fail_status=s; jm_probe_fail_error=e; jm_probe_fail_dir=d;
                    jm_probe_marker=0xe1u; jm_probe_done();
                }
                ++jm_probe_cases;
            }
        } while (++e);
    } while (++s);
    jm_probe_marker=0xa5u; jm_probe_done();
}

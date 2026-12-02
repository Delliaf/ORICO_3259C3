/* Narrow opaque host ABI for the Python runner. No hardware backend. */
#include "cpu.h"
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif
struct session { w1_cpu cpu; uint8_t code[]; };
API unsigned emu_session_abi(void) { return 1; }
API void *emu_session_create(const uint8_t *code,size_t size,uint16_t pc) {
    if (!code || !size || size>65536) return NULL;
    struct session *s=malloc(sizeof *s+size);
    if (!s) return NULL;
    memcpy(s->code,code,size); emu_init(&s->cpu,s->code,size);s->cpu.pc=pc;return s;
}
API void emu_session_destroy(void *handle) { free(handle); }
API unsigned emu_session_pc(void *handle) { return ((struct session *)handle)->cpu.pc; }
/* result[0..5]: original PC, address, opcode, opcode valid, space, write */
API int emu_session_step(void *handle,uint16_t *result) {
    struct session *s=handle;struct emu_fault f;
    enum emu_reason reason=emu_step(&s->cpu,&f);
    result[0]=f.pc;result[1]=f.address;result[2]=f.opcode;result[3]=f.opcode_valid;result[4]=(uint16_t)f.space;result[5]=f.write;
    return (int)reason;
}
API void emu_session_state(void *handle,uint8_t *iram,uint8_t *sfr) {
    struct session *s=handle;
    memcpy(iram,s->cpu.iram,256);memcpy(sfr,s->cpu.sfr,128);
}

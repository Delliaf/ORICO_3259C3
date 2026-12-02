/* Narrow opaque host ABI for the Python runner. Explicit optional XDATA callbacks. */
#include "cpu.h"
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif
struct session { w1_cpu cpu; enum emu_profile profile; uint8_t map[65536]; uint8_t code[]; };
API unsigned emu_session_abi(void) { return 4; }
API void *emu_session_create(const uint8_t *code,size_t size,uint16_t pc,const uint8_t *map) {
    if (!code || !size || size>65536) return NULL;
    if (map && size!=65536) return NULL;
    if (map) for (size_t i=0;i<size;i++) if (map[i]>2) return NULL;
    struct session *s=malloc(sizeof *s+size);
    if (!s) return NULL;
    memset(s->map,0,sizeof s->map);
    if (map) memcpy(s->map,map,size); else memset(s->map,1,size);
    memcpy(s->code,code,size); emu_init(&s->cpu,s->code,size);s->cpu.pc=pc;s->profile=EMU_FLAT;return s;
}
API void emu_session_destroy(void *handle) { free(handle); }
API unsigned emu_session_pc(void *handle) { return ((struct session *)handle)->cpu.pc; }
/* result[0..5]: original PC, address, opcode, opcode valid, space, write */
API int emu_session_step(void *handle,uint16_t *result,unsigned irq_active) {
    struct session *s=handle;struct emu_fault f;
    enum emu_reason reason=emu_step_mapped(&s->cpu,&f,s->profile,irq_active,s->map);
    result[0]=f.pc;result[1]=f.address;result[2]=f.opcode;result[3]=f.opcode_valid;result[4]=(uint16_t)f.space;result[5]=f.write;
    return (int)reason;
}
/* Entry is atomic; unknown vectors do not modify CPU or acknowledge IRQ. */
API int emu_session_irq_enter(void *handle,uint16_t vector) {
    struct session *s=handle;
    if (s->map[vector]!=1) return s->map[vector]==2?EMU_MASK_ROM:EMU_CODE;
    push_pc(&s->cpu,s->cpu.pc);
    s->cpu.pc=vector;
    return 0;
}
API void emu_session_state(void *handle,uint8_t *iram,uint8_t *sfr) {
    struct session *s=handle;
    memcpy(iram,s->cpu.iram,256);memcpy(sfr,s->cpu.sfr,128);
}

API int emu_session_profile(void *handle,unsigned profile) {
    struct session *s=handle;
    if (profile>1 || (profile==1 && direct_get(&s->cpu,0x86)>1)) return -1;
    s->profile=(enum emu_profile)profile; return 0;
}
API void emu_session_bus(void *handle,w1_xread_fn rd,w1_xwrite_fn wr) {
    struct session *s=handle; s->cpu.xread=rd; s->cpu.xwrite=wr;
}
API int emu_session_restore(void *handle,uint16_t pc,const uint8_t *iram,const uint8_t *sfr) {
    struct session *s=handle;
    if (!iram || !sfr || (s->profile==EMU_DUAL_DPTR_EXPERIMENTAL && sfr[6]>1)) return -1;
    memcpy(s->cpu.iram,iram,256); memcpy(s->cpu.sfr,sfr,128); s->cpu.pc=pc; return 0;
}

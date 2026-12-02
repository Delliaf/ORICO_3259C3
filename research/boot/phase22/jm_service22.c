/* Host-only semantic projection of W1 management packet routing. */
#include <stdint.h>
typedef struct { uint16_t target; uint8_t deferred, error; } jm_route;
jm_route jm_service_route(uint8_t major, uint8_t minor) {
    switch (major) {
    case 1:
        switch (minor) {
        case 1: return (jm_route){0x68d9,0,0};
        case 2: return (jm_route){0xa8b6,0,0};
        case 3: return (jm_route){0xa2ee,0,0};
        case 4: return (jm_route){0x9d91,0,0};
        case 5: return (jm_route){0xaaa2,0,0};
        }
        break;
    case 2:
        switch (minor) {
        case 1: return (jm_route){0x6667,0,0};
        case 2: return (jm_route){0x437d,0,0};
        case 3: return (jm_route){0xa340,1,0};
        case 4: return (jm_route){0x926b,0,0};
        }
        break;
    case 3:
        switch (minor) {
        case 1: return (jm_route){0x6098,0,0};
        case 2: return (jm_route){0x4971,0,0};
        case 3: return (jm_route){0xa51c,1,0};
        case 4: return (jm_route){0x4074,1,0};
        case 6: return (jm_route){0xaa63,1,0};
        case 7: return (jm_route){0xaa78,1,0};
        }
        break;
    case 4:
        if (minor==1) return (jm_route){0x792a,1,0};
        break;
    default: return (jm_route){0xac91,0,1};
    }
    return (jm_route){0xac9e,0,2};
}
/* Arbitration at 99A2, before entering 7AC4. */
typedef struct { uint16_t base; uint8_t state; } jm_choice;
jm_choice jm_service_buffer(uint8_t pending4,uint8_t pending2,uint8_t occupied) {
    if (occupied || (!pending4 && !pending2)) return (jm_choice){0,0};
    return pending4 ? (jm_choice){0xd400,1} : (jm_choice){0xd200,2};
}
/* Copy the ATA taskfile-like fields to the logical FD or F7 register bank.
 * Output is a host structure, never an actual hardware transaction. */
typedef struct { uint8_t fields[11], opcode; } jm_taskfile;
jm_taskfile jm_service_taskfile(const uint8_t p[32]) {
    jm_taskfile t;
    for (unsigned i=0;i<11;++i) t.fields[i]=p[0x12+i];
    t.opcode=p[0x1e];
    return t;
}
/* 8272..82A6: response trailer fields; CRC / hardware transform not included. */
void jm_response_trailer(uint8_t p[512], const uint8_t status[10], uint8_t v9b,uint8_t v9a) {
    for (unsigned i=0;i<10;++i) p[0x1f0+i]=status[i];
    p[0x1fa]=v9b; p[0x1fb]=v9a;
}

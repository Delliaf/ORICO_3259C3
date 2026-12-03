#ifndef JM_ACCESS_H
#define JM_ACCESS_H
#include "jmicron_platform.h"
enum { JM_OK=0, JM_IO_ERROR=-1, JM_BAD_ARGUMENT=-2 };
#if defined(JM_TARGET_COMPILE_ONLY)
#if !defined(__SDCC_mcs51)
#error "Target probe requires SDCC MCS51"
#endif
/* Compile-only access shape. MOVX completion is not media completion;
 * no detection of hardware errors is implemented by this backend. Never link
 * these functions into an executable firmware before the hardware gate. */
typedef struct { uint8_t reserved; } jm_bus;
static inline int jm_bus_valid(jm_bus *b) { (void)b;return 1; }
static inline int jm_rd(jm_bus *b,uint16_t a,uint8_t *v) { (void)b;*v=*(volatile __xdata uint8_t *)a;return JM_OK; }
static inline int jm_wr(jm_bus *b,uint16_t a,uint8_t v) { (void)b;*(volatile __xdata uint8_t *)a=v;return JM_OK; }
#else
#if defined(__SDCC_mcs51)
#error "Target backend must be explicitly selected for compile-only probe"
#endif
typedef int (*jm_read_fn)(void *,uint16_t,uint8_t *);
typedef int (*jm_write_fn)(void *,uint16_t,uint8_t);
typedef struct { void *ctx; jm_read_fn read; jm_write_fn write; } jm_bus;
static inline int jm_bus_valid(jm_bus *b) { return b && b->read && b->write; }
static inline int jm_rd(jm_bus *b,uint16_t a,uint8_t *v) { return b->read(b->ctx,a,v)?JM_IO_ERROR:JM_OK; }
static inline int jm_wr(jm_bus *b,uint16_t a,uint8_t v) { return b->write(b->ctx,a,v)?JM_IO_ERROR:JM_OK; }
#endif
#endif

#ifndef JM_INLINE_H
#define JM_INLINE_H
#include <stdint.h>
#include <stddef.h>
/* Software representation of W2 compiler inline tables, not a physical CODE map. */
enum jm_inline_status { JM_INLINE_OK=0, JM_INLINE_BAD_ARGUMENT=1, JM_INLINE_TRUNCATED=2, JM_INLINE_UNTERMINATED=3, JM_INLINE_IO=4 };
/* Table records: big-endian target followed by 1/2 byte key. Zero target
 * followed by big-endian default. First match wins. Caller supplies an
 * explicitly bounded table, not a guessed ROM region. */
uint8_t jm_inline_lookup(const uint8_t *table,size_t len,uint8_t width,uint16_t key,uint16_t *target);
/* W2 5A62: four bytes from inline CODE to XDATA, modulo 65536 destination.
 * Host/simulator callback only. Stop on first failed store, no rollback. */
#ifndef __SDCC_mcs51
typedef int (*jm_inline_store)(void *,uint16_t,uint8_t);
uint8_t jm_inline_copy4(const uint8_t *bytes,size_t len,uint16_t dst,void *ctx,jm_inline_store write);
#endif
#endif

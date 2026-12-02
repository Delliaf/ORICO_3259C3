#ifndef W1_MODELS_H
#define W1_MODELS_H
#include <stdint.h>
/* Owner-local test interface. Not a hardware driver. XDATA and SFR remain
 * separate; callers provide explicit memory model. No real device backend. */
typedef uint8_t (*w1_read_fn)(void *, uint16_t);
typedef void (*w1_write_fn)(void *, uint16_t, uint8_t);
typedef struct { void *ctx; w1_read_fn read; w1_write_fn write; } w1_bus;
/* Stable IDs are bank:decoded offset, not physical addresses. */
int w1_effect(w1_bus *bus, unsigned bank, uint16_t entry, uint8_t selector);
int w1_pointer(unsigned bank, uint16_t entry, uint8_t index, uint16_t *result);
#endif

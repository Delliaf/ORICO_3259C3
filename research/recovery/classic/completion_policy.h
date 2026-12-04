/* Portable storage completion policy. Serialized caller required.
 * No device, interrupt, transport or nonvolatile-state implementation.
 * A fresh, non-reused session epoch is supplied by the embedding system.
 * Initialize only explicitly zero-initialized storage. Reinitialization is refused.
 * Quiesce and retire all outstanding obligations before rotating the epoch.
 * Generations are disjoint between ports and never reused within an epoch.
 * A terminal outcome is staged until the backend confirms no remaining work.
 * An actual acknowledgement is required separately for retirement.
 */
#ifndef CLASSIC_COMPLETION_POLICY_H
#define CLASSIC_COMPLETION_POLICY_H
#include <stdint.h>
#include <stdbool.h>
enum { CP_PORTS = 2 };
typedef enum { CP_EMPTY, CP_PENDING, CP_DURABLE, CP_FAILED, CP_CANCELLED } cp_state;
typedef enum { CP_UNKNOWN, CP_CONFIRMED_DURABLE, CP_ERROR, CP_TIMEOUT } cp_event;
typedef struct { uint64_t epoch; uint32_t generation; uint32_t tag; uint8_t port; } cp_token;
typedef struct { uint32_t generation; uint32_t tag; uint8_t state; uint8_t reason; bool settled; } cp_slot;
typedef struct { uint64_t epoch; cp_slot slots[CP_PORTS]; bool quiescing; } cp_context;
bool cp_init(cp_context *c, uint64_t fresh_epoch);
bool cp_quiesce(cp_context *c);
bool cp_rotate_epoch(cp_context *c, uint64_t fresh_epoch);
bool cp_begin(cp_context *c, uint8_t port, uint32_t tag, cp_token *out);
bool cp_complete(cp_context *c, const cp_token *token, cp_event event);
bool cp_cancel_port(cp_context *c, uint8_t port);
/* Caller must attest backend quiescence, not merely a timeout or cancel request. */
bool cp_confirm_settled(cp_context *c, const cp_token *token, cp_state expected_outcome);
bool cp_ready_to_ack(const cp_context *c, const cp_token *token);
cp_event cp_failure_reason(const cp_context *c, const cp_token *token);
bool cp_retire(cp_context *c, const cp_token *token, cp_state acknowledged);
cp_state cp_query(const cp_context *c, const cp_token *token);
#endif

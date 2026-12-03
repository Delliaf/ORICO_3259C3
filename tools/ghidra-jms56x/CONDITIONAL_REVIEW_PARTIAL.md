# Conditional review — partial persistent lab result
Parent 245243c8a217656cb8c5cf159f33d46cd3f0f7de. Source checkpoint 3a4cb95507bfe92bc168540d4ddab0f0ef9f3cab; exact server source read back through GitHub. New read-only review representation links conditional membership to saved Ghidra P-code rows and retains raw edges separately. No executable C, flow override, helper side-effect model, termination or hardware claim.

Actual invocation on persistent server via orico-run --light ghidra:
    python3 -B conditional_review.py PRIVATE_SCRATCH --out NEW_PRIVATE_OUT

The command exceeded 60 seconds. Read-only inspection of private output confirmed W1b0 review: one region, 16 memberships, 11 inline records, eight exact ordinary refusals, seven remaining conditional refusals, five ordinary calls with assumed normal return. W1b1: zero new regions, four exact ordinary and four conditional refusals. Outputs are produced only after per-view pin, root, body, raw edge, historical aggregate and P-code checks. W2 output and final aggregate absent at inspection; no full success or exit code available. Historical per-row archive comparison not rerun (full Phase16 archive not present in role scratch); historical aggregate matched for completed W1 views. No new Ghidra execution. Synthetic tests of the new wrapper NOT RUN.

Repeated runner calls timed out (60 s, 30 s, and even a 10 s light true). Read-only SFTP responsive; monitoring reported no OOM kills but high memory pressure at last sample. Root cause unconfirmed. Attempted streaming change did not reach source at last readback; existing source is exactly the partial-run version. No process killed, locks removed or system settings altered. Private detailed review output retained; no private data exported. Source publication does not qualify W2.

Next: INFRA diagnose runner availability; resume cleanly from published checkpoint, reconcile existing untracked server copy without overwriting. Stream P-code/hash verification and reduce peak memory, add synthetic negative controls, rerun remaining W2 and verify exact full aggregate twice. Preserve all prior formal blockers.

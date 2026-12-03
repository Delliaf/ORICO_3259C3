# DIAG.6d — original W2 status, cleanup and queue ingress

2026-12-02; PR14/Issue1; experiment pin ba2b72e5dd07b54330289ba7f1e5b9d8b32acb0a; publication parent ba2b72e5dd07b54330289ba7f1e5b9d8b32acb0a. DIAG paths only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e consulted. DIAG6c and Phase22A6f handoffs read; PR16 01c7e5d41153013a25b06fe4321601e693a99256, PR21 ec653e01792349466f5c1391afba173362b8ca1a, PR10 cbaf74c80da6a0d6da8b4fa55b9d8c64d8448624 noted. No new parallel code consumed. No hardware commands, device I/O, patch, or original data upload.

## A — status continuation

Original A58D calls D95D/D503/CFDA; all three must permit progress. A001 clears and initializes 16-byte status header at 4B10; type03, tag from 35D1/35D2, status byte 0 or 2 depending on IRAM42. For zero sense flag at 3488+IRAM40, length at 4B1E/1F=0. 935F then prepares mode-dependent transmission: mode bit00 set writes 7028/29 and 5061/62=16/0, 7026=2; clear copies 16-byte header to 1480 and sets 0068=16,006B=0. A58D then updates context via B69E and schedules B974 in IRAM5C:5D. 16384 original-fragment cases across both modes, flag25/02 combinations, two statuses, all tags with complementary low byte, port selector 0/7 and two context flag fixtures. Verify header, selected context writes, readiness and continuation; status type03 interpretation as status IU is consistent with UAS, not proof of actual wire format in every transport. Sense-bearing branch A03B/74FD not tested. No actual success status asserted for physical I/O. 62 rejected readiness/busy combinations return unchanged.

935F tests sense length <=64. Fourteen invalid combinations stop in D6B7, an unconditional self-loop after writing error12 to 3543 and 3FD0 and invoking DC55 (IE state changes). Expected instruction-limit nonprogress, no physical failure observed. The code is not a robust generic error-return API.

## A — cleanup

B974 on readiness from D95D sets continuation 551C, calls D299, updates bit20 from XDATA78E0, and clears context flags. If bit02 clear, mode bit00 set loops over XDATA50E2 until zero, setting bit7 of 502F on each iteration. No local timeout in B994..B9A1. Mode clear instead writes 008B=0 twice. 12288 cases across both modes/bit02/ready/queue states, three supplied drain durations and all prior 502F values. Verify ordered writes and continuation. A separate constant-nonzero fixture hits instruction limit as expected. No real timing, scheduler or reset proof.

## A — input queue record

Original 551C with 78E5 nonzero returns with continuation C7B7 (255 cases). Otherwise under bit23=1, D08E selects queue index via 78E2 and 3FAD/3FAF, validates index <32, copies 32-byte record from 3000+32*slot to 35D0 via AB00, including opcode at 35DF, reads two metadata bytes at 41F3+2*slot and 41F4+2*slot into IRAM48/49, writes 7806=slot. 16384 cases over all 32 slots, all 256 synthetic record seeds and two metadata values. Stop before 55D1; C65E stubbed on this fixture, 55D1..5617 later scheduling and queue index provenance still open. Initial expectation incorrectly treated ADD A,ACC as adding literal E0; corrected fixture to double slot, not original bytes. No CDB hardware ingress or actual command scheduling claimed. Separate DIAG6b dispatcher and DIAG6c read/setup experiments compose conceptually, not autonomous whole-program replay.

## B/C — diagnostic scope and safety

Stock register read exists and its response reaches the original transport/status routines under explicit synthetic entry conditions. No UART-over-USB demonstrated. Additional static DF state branches include fixed-register read at 0D79, one-byte response at 0E04, and an inverse copy from response buffer to selected XDATA at 0E8D. These are not a complete command contract or safe read whitelist; some paths mutate state. Do not execute arbitrary vendor commands. Firmware remains unmodified; no physical USB/IRQ/DMA proof. Next 55D1/7710 dispatch, sense-bearing status, DF alternate branch inventory and state-specific read candidates; no live read permission.

## Reproduction

Python 3.13.5, owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998, ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, raw 524288-byte SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, duplicate W2 equal. Phase10 VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e unchanged.
    python diag6d.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6d.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
Two completed runs exit0, byte identical, 45388 scenarios each (16384 status,62 gates,12288 cleanup,16384 ingress,255 ingress guard,14 expected fatal loops,1 expected drain nonprogress). Source SHA256 c3cb8ef4006dca667dd9f19d9f88430c37db8b2e7667e84daba73244a5b5ac30, Git blob 305eb74f578c21e4f2b8ab469fd850254c961498; result SHA256 d4630a2678678c1585cd7e546814e724036b322d7de3f8d551fe8a5137013c8c, Git blob 1543a31313675146e94882c5f9c65253e67b6e48; exact Git blobs match local. Independent Ghidra/E4 replay NOT RUN; complete USB exchange, actual hardware and safe addresses NOT RUN.

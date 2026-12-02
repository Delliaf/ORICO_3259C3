# W05 — group versus selected-context recovery, static preflight

2026-12-03, PR11 / Issue5, parent 19ec97a5bb47f2e208ebb3f80b331e22ebc7016a. No new firmware edits. Native replay blocked by stopped ATL.

## Inputs and synchronization

Read current main AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425, current.json 4897c7d56d0b37771a308a94877fb003f2340822. Live W01/DIAG 27354da50ff481bc0f733eaa15c9d0e247a46441, W08.18 c3185b2348502ee0ae3dae1343b8658ede132795, emulator fcd1f541b8dca36e34b01653a0287e43b119eacd, Ghidra 7dab86687242671aa853feb67265f29022138806 handoffs read. W01 Phase23G remains actual mode1 RW with supplied status and selector observations. DIAG owner bench0.1.4 reports13/13 read-only SCSI GOOD, B1=1, power enabled/raw6000, one expendable disk, installed image hash/disk type not established; no direct evidence of physical RPM source, rail, E2 or recovery. Ghidra now covers43/43 W2 MOVC sites, global domains still TOP; not closure of CODE alias risk. W08.18 joint hybrid separate from Classic. No change of scope or hardware authorization.

ATL orico-infra-lab initially Running/Ready. Own /workspace/orico-lab/worktrees/w05/.w05-local original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, R1 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491, E2 50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3 all verified. Private pinned ABI15 core from3f9584fa8356ab3024f0287089d49bb3c00d7a17 exact blobs cpu.c869e3277aa83a5784eafd71ac6482cec049865c9, cpu.h7b5c698ab8d9ae2db1d7fd9789f89308b749de8a, w1_cpu.h6531553378c6b952ba20e4a86b016140fcd49eb8. Initial shell brace-expansion command failed under sh; explicit paths verified. No mutable sibling build input.

## A — static recovery scope and continuation destruction

Original W2 bank0 inspected before infrastructure stop. Prior checkpoint's 7CC0 disassembly shows actual dispatcher optionally calls60:61, then68:69, then6C:6D only if bit10 set; follows5901 and loops via7C6F. No new native replay.

B085 saves incoming context351E, clears351F; if6387.bit0 set, DEC9 writes6387=80 and351F=1. DF33 resets shared fields. Active path pulses6920, callsDF15, clears7019.bit7, sets5056.bit1, loads351E and calls B18F. Ordinary rejected ABD3 status may reach here under active6387 observation; real physical reachability remains open.

B18F branches:
- R7=10 OR IRAM47 !=0E ->3513=0,3514=10 (group).
- Otherwise R7<0F ->3513=IRAM[4A+R7],3514=0 (selected context).
- Otherwise ->3514=FF,3513 unchanged (invalid branch).
All set bit7E and bit10, clear34, install6C:6D=DB3A. This distinguishes logical recovery scope, NOT proven independent SATA port. IRAM47 semantics and IRAM4A mapping not established physically. Do not force47=0E or3514=0 globally: that would affect other behavior.

DB3A writes7E11=2, installsDB47. DB47 waits for zero before installingAA9E. No autonomous timer inferred. AA9E:
-3514=0 jumps AABA regardless of3513;3514=10 enters AABA if3513<IRAM44, else schedulesD19B.
- Other values set3417.bit1 and scheduleCBAD.
AABA calls DCD9 UART helper with37; strict SFR98 read atDCD9 remains a barrier in pinned native ABI15. After that call the original increments3513 (selected as well as group), sets6922.bit5, pulses632F.bit0, installsC1A3. No physical SATA or rail meaning inferred for pulses.

C1A3 subtracts1 from3513 into349F, writes349D/E=00/02, DDF8 clears18 bytes342C..343D, writes342C=01, D695 clears IRAM45 and all six continuation bytes3424..3429; BE41 inserts C2FE (count1), installs D31D. C2FE repeats descriptor setup and D695, writes342C=0 and insertsDB54. This is a concrete static path discarding the shared continuation stack even in selected-context recovery; not proof those old entries belong to healthy commands or are valid in that state. Cannot simply remove D695 without stale-callback safety proof.

D31D writes342E=E8 then B2D2 copies349D/E/F into3437/342F/3433, calls D4B3, DED0, copies12 bytes342C..37 to6300..0B and writes6310=08,6311=0,6312=0F,6313=27, D724. D31D then sets7E2D=5 and B539 callback. 6312=0F is distinct from observed ordinary RW6312=IRAM43; its hardware meaning and E8 at342E not established. D4B3 remains strict E8 SFR read boundary; do not confuse that SFR address with byte written into342E. No claim command is ATA WRITE BUFFER or a physical reset. D19B starts UART logging, then clears6922.bit5 and349C, schedulesA332. A332 group branch tests349C vs44 and selects from4A+index; further iteration not inspected in this checkpoint.

## Objective blocker

Second read-only disassembly request returned status starting, ready false, stage stopped, stage_message "The sandbox is stopped.", next_action "The sandbox is stopped. Call start_sandbox if the user wants to use it." Independent pwd same; list_sandboxes confirms phase Stopped, ready=false, stopped=true. Coordinator notified #17 comment7362659508. No creation/start/stop/restart or retry of unknown writes. No new test executed, no candidate build or regression result; static evidence only, bank0. No assertion prior private directory survives disposable stop.

## Resume bounded experiment

Use coordinator-restored assigned worktree only, verify inputs and private pinned dependencies. Actual ABD3 rejection with6387 active and IRAM47=0/0E, valid/invalid synthetic logical context mapping; confirm B18F selection and no falsely attributed physical port. Through actual7CC0 callback dispatch, DB3A->DB47 nonzero wait then explicit expiry, AA9E strict UART trap or D19B/CBAD selection. Use separate explicit post-UART local entry AABF (not fake successful UART), C1A3 with seeded old continuation stack and neighbor descriptor/counters; verify actual D695 and BE41, D31D->D4B3 strict E8 boundary, compare original/R1/E2. Keep timing/MMIO/unknown SFR explicit. Then trace B539/C2FE/DB54/A332 and whether healthy command can progress. Coordinate UART/E8 with emulator and actual RW ingress/recovery with W01. Reject global patch or forced selected mode until physical mapping, state ownership and safe completion established.

R1/E1/E2/R2/EXP02 unchanged, no new manifest. No full G2, G3–G6, independent recovery, hardware parking or release proof. No physical device commands, merge, proprietary export or sibling edits.

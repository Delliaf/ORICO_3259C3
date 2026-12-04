# W1 callback wrapper gates — 2026-12-03

W07 #20 / PR21, parent 057e14b84b08c6ffcfeb9b57acfe421ad7797230. Same pinned main/dependency handoffs and verified private Phase16/backup as W1_CALLBACK_ORDER.md. Local ChatGPT Python only; no ATL, workflow changes or new private inputs uploaded. Reused verified decoder, checked both original W1 inner checks, both logical CODE hashes and full archived classification rows again.

New w1_callback_guards.py executes actual wrapper and nested helper instructions through a narrow independent opcode subset. Explicit XDATA read fixtures, separate IRAM/SFR, carry for RLC and bit47h, synthetic actual CALL/RET stack bytes, SP and IE preserved, no original target body or IRQ execution. Model does not implement full PSW parity or unknown hardware semantics. All candidate literal targets for matching SFR pair plus zero, all four PSW banks, two SP, two EA, two bit47 states, and 0/1/FF XDATA samples for W1b0. Duplicate contexts from irrelevant seed dimensions are intentionally included.

- W1b0 AB27/AB39/AB4B set SFR9B selector0/1/2, read XDATA EA5B; zero continues to B2/B3 computed-jump prefix, nonzero reaches RET boundary. 8640 cases, 2880 jump/5760 RET boundaries. No assumption what EA5B means physically.
- W1b0 AC1E/AC2D/AC3C/AC4B set SFR96 selector0..3, actual call58CB reads XDATA FDA3 and copies to SFR97, returns and reads A2/A3; no zero-pointer guard within these prefixes. 11520 jump boundaries. CALL frame peak+2.
- W1b1 255B/25E1/25FB set SFR96 selector0..2; actual helper1441/1444 uses IRAM bit47h to SFR97, ORs A2/A3, nonzero continues, zero stops at error logger preparation (not executing logger or subsequent loop). 1248 cases,1152 jump/96 error boundaries, CALL frame peak+2.
- W1b1 2736 clears SFR9B and reads B2/B3 without zero guard,288 jump boundaries.
- All tested prefix outcomes preserved IE and input callback pair. No direct IE writes in executed subset. No classified direct branch/call targets to the 11 wrapper entries, to the second reader instruction, or to the 112 second writer sites (archived target fields only; not exhaustive computed or inline target analysis). This is not proof of hardware interrupt entry or global exclusivity. Existing gate checks are not proven mutual exclusion.

Total21696 cases,170016 retired modeled instructions,15840 jump boundaries,5760 RET boundaries,96 zero-error boundaries; two identical local reports exit0. Report SHA256 5d7b966a46496b5ed6719dcf7fb2c9723af7943c8e826dcb4fdc727562d9ef3e. Source SHA256 6730625937da664b23d8e7b3edb2e1257547e36cef4b35799a22ce65d8379754, exact Git blob7e6f24b0fbce73e8c787656c0a064b3794ede16e. Original Ghidra/native comparison NOT RUN, no physical callback origin or IRQ scheduling. No new firmware/hardware, sibling, merge or release actions.

    python3 w1_callback_guards.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next inspect actual vector/IRQ and callback ownership, not speculative EA patches; integrate nested ABI analysis and prepare synthetic CI test reuse with coordinator. No private originals in Actions.

# W1 continuous ring mutation and callback return using archived C lift — 2026-12-03

W07 #20 / PR21, parent 9d6fd32a6b8fded4bd1db93fe9d3dd6466f4bfe5. Current main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e; AGENTS, WORKSTREAMS, coordination, ARTIFACTS read. Current W01/DIAG e067a9032ba5e5a1a8f6c87128467cc2b5ffd160 (J3l, REPORT_W1_RING blob9fc5375 and REPORT_W1_RETURN blobd0ad121; ring and continuous prepared-node evidence), W05 a705602271ba91c191f8b054267f64aa25713c2b Classic policy/wake, emulator 029c0410371cf16b0604f9b6334a4a000c04dff8 E4A-W2-CONTEXTS handoffs read; W08 cbf1d56e2560d9dac82106f6892d0b7020f01bb6 head identified, latest EXP05 report not yet consumed in this W1-only experiment. W1 and W2 physical spaces not conflated. No actual device operations.

Local ChatGPT Python3.13.5/GCC14.2.0, exact verified owner archives and decoded W1 inner checks, both raw copies/header verified. Compiled exact archived Phase14 four C/header sources with strict host warnings, hashes in aggregate report. This is a separate archived machine-code C lift, not latest native emulator or Ghidra P-code. Original and lift stay in temporary local directories, no ATL or Actions private-input use, no new workflow.

Same CPU and XDATA map through each entire session. Actual original-derived sentinel init and literal callback producer, all insertion orders and deletion orders of two selected B0 nodes/one B1 node, with actual insert/remove helpers, dispatch and actual RET between mutations. Separate list oracle checks every callback/next/prev and cursor, exact ordered mutation writes, IE for each dispatcher read, final frame bytes and SP. B1 counter checked for every sentinel/non-sentinel visit including FFFF wrap. Original B0 nonzero guard path and all three B1 forced return alternatives seeded; unused literal node callbacks initialized but not executed. External direct entry calls receive explicit synthetic FFFF return frame, B1 producer stops before 10E9 call. No manual frame cleanup between operations. Test harness controls scheduling and chooses nodes; no real IRQ, invalid topology, actual producer lifetime or autonomous execution claim. SP60/7D/7F/F0 four register banks, two initial IE values and two counter seeds; B0 counter seed irrelevant repeat. Initial test harness incorrectly stopped on first visit to dispatcher+3 (also normal fallthrough); corrected to require preceding RET and re-ran both exact final tests.

| bank | sessions | insert | remove | complete dispatch turns | steps | reads | writes | RET instructions |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|0|256|512|512|1792|136960|14848|9216|7168|
|1|192|192|192|768|76416|8448|5760|2880|

Total448 sessions,704 insert/704 remove,448 remove-current,256 remove-other,2560 complete dispatch turns,213376 C steps,23296 reads,14976 writes,10048 RETs,2944 computed JMPs, additional stack peak4 including injected entry frame. Two successful identical local runs and syntax check. Source SHA256 a042b74c3b21c8e8d769319ca9ea5cb41ca500e993b41d81231cfe50745be29a, report SHA256 9409fd915a5369a9b2ddd20b699006237fb92e1fd0f582f7b3df342705b277c3. Exact source/result Git blobs checked before branch update. No raw image, generated C or full trace published.

    python3 w1_ring_continuous.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next qualify nested W1 frame bounds against actual archived lift, explicit computed target alternatives, and remaining IRQ/ROM/Ghidra/native cross-check. No firmware, hardware, lifecycle, sibling, merge or release actions.

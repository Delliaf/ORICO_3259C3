# Phase 23J.3l — response route selection and descriptor gate

W01 #1 / PR14; input d39d8606727cc6a98c5f2b3445f37a0b83d981f9. Dependency pins in REPORT_23J3K.md. Both owner-local Flash passes and generated lift verified against existing SHA256 pins. No private inputs exported.

## Reconstructed contracts
- 8E1F reads XDATA4C05. Selectors >5 return unchanged. For selectors0/2/4 set bit02, for1/3/5 clear bit02. For0..3 call A0C2; rejection leaves both callbacks unchanged. Selectors4/5 skip A0C2. On accepted route set bit10, copy IRAM43 to XDATA3513, set paired continuations (SATA6C/6D, response54/55): mode0 ->9089/8F93; mode1 ->C6D3/97D9; modes2..5 ->6F1F/8241.
- A0C2 bypasses with CY0 if bit0F is set. Otherwise writes70B6=C0, copies four bytes35D8..DB to70B0..B3 and four bytes4C07..0A to70B8..BB using AB00, writes70B6=02. Reads70C0. Value2 rejects (IRAM41=1,CY1) without rereading4C05. Otherwise reads4C05 again and compares bit02 to (mode==0||mode==2). Mismatch rejects; match CY0. No claim physical meaning of70C0 or descriptor engine. Original AB00 temporarily changes EA and DPS; logical C models exact XDATA order and final selected state, not instruction-level SFR timing.
- The two continuation pairs are programmed together, not interchangeable. No downstream callback executed in this checkpoint.

## Validation
GCC14.2.0/Python3.13.5. Both W2 banks, all four register banks, full 256 selector classification plus selected status/guard/owner/IE matrices. 4352 8E1F and672 A0C2 comparisons; total5024,15408 ordered reads,13520 writes,205928 generated reference steps. Exact final XDATA, both callback pairs, selected flags/status/owner, SP and IE; standalone A0C2 carry. Two identical JSON reports from two matching Flash passes; SHA256 3b2c95c8638e2d9a5da62ac5340ebc4be3989fa1226e6f6d9a0a1e7ed3fb0237. Mutant comparing70C0 against3 instead of2 rejected by ordered trace. Tested blobs 22aa7504a1e5cf70365a85e1c53af722c56ff369, d9e4d2e1c98185faf18bc606290085dbc9634cfb, 3e0cb30867d276811078dec0e97b7aa6069445dc.
Reproduce: python3 research/boot/phase22/w2_response_route23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
No ATL/manual CI/new workflow; private local testing only, SDCC/native/Ghidra replay not run. Next paired continuations, BD50/BD81/DA1C, 4C42/7868/AF77/666A, actual RPM producer and real context bounds. No hardware/patch/merge/release.

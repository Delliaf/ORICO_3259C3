# E4A-W2-D746-B93E — original post-transfer continuation

2026-12-03, #15 / PR16; parent 0fa129242038681da508018b42b787fb1f2da225. Native ABI15, assigned restored ATL, verified original baseline, previous UART exact recovery/full130 Python/598884 C PASS. AB39 54 reset-origin cases/54 replays qualified at parent. No lifecycle actions. Current main six governance pins unchanged at resume, W01/DIAG41016b4, W05 080d8ea, W08 f86adf2, W07 4dd9342 reviewed; physical RAM observations conditional, not reset default or DMA proof.

Native original AB85 returns to7916, D746 writes7C20=00,7C0D=0D,7C0F=0C, B93E clears3461. Explicit7033 atB946: value02 takes B950 write70FD=0F, then7CF5=79; otherwise B95D write70FD=0F,7CF5=49. Both write7CF6=53,7CF7=16. Explicit70F5 atB96F masked7F and written atB972, actual return to791C, prior original0001 readback zero then OR C8 at7922. Next strict7926 reads5084. Exact post-transfer contract appended to existing TransferBus, no widening of earlier profiles. New peripheral observations restricted to fresh prior transfer and ordered CPU sites; external injection/scheduling denied. Previous seven-byte/sector/physical meanings not inferred. No PC/stack assignment. Existing w2-uart and earlier SPI models unchanged.

12 native reset-origin cases/12 exact terminal snapshot replays, both logical banks identical, request eaf5e16e9e71429f95eaa9db388871c7 exit0; 2 targeted unit groups PASS. First report SHA256 cfa3b319bc11ab5f4038043566a510ac2346a060c9ceeef1887f542b63223419, matrix 998ec9f79a7abc606e08d3e98eba90f056859ad1866d7a907fbda8930e50a31e, exact local Git blob32fc0b8de99f5d099c1b34e382c5351b20e0e645; report retrieval request71afebff12da4d5db6ab437591453228 pending at checkpoint. Source/test exact blobs73b00da3ef9840f25b8bf90c2a6912d1c862cc78/6fe744c6eacd88da96813a0d3e939c1959d3fb69. Per bank:
|7033|70F5|retired instructions|strict CPU|post accesses|
|---|---|---:|---|---:|
|missing|missing|26893|B946|4|
|00|missing|26909|B96F|9|
|02|missing|26910|B96F|9|
|00|00|26918|7926|13|
|02|FF|26919|7926|13|
|FF|80|26918|7926|13|

Whole new regression and second whole-matrix repeat not run; prior complete regression at 9eea8a4. Reproduce python3 -m unittest emulator.tests.test_w2_post_ab39 -v; python3 -m emulator.tools.w2_post_ab39 /owner-local/binaries_only.zip --out /owner-local/post-ab391.json.

Next 7926/5084 OR08,792B/5085 OR04,7932/5089 OR11,7939/5087 OR40,793E/5088 OR80,7945/5082 OR08; CAE6 branches based on original RAM4C77 bit5, retains explicit readback hypotheses. Original DF54 and DF55 RET stubs, later clears several RAM regions through AAEC; no unmodeled function bypass. Actual B575 foreground and 7A57 paths, real ingress and W1/W2 cooperation still open. No physical SPI/DMA/ATA/USB claim or firmware release.


Exact native JSON report subsequently recovered and Git blob verified 32fc0b8de99f5d099c1b34e382c5351b20e0e645; stored at docs/results/E4A_W2_POST_AB39_native.json. Retrieval uncertainty resolved; second whole-matrix repeat/full new regression remain NOT RUN.

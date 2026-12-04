# DIAG.2e — UART clock mode proved by USB descriptors; eight-donor differential

2026-12-02; parent 205f39661faeb761c238b75e47b43b8e4801e534, PR14/Issue1; DIAG directory only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e consulted, DIAG handoff and recent issue 1/8/15/17/20 checkpoints read. Start pins PR16 ec7a7e63477229ab1269054cfe20d07877579c3f, PR21 fe119495906315d57445de33ffb9d41050250185, PR10 b8bb2d2a9e29bf098c8fa4fffc2466a7049ff8de; later Ghidra return-summary checkpoint f3ba64ec3090ec1750f0f641dc10e94b308d3427 and W05 failure checkpoint 5d47412a99978bd0246d394a986e804936cfda8d noted. No external stream implementation imported. Archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56; no merge. Firmware-only, no device access, UART adapter operation, TESTEN, patch or proprietary upload.

## A — W2 mode identity established independently of log labels

Previous DIAG.2a left the meaning of bit00 open. Exact original W2 00C4..012D and 043E..0447 select a configuration descriptor pointer IRAM 39:3A:3B (first byte FF) and length XDATA341A:341B. Parse all five selected original descriptors, validate bLength and wTotalLength, endpoint transfer type, wMaxPacketSize and SS endpoint companion descriptors. Local original-byte execution over both bit00 states and every XDATA0000 and XDATA4C77 byte (131072 cases) proves the following conditional selection.

| IRAM bit00 | XDATA0000 bit1 | XDATA4C77 bit4 | CODE pointer | length | bulk max packet | SS companions | protocol |
|---|---|---|---|---:|---:|---:|---|
| 1 | any | 0 | 5712 | 121 | 1024 | 6 | BOT + UAS |
| 1 | any | 1 | 7D8F | 44 | 1024 | 2 | BOT |
| 0 | 1 | 0 | 578B | 85 | 512 | 0 | BOT + UAS |
| 0 | 1 | 1 | 7DBB | 32 | 512 | 0 | BOT |
| 0 | 0 | any | 7DDB | 32 | 64 | 0 | BOT |

These are SuperSpeed, High-Speed and Full-Speed configuration descriptors by their bulk packet sizes and SS companion structures. This resolves the prior mode-label interpretation at the firmware level, not physical enumeration. 1024 additional joint scenarios execute BB21..BB40 and 00C4 independently under the same synthetic mode fixture; exact original UART byte write and descriptor selection agree. W2 SS selects DDCB (TH1=F2, XDATA7071=00, ASCII 3); HS/FS select DD2C (TH1=F9, XDATA7071=02, ASCII 2), with XDATA7203=80 only for FS path in this fragment. No scheduler/time or USB PHY handshake proof. Raw W2 search of MOV DPTR,#7071 encoding finds only DD2F and DDCE, including all offsets; computed/indirect accesses not excluded. Adjacent XDATA7072/7073 are used by routines labeled u3_enter/exit_iddq_all and u3_enter/exit_iddq_u3 (CC4F/D0D9/D48A/D7F0); these are contextual power-control clues, not register documentation for 7071.

## A — differential donor evidence and disabled logging

Owner-local donor bundle SHA256 7f5c0bcd489454ce5cf12f0fb47f2bf18177aa4ad21a3246985be5f8cdca6366. All ten nested files verified against included SHA256SUMS.txt. Extracted jsm561_fws.zip with unzip, four RARs with libarchive 3.7.4 (archive_read_data read to end, no device execution). Nine .bin members, eight distinct SHA256, exact accepted hashes embedded in script. Duplicate Hardkernel .1 deduplicated. Each 262144 bytes, both W1 copies decoded, inner check and roundtrip pass, both W2 halves equal. Existing Phase16 codec/VM reused. All eight W2 donor UART init bodies and F2/F9 switch helpers exact byte matches to stock ORICO; relocated full mode branch verified by matching all fixed bytes and resolving all three call targets. Seven of eight have the entire original W1b0 initializer byte-for-byte; latest CE702 .4 has no exact match (not proof of no W1 logging). Seven donor W1 init bodies executed for all FC03 values, eight W2 initializers for all incoming IE values, eight mode branches for both mode bits/all XDATA0000 values.

| Donor | W1 init logical offset | W2 init | W2 mode branch | Actual target of mode byte TX |
|---|---|---|---|---|
| JMS561b 8.0.3.7 | B92F | A952 | BFB7 | E15D, active |
| JMS561b 8.1.3.6 | B2DC | A928 | BF79 | E11F, active |
| Hardkernel 158.1.0.1 | BA1D | 8BBA | 9D1C | B8F1, active |
| Hardkernel 158.1.0.2 | BF04 | 917C | A1B7 | C197, RET |
| Hardkernel 158.1.0.3 | BF1A | 917C | A1B7 | C197, RET |
| Hardkernel 158.1.0.4 | BF1A | AEB9 | C35C | E89A, RET |
| CE702 107.1.0.3 | BDDE | AD56 | C2DA | E7ED, RET |
| CE702 107.1.0.4 | no exact match | ADA9 | C328 | E7E4, RET |

Correction to preliminary signature-only assumption: five donors retain an active byte-transmission helper elsewhere, but the mode branch calls a RET stub. The initial strict active-target assertion failed; inspecting the actual targets revealed this difference, and the test now accepts only exact TX body or RET and independently checks SBUF sentinel retention on the disabled path. No code bytes changed. In all 4096 donor mode scenarios, TH1/7071 and optional 7203 write match stock; only the selected logging target differs. ORICO W2 BB3D actually calls DCD9, not a stub. This is stronger evidence of active stock mode logging than merely locating initialization or strings. Other donor logging sites have not been comprehensively classified; do not conclude five entire firmware builds have no UART output. In each donor W2 only two raw literal DPTR7071 encodings found. No donor provides an absolute timebase.

## B/C — baud rate: exact reload counts, unresolved absolute clock

W1b0 A7CA: TMOD upper nibble 2, TH1=EA unless FC03=60 then EC; W1b1 269A: TH1=EC. W2 A963 initial TH1=F2, later selected as above. SCON50, PCON80, TR1=1; under conventional 8051 semantics UART mode1 (8 data, no parity, one stop), SMOD=1, Timer1 auto-reload. Let f_tick be actual timer increment frequency; baud=f_tick/[16*(256-TH1)] IF conventional UART divider applies. Reload distances 22/20/14/7 respectively. To maintain one baud across USB3 and USB2, f_tick(SS)/f_tick(HS or FS) must be exactly 2; 7071 changes in sync with reload, so compensation is a strong hypothesis, not a proven clock tree. With unchanged timer tick, baud at F9 would instead be twice F2. Analogously same baud across W1 variants EA/EC requires timer frequency ratio 22/20. We cannot identify PLL ratio, 8051 machine-cycle duration or timer prescaler from the recovered fragments or reference documents. Do not equate 30MHz oscillator with effective timer increment clock.

Inverse constraints (MHz), illustrative possible baud only:

| baud | EA | EC | F2 | F9 |
|---:|---:|---:|---:|---:|
| 9600 | 3.3792 | 3.072 | 2.1504 | 1.0752 |
| 19200 | 6.7584 | 6.144 | 4.3008 | 2.1504 |
| 38400 | 13.5168 | 12.288 | 8.6016 | 4.3008 |
| 57600 | 20.2752 | 18.432 | 12.9024 | 6.4512 |
| 115200 | 40.5504 | 36.864 | 25.8048 | 12.9024 |
| 230400 | 81.1008 | 73.728 | 51.6096 | 25.8048 |
| 460800 | 162.2016 | 147.456 | 103.2192 | 51.6096 |

No unique baud value follows without a known f_tick or hardware timing documentation. 115200 8N1 is a conventional possible first trial only, not a firmware-derived answer. If later owner separately approves observation, edge timing and the existing literal decoder can identify actual rate in each boot segment; no physical action in this task.

Documentation cross-check: manufacturer JMS561U product brief rev0.1.0 p2/p5 https://www.jmicron.com/file/download/972/jms561u.pdf (actual page images inspected) documents external 30MHz crystal and QFN76 UAO/GPIO1 pin1, UAI/GPIO0 pin3. JMS561 QFN64 datasheet rev1.0.1 p11 and p15 https://datasheet4u.com/pdf-down/J/M/S/JMS561-JMicron.pdf#page=11 (parsed text retrieved; screenshot attempt blocked by host) lists opposite directions GPIO0/pin3 TX, GPIO1/pin1 RX, VCCO nominal 3.3V; confirm target marking and actual levels, do not transfer pinout across packages. The documents do not specify Timer1 clock/baud. Public search for measured serial baud on this specific family did not yield a verified rate. No board inspection.

## Reproduction

Python 3.13.5, original Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; baseline ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, raw SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; original Phase10 VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e (two missing direct logical opcode handlers added to local copy only). In isolated directory extract owner-local donor zip, verify SHA256SUMS.txt, extract .bin files from nested jsm561_fws.zip and four RARs into a donor directory (retain separate subdirs). Run:
    python diag2e.py /path/phase16 /path/binaries_only.zip /path/donors run1.json
    python diag2e.py /path/phase16 /path/binaries_only.zip /path/donors run2.json
    cmp run1.json run2.json
Two actual runs exit0, byte identical; 140032 cases per pass: 131072 descriptor selection, 1024 stock joint, 1792 donor W1 init, 2048 donor W2 init, 4096 donor mode. Source SHA256 fd778918ad0bab2ae5e4ab5988eb4292cfdd343d178ec7f9cc26083c05adbfa8, Git blob 1195d66e558b5d451b411e7412974b868f203c2b; result SHA256 fcb56331cac5eab03cc2307e3ec90299de7a63321704fc7e9f8a95adda66d731, Git blob d9c42cc1fbbfce7d5d405e8ed942def5e0c0b4fd. Both blobs match local git hash-object. No independent Ghidra/E4 replay, actual pinmux/electrical levels, clocks, RX ROM, timing, complete CFG or hardware validation. Next firmware-only: pursue FC03 variant provenance, clock-related indirect MMIO writes, donor W1/W2 logger callers and argument semantics; separate verified waveform capture only if owner later authorizes.

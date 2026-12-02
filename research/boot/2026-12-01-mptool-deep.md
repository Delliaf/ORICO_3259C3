# W01 — Window1 codec recovered (2026-12-01)
Issue #1; follow-up to PR #13. Research only; no flash or hardware I/O.
Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; two original backups and header agree.
## A — exact evidence
Supplied Linux JMS561FwUpdate SHA256 1c3acdb7f078b67a45cf57653aaa275df7749eed66058fa18807f281c9c758a5: ARM Thumb Scrambling VA 0x10F28, 3126 bytes. Bounded static instruction interpreter, 64 basis inputs, zero, random and sequential vectors: input word identity XOR permuted state, state advances 32 shifts with polynomial 04C11DB7, initial state 52325032. See window1_codec.py. Little-endian words; reset seed per block. Not strong encryption.
Windows updater v1.19.16.24 SHA256 67bf46725267b1771d8b68b5a21820341bdef5b897c47086357242b3c5b74f10: VA 401CF0/401CF6 seed; 401DC5 XOR input word; 401DE7..402390 32 output bit equations agree with ARM state advance; caller 414A10 length minus 4, stores LE checksum at 414A21..414A5D. Inner checksum = advance(state XOR word) over decoded data excluding last DWORD. 
| Bank | Flash offset | Encoded extent | Inner checksum | Outer CRC | Decoded reset LJMP |
|---|---|---|---|---|---|
|0|1000|AE00|D5669434|833328F9|A1B8|
|1|21000|2800|570044AB|B104403E|22B2|
All values hex. Tail through external CRC preserved. Exact baseline decoded SHA256 bank0 5cfe657b2bc65d2153eed3d6ff3db9d42f1c007d4bd9b4f27f15cc6f6e5e19ea; bank1 6a894a91c13ae9af8b8c569f0a9575c44ceff4e09fea75fb99da1f02a0e23d10. Full 512 KiB roundtrip identical. Three supplied alternative JMS561/561B images also validate both banks' inner checksum (eight instances total, some duplicated banks). Not universal across all dumps.
## B/C — mapping and power
Decoded block offsets, not proven CPU mapping: reset bank0 A1B8 writes 01 to F0F4/F1F4 and 00 to F2F4/F3F4; bank1 22B2 writes CF to FC3D and 01 to F0F4/F1F4/F2F4/F3F4. Candidate MMIO only; do not infer GPIO polarity. Conservative vector-based disassembly covers 4762/3203 bytes, no overlapping decode, not full reachability.
Linux main 10B04 fopen, 10B10 fread, 10B40 programming. Normal 562 path 12DEE/12E5E copy, 12DFC metadata fill, 12E10/12E94 write; no direct Scrambling call in this path. Backup 127CA and clone 13098 transform 0x1000 config buffer. Not proof every host path leaves W1 unchanged. Vendor_StdbyTimr 12028 and Mode_Select_StdbyTimr 120F0 multiply by 600; spindle timer distinct from rail power. No safe Always On patch established.
Standalone MPTool v1.16.14.1 SHA256 1d48dc6081383e9567c0ec5f4e244e7ac0503e5d33105bec0e6e9aff0551294c identical to archive copy; CRC routine VA 4225F0, polynomial at 42262D. PE resource survey finds different JMS565_ROM1_MFG 64KiB blobs in MPTool/updater. Do not cross-flash. Solid RAR v1.19.17.6 EXE/DLL not extracted (libarchive solid RAR unsupported); no claim of analysis.
## Tests and limits
Local Python 3.13 seven tests passed (inverse, vector/matrix, checksum, corrupt data, bounds, no overwrite, original backups/full roundtrip). Full tools, logs and decoded artifacts delivered to owner locally, decoded proprietary bytes not committed. Runtime CPU mapping, active bank, physical SPI, config semantics, full Windows host path and power control remain open. No new firmware image, no deployment.

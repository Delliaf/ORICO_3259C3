# DIAG.6g — remaining VPD page bodies and first offline diagnostic decoder

2026-12-02; PR14/Issue1; experiment pin 3d6cd4f2dfe4437b82b5dac101dee537898fd6a6; publication parent 3d6cd4f2dfe4437b82b5dac101dee537898fd6a6. DIAG paths only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e inspected; DIAG6f and Phase22A6i handoffs read; publication Phase22 handoff ff141f7d13ae9290226d2bd604428f3d9894fd27. Start PR16 c32c27f914292e00a3e53ffcb5b824b59c4436c0, PR21 13e2e40f39a3654a9264d40b8f1111950676d4ca, PR10 ff5a35f5efcd0e052394acf75b3a568b4dea43fa. No new parallel source implementation consumed. No hardware commands, device I/O, patch, or original data upload.

## A — original W2 VPD response contracts

DIAG6f already covered supported-page list 00 and configuration C3. Re-execute original inquiry entry 82D0 and six other VPD page bodies. Exact staging bytes, transfer length=min(allocation,reply), IRAM41=4, EA and SFR99 sentinel verified; test allocations include zero, partial, complete and values beyond one byte. Synthetic inputs do not establish physical support or live identity.

| Page | Body | New bounded evidence |
|---|---|---|
| 80 | 1F23 | 1280 configured serial, 5376 generated serial |
| 83 | 1F8F/215C | 320 identifier replies, selected branch only |
| B0 | 1FD3 | 2560 block-limit replies |
| B1 | 208C | 1024 block-characteristics replies |
| B2 | 2102 | 5120 logical-block provisioning replies |
| C1 | 212B | 20 fixed vendor replies |

Page80 configured path requires 3459=0,34AB nonzero,34F6=0. Length from 34F5 and bytes at 34E0 onward; tested lengths1..20. Alternative branch returns 20 bytes (eight literal CODE bytes from BDCA, twelve hexadecimal high-nibble characters from successive XDATA705F reads). All seven alternate boolean combinations, all 256 constant read values and three allocations tested; twelve reads asserted. No entropy inference or real serial disclosed. Dynamic register semantics unknown.

Page83 only selected branch: 34F7=0,3459=0,34AB=1, contexts0/1, ports0/1. Returns 52-byte descriptor payload with four-byte descriptor header, 24-byte context data from 3E38+24*context, 20 configured bytes and four ASCII context digits. Total56. Other B292 and 215C branches remain open; descriptor contents may be identifiers, redact by default.

Page B0 returns64 bytes. Tested ordinary mode (IRAM47=0), port0, exponents 0..15 from 3F10/3F11. The larger exponent m determines reported granularity 1<<max(0,3-m), and three 32-bit quantities from 65535>>m. Nonzero 3FA9 adds reported UNMAP limits 65472,1,1 at respective offsets20,24,28. This is report generation, not actual transfer enforcement or physical discard validation. IRAM47=0E alternate exponent path and other contexts still need examination.

Page B1 returns64 bytes. Tested four port indices, IRAM47=0 or0E, two state flags, sixteen synthetic rotation values. Mode0E reports1 when 3FA9+port nonzero, otherwise reads pair at 4C00+2*port. Ordinary path reports two-byte rate only if 4C00/01 equal 4C02/03; otherwise zero. These paths can report nonrotating=1 without direct evidence of real media. Decoder labels reported values, not verified disk RPM. W02/W08 identity and NAS Edition regression consumers should retain separate source/physical truth.

Page B2 returns8 bytes, page length4, threshold exponent1 and byte5=80 iff 3FA9+port nonzero. All256 flag values, four ports and five allocations. B0/B1/B2 reject logical port>=IRAM44 (nine tested cases stop before error body). B2 reported LBPU is not proof actual UNMAP works. Page C1 returns12 bytes, payload type80 plus fixed seven CODE bytes from 5CC4, including literal USB3.0 label; cannot infer negotiated USB link speed from this static string. All four tested peripheral classes.

## First offline decoder

diagnostic_decode.py implements pure bytes-to-JSON decoding for chip identity, eight VPD page identifiers, current power page, fixed pair and saved context byte. It has no USB transport, vendor DLL loading, or device API. It distinguishes complete, truncated header, truncated data, trailing bytes, unsupported page, malformed fixed profile lengths/signatures. The profile baseline hash describes intended decoder version, not authentication of input; capture provenance marked unverified. It redacts serial and device-identifier payloads, and opaque identity tail by default. Some fields retain opaque values or reported semantics; no fabricated physical telemetry. Original owner-local input remains intact for later decoding. test_diagnostic_decode.py: 1197 synthetic cases including every truncation point, trailing bytes, invalid headers, signed timer conversion, identifier redaction; two runs PASS. This is a reusable core for future Windows utility, not a finished program or verified live transport. No blanket safe-address approval, no arbitrary reads, no hardware operations.

## Reproduction

Python3.13.5. Owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 reverified, ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and raw SPI 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f verified by script. Equal W2 copies. Phase10 VM hash verified 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e; only local SUBB/XCH direct extension. Original VM unchanged.
    python diag6g.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6g.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
    python test_diagnostic_decode.py
    python diagnostic_decode.py vpd /path/to/owner-local-response.bin
15709 cases per run, both exit0, byte identical. Includes nine expected reject routes. Decoder 1197 PASS twice, independent synthetic fixture tests, not integrated all-original output differential. Source SHA256 f4ba70e924d695994379c80057e2bc2ac2459fc956a7fe029fa35663002d3ccb, Git blob 361f7d256876cbdd28d8a7c38e21b17e04566d14. Result SHA256 275b5cf27bf2e70430779744a52db87db7248d28b6a4ead4d607741c6810911a, blob 7605d9831f8daf4bf5c299698f5331f146226147. Decoder SHA256 f39d64c69327501c001c0668e2d0515aeca361f6b39e2b59b54ef85324155f21, blob 9c8afca3c5428d582474abe588009215ae95a63e. Test SHA256 06648c80b04608254bf192f1aa118242cec102e8d1f1a841c05fbab98f5b50cc, blob e16a848a4f4ea89d1bf21a710c279cb34ec82a20. All four blob hashes match local. Independent Ghidra/E4 replay NOT RUN; physical transport, Windows packaging, remaining VPD83/B0 branches, management carrier and safe address map NOT complete. Continue DF deep branches and address ownership plus management replies; extend decoder and preserve distinction between reported and measured.

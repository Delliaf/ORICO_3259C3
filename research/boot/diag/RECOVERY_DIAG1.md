# DIAG.1 exact result recovery (DIAG.2b checkpoint)

The original detailed machine-readable result is restored, not replaced by a newly interpreted index. The earlier DIAG.1 summary and source are unchanged. The recovered file is 48,481 bytes; SHA256 `9a418459ff39e2146a0b8262dcb57e637e94a5f5111f7d5552fc7767e8970f71`; Git blob `31b07e9b551c6514ee62bfdccd2e7999af60f270`. Both equal the previously recorded DIAG.1 identifiers. Two local runs were byte-identical, and the uploaded blob was independently checked against the original Git blob ID. The original source SHA256 is `97a69e66fb49014dfbc12923d6b89f7c5341ab2b12923a7605ea386a9e35e272` and Git blob `1d08ea4ace0229b407a96ad8b8c3321c1095ef97`.

## Reproduction (owner-local inputs, offline)

Extract the verified Phase16 unified source archive (SHA256 `1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998`). Copy the unchanged repository diag_uart.py into that root. Extract binaries_only.zip from the owner-local MPTool research handoff, not into Git. Use both original MPTool ZIP inputs as specified in REPORT_DIAG2A.md. From the extracted root:

```sh
PYTHONPATH=phase2:phase10:research/tools python diag_uart.py binaries_only.zip /path/JMMassProd2_v1_16_14_34.zip /path/JMMassProd_v1_16_16_5.zip run1.json
PYTHONPATH=phase2:phase10:research/tools python diag_uart.py binaries_only.zip /path/JMMassProd2_v1_16_14_34.zip /path/JMMassProd_v1_16_16_5.zip run2.json
cmp run1.json run2.json
sha256sum run1.json run2.json
git hash-object run1.json
```

| Category | Cases |
|---|---:|
| W1 string | 192 |
| W1 initialization | 3072 |
| W2 byte | 4608 |
| Expected bounded nonprogress | 19 |
| Total | 7891 |

All pass, including the expected nonprogress cases. These are replayed DIAG.1 cases, not new independent coverage. The detailed original raw index intentionally retains the historical mistaken root addresses and raw candidate semantics. Use DIAG.2a and later corrected boundary-aware indices for interpretation; this recovery must remain byte-identical. No physical UART timing, pin multiplexing, actual mask ROM or device access is established. No vendor images or original SPI bytes added to the repository. No other developer sandbox touched. 

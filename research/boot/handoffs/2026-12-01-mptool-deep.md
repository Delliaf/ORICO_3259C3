# W01 handoff — 2026-12-01
See ../2026-12-01-mptool-deep.md and ../window1_codec.py.
W08: integrate separate inner Window1 checksum only after independent verification. If changing decoded W1: calculate inner CRC, encode exact block, then recompute applicable outer checksums. Existing Window2-only builder must preserve W1. No release authorization.
W05/W04/W02: decode both distinct banks locally; trace reset entry A1B8/22B2 and candidate F0F4/F1F4/F2F4/F3F4/FC3D references; investigate initialization and power/reset/RPM provenance, do not assume runtime address mapping or GPIO polarity. No intentional rail shutdown except manual or independent protection; no replay/false success. Verify physical rails only under W06 approved isolated testing.
W01 remains open: unpack v1.19.17.6, trace full host path, physical backup/recovery, boot selection. Reservation released after draft PR. No binaries committed.

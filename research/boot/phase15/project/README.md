# NAS Edition — portable platform modules (research only)

Independent C implementations with a callback-based host bus. Target backend is strictly compile-only; no target module linking into firmware is enabled. No device I/O, update utility, flash image or deployment target. `jmicron_platform.h` describes observed logical addresses and data layouts, not an authoritative hardware map. See `../abi_contract.csv` for provenance. No bitfield overlay on MMIO; preserve exact operation order, including readback. W1 and W2 namespaces are separate; address aliases are not assumed. Host bus reports failures; target volatile MOVX does not establish hardware or media completion. Native compiler ABI is not original ROM ABI. Synthetic ABI probe has no vendor register accesses.

```
make host BUILD=/path/to/temp/host
make target-probe BUILD=/path/to/temp/target
```

Second command requires SDCC MCS51 and sdas8051. It compiles modules separately and links only the synthetic probe. Inspect assembly/map before accepting any ABI, memory placement or size claim. It does not create an SPI image. In phase15 SDCC unavailable: NOT RUN beyond availability check. Debian trixie package candidates, not installed or verified locally:
- https://deb.debian.org/debian/pool/main/s/sdcc/sdcc_4.5.0+dfsg-1_amd64.deb SHA256 81dfc9e3d469b11c3465a6ebae7034679b845f4a7de4435afb3a2e974abc1ff3
- https://deb.debian.org/debian/pool/main/s/sdcc/sdcc-libraries_4.5.0+dfsg-1_all.deb SHA256 3693c67f573663d400d95a2bad8d41ba1047decb608f4ee61d9d2e2fa96046a7

May need additional dependencies; check architecture and package metadata. Original machine C references remain differential oracles, not source firmware. No-op assembly/CRC verifier is a separate offline regression only.

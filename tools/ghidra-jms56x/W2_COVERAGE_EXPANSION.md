# W2 coverage expansion — command handling regions

Owner priority: new firmware regions and behavioral coverage first; optional tooling refinements deferred. Existing PR21 / issue20.

New actual read-only inventory comparison of the saved W2 plan (852535 bytes read in two SFTP parts; 29363 instruction starts, 445 ordinary bodies, 19001 distinct ordinary-covered starts match the previous qualified inventory). Historical plan SHA-256 is recorded in original-decompile-results.json; not freshly rehashed here. No new decompiler execution. Compare only published W01 evidence loci; do not infer missing code from absent ordinary function coverage.

Sources:
- 24D, fb344c77126c481fa57f147075bde6bcea4e9da9: research/boot/phase22/REPORT_24D.md (blob 0896248e04ee7dabc07617c76c0a5644be2890d9)
- 24E, same commit: REPORT_24E.md (27969dd828c1a599162e4afbf417e04994978074)
- 24FG, same commit: REPORT_24FG.md (af1efab7f7b23de71e831a36c558a913e9939466)
- 24H, fdf238fb9dfb157f03be32967618db1969298927: REPORT_24H.md (0320c377c8e54b692cd84697b919701dea303873)

Fifteen selected starts all already classified as instructions. Three INQUIRY helpers/entry have ordinary function representations. Twelve selected starts are outside the entire ordinary coverage union:
- Four bounded semantic-model candidates: ingress (24D), foreground selection (24E/F), status preparation (24G), status follow-up (24H).
- Five callback entries observed in the connected 24E sequence: entry observed is not full standalone contract.
- Three pending continuation loci: status continuation (24H stops at its boundary), data preparation and data continuation (pending in W01).

The published ingress interval 55D1..5617 contains 39 classified instruction starts, none inside ordinary bodies. This is interval membership, not a dynamic instruction count or newly decompiled function. No assertion that the 12 missing starts are distinct from the 12 historical W2 conditional regions; do not add those counts.

Next actual work after runner recovery: prioritize new bounded ingress/foreground/status regions and conditional coverage, preserve raw edges, helper effects and context assumptions. Consume published W01 contract scope, do not claim new independent validation from a shared oracle. Defer exporter polishing, unrelated regression sweeps and extra reports. Runner still timed out on a 12-second light check; W2 conditional output remains absent; INFRA request #7392801573 remains active. No firmware, hardware, physical or release qualification.

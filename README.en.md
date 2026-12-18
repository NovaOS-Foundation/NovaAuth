# NovaAuth · extraction 08A

[Français](README.md) · [Offline reproduction](migration/replay.md) · [Checksums](migration/SHA256SUMS)

**The extraction passed the differential checks for the profiles below.** Both assemblies had the same 8,218 checked inputs and identical bytes at 437 output paths. This repository supplies sources. A full build requires NovaOS and seven pinned providers. No behaviour change or new hardware qualification is claimed.

## Sources and ownership

Base [NovaOS af302a9b](https://github.com/NaviStorm/NovaOS/tree/af302a9b0b63df88b9b808914c21ad4ffd4691de), tree `2c3417486bc5ed9e73a268b8e2ea51542a15128e`. Projection `5c658da93fe5f0b68b410b374b92cb1e1688e64a`, tree `a4d1feabf548a5c72b4b856ce523c65acbd92f9a`. The delivery adds proof tools and records. Relative paths are unchanged.

The [partition](migration/boundary.json) covers all 192 paths under [novaOS/user/novaauth](novaOS/user/novaauth). The [inventory](migration/inventory.json) pins 113 imports totalling 630,586 bytes plus the [MIT notice](novaOS/LICENSE), checked in place from NovaSDK. The [mixed directory](migration/mixed.json) keeps 70 system files and nine reserved fixtures under NovaOS ownership. Synthetic signing seeds and a cryptographic vector with its reader remain outside projected history.

| Paths | Role and dependencies |
|---|---|
| Root, `src`, `examples`, `tests` | `novaos-identity` handles identities, groups, policy, revocation, receipts, distribution and recovery records. It depends on NovaFS by path. `recuperation-lab` includes `distribution-lab`, which includes `politiques-lab`. |
| `service`, `recuperation` | `novaos-auth-session` and `novaos-recovery` cover possession, sessions, cache, records, envelopes and framing. Three separate Cargo workspaces remain at 0.1.0 with their locks. |
| `autorite_qemu`, `transport_qemu` | Python/SQLite lab authority and private transport. NovaOS keeps orchestration, VFS operations, profile patches and distribution policy. NovaNet keeps networking. QEMU harnesses require Python 3.15 (TLS groups) and an out-of-repository `NOVAOS_TMPDIR`; `recuperation_qemu.py` checks both before writing anything. |
| `src/paquet_elf.rs`, `service/paquet_lab.py` | Shared pkg01 verification. The Drivers catalogue uses identity outside UEFI and includes the parser as source under UEFI. E2400 also uses the package builder. |
| Outside the projection | SDK owns ABI, clients and runtime. Kernel owns the builder, IPC, privileged ticket handling, capability enforcement and effective revocation. NovaOS storage handles writes in the relevant profile and consumes identity and a guest lab module. Shell keeps its clients. No KeyStore service added. |

Mixed test benches, recipes, bilingual documents and campaign evidence remain at the base revision. See [dependency licences](migration/evidence/environment.json). Review notices before redistribution, including corresponding NovaFS source availability under MPL-2.0. No third-party dependency is vendored by this extraction.

## History and recovery

The [map](migration/history.json) covers all 659 commits reachable from the base. The 35 projected states preserve authors, committers, dates, offsets and messages. The 592 unchanged states refer to their surviving target. The remaining 32 have no projection. Transitively redundant parents are collapsed. Relevant changes through the second T6 parent survive. No original parent imports excluded history. A second projection from independent recovery yielded the same tip and map.

The [private snapshot counts](migration/evidence/conservation.json) include an encrypted increment of six commits and 87 objects. The restored chain passed strict Git checks without alternates across 128 refs, 1,147 commits and 27,979 objects. Five technical refs and 13 additional objects were accounted for separately. Ten recovery states and 114 entries were checked. Two ignored logs were preserved and four reproducible caches inventoried. Non-exportable secrets and external targets remain in place with no independent recovery claim. R2, H19 and private work remain separate. Restore the delivery separately from its encrypted bundle using the private procedure.

## Qualification on 8 December 2026

[Comparison](migration/evidence/comparison.json) · [commands, passes and products](migration/evidence/pairs.json) · [controls](migration/evidence/gates.json) · [113 missing blobs](migration/evidence/omission.json)

Both passes used the same absolute path under OS-build, options, tools and dependency caches with separate outputs. Fresh comparisons cover the change in provenance and mixed inclusions. No earlier Drivers or network product counts were substituted, particularly given path sensitivity. The 437 paths include intermediates and host tools. Two synthetic pkg01 headers were compared separately. Both canonical digests bind the common records stored once. Successful probe times across twelve groups totalled 178.12 s and 212.99 s, excluding preparation and diagnostics.

| Check | Result per assembly |
|---|---|
| Native Darwin ARM64 and x86_64 under Rosetta | 68 Rust passes per ISA. Identity 11, repeated 5E witness 1, sessions 8, recovery 21, catalogue 14, E2400 7, transport 6. Extractor compiled. Three suites with no passes per ISA recorded separately. The authority subprocess is ignored as a standalone test and used by the receipt test. |
| Authority | Nine modules, 83 passes and 65 distinct IDs per holder, including inherited or imported repeats. ARM64 Python in both runs with an explicit Rust holder for each ISA. Synthetic data and temporary private test keys. |
| Bare targets | Four libraries per ISA. Ordinary and `novaauth-lab` kernel and storage builds, eight ELF headers checked. No guest execution. |
| UEFI | Catalogue compiled on both targets with parser inclusion confirmed in dependency records. Same synthetic manifest per ISA and rejection of an invalid ELF type. No boot. |
| Registry | Once per tree using a private index with 82 Auth Rust files added, 862 paths. Nine ABI tests, 48 selectors, 257 functions, 17 domains, 12 bilingual pairs and five catalogue tests. [Base](migration/evidence/reference-registry.txt) · [projection](migration/evidence/projection-registry.txt). |
| Provenance | 38 command rejections before delegation, four overlap unit rejections and three positive controls including two intercepted parallel Make calls. Real kernel builds ran separately. Six [comparator tests](migration/evidence/compare-tests.txt). |

### Limits

Three [off-profile x86_64 failures](migration/evidence/off-profile.json) matched across trees. SIGTRAP affected curve25519-dalek under UEFI, curve25519-dalek and poly1305 on the bare target, and poly1305 and polyval in recovery without additional legacy flags. The latter diagnostic mentions LLVM splitting. The internal cause remains unknown. Compared profiles use the UEFI serial backend and documented current and legacy software options. No source fix applied. Harness adjustments separated mode and extra-file failures, shortened the relative Darwin socket path, corrected the synthetic ELF fixture and counted Python IDs.

Eighteen `include_bytes!` calls across thirteen files require input and output review for each private profile. Profiles requiring patches, real authorities or unavailable secrets are outside the claim. No ELF, volume, key or sensitive log is distributed. No QEMU, hardware, activation, performance or general security qualification. Raw invocations bypass the harness. Local checksums are unsigned and assume a single trusted writer. Output digests can change with paths.

Earlier limitations remain, including unexecuted `documentation_catalogue` after E0061, compile-only vi memory, probes and stream_display outside the ordinary profile, two older SDK ELFs, 5U rustfmt, Homebrew libc++ and historical SIGTRAP. ABI, P9, permissions, deadlines and builder are unchanged. A8 remains closed. The `33bfa7c6` freeze, R2 and utility suspensions remain in effect.

## Current R2 boundary (v0.24.0)

The current boundary covers 254 imports: the 113 08A imports, 22 of them replaced by R2, 130 R2 additions, three former NovaOS neighbours taken over in their R2 version (`autorite_qemu/recuperation_qemu.py`, `service/profile.py`, `tests/distribution.rs`), and the NovaAuth part of the R2 profile chain (20 files modified, 6 added, built only by laboratory features), and the E10 bench oracle (`autorite_qemu/oracle_e10.py` and its test: ticket expiry checked before the durable outcome). Projection `b4d799aca5410fb9611598ff3b862988b5d5680d`, limited to `novaOS/`. The [lock](migration/source.lock.json) lists these replacements and additions against NovaOS `af302a9b` (`overlay`). The current assembly has 8,356 entries. `tools/assemble.py` derives its counts from the inventory and anchors the lock through [SHA256SUMS](migration/SHA256SUMS). The frozen 08A bench replays unchanged, with its metadata in [migration/08a](migration/08a), through `--profil 08a`. `migration/verify.py` checks the 08A delivery `f435bae`. 76 NovaOS neighbours remain (68 system, 8 reserved). No QEMU or hardware qualification of this boundary.

## Proposed 08B for review

Pin the verified full delivery commit, tree, projection and 113 imports in NovaOS. Extend the current assembler and private index. Exclude historical copies at export, check the 79 neighbours against the integrating revision and verify the SDK notice. Publish the receipt last and check before Cargo, rustc, Python and parallel Make. Keep this fixed harness for 08A evidence. No integration or removal here. To return to the base use its unchanged historical assembly. Further changes await review.

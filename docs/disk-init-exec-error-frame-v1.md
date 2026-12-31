# Prepublication exec errno frame candidate v1

This independent ordinary HIA module separates preparation of an error return from actual error-frame publication. It covers an error after the current joint admit returned success and before lease handoff or any hardware publication. It does not adopt a syscall route or change existing providers, defaults or privileged allowlists.

## Interfaces and status domains

`native_disk_init_exec_error_prepare_v1(admit_status:u64, errno:u64, context:mutbuf122880, work:mutbuf522800)->u64` uses six register words. It first checks the actual current admit return without truncation. A separately supplied errno must be in the unsigned representation of -4095 through -1. Zero errno is invalid; any other unsupported nonzero value is returned unchanged before root access.

A prepare return of zero means the private candidate exists and the original abort completed. It is not bridge completion and must not be passed directly to callback finish.

`native_disk_init_exec_error_publish_v1(prepare_status:u64, work:mutbuf522800, raw:mutbuf160)->u64` uses five register words. Every nonzero current prepare result prevents publication. Exact16 becomes the existing -EPROTO (-71) protocol refusal so a private-stage error cannot become the bridge process-exit action. Other nonzero results retain all bits.

Only publisher zero means the actual eight saved-RAX bytes have received the errno. The eventual caller may then use its separately qualified normal callback route. User errno, private-stage status, bridge control and the architectural frame pointer remain distinct values.

## Source boundary and ordering

Preparation requires the same unique authoritative joint lease, magic HKXJS001 and phase1. It also requires both completed-capture READY words already revoked. It invokes the unchanged full joint bound gate using the actual current successful admit result.

The private scratch is work[98368:98944), directly above the independently published terminal-table bundle [81984:98368). It does not overlap pending candidate/staging [65600:81984), the unique lease, original packet, or the terminal tables. The original packet's before raw frame is work[522176:522336).

The source privately copies the original four-function capture adapter closure and invokes the existing `vfs_exec_return_frame` provider to produce the error candidate. It verifies all 160 candidate bytes, permitting only saved RAX [112:120) to differ. It then calls a complete, renamed, five-function private closure of the original joint admit abort wrapper. That closure calls the unchanged ordinary joint abort provider and retains its original report/READY invalidation and status rules.

After abort zero, preparation verifies the complete restored 4096-byte PMM metadata against the original lease-before snapshot, the empty 256-byte authoritative header, the exact abort report and revoked READY words. It clears private temporaries and publishes its private HKXEF001 record last. A preparation failure clears only its own 576-byte scratch after construction has started; real original-provider scratch effects and lease state remain governed by those providers. A failed rollback is not mislabeled as successful cleanup.

Publication validates the current private result, complete header and zero temporary/padding regions, the empty authoritative lease, revoked original READY/report state, the actual raw160 against the private before160, and that before160 against the original packet snapshot. The complete candidate after160 must differ only in errno RAX. It consumes private READY before writing only raw[112:120), clears its private scratch and returns bridge-normal zero. It never copies old RIP, RSP, flags, selectors or other registers back into the actual frame.

Phase2/handoff refuses both entries. No path in this component calls handoff or installs mappings. Thus an old-frame repair after handoff is outside this API and cannot be authorized by its record. A packet or copied byte record is not a lease.

## What is verified at this checkpoint

The author pins all five complete upstream source files. Twelve private function bodies have complete inverse equality under explicit symbol renaming: five abort-wrapper functions, four capture-adapter functions and three original frame byte helpers. Every generated function's block names, branch target arities and complete source-level CFG reachability are checked.

The source has 21 functions and three ordinary imports. The original 853923-byte disjoint compiler (SHA256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07) compiled the pinned 51157-byte source twice with empty PATH. Both invocations exited zero with empty stderr and identical 39248-byte ET_REL output, SHA256 0ccc77d010e0e570088f7e9fc0e44a674df913ae93872c327e23db92df4146ba. Read-only inspection checked all five ordinary ABI records, both public symbol intervals, all three external rel32 fields and the complete 36539-byte text, SHA256 5c5819b4a82faa47da50a2898fd234e3367c98796acee59a73d64a86e14d3789. No user-view section or privileged import was admitted.

The complete compiler capsule is in `validation/exec-error-frame-v1-20261231/compile/`. It contains 52 members, 38 files and 2096011 payload bytes, including the exact original compiler, source inputs, both stdin/stdout/stderr sets, actual return codes, object and full inspection report. The 171388-byte XZ archive has SHA256 0e8eda5ce9e1adb203b2e9f7ab5bb3d9260554278dba5e8829faabea5bcae512. Independent restoration verified every byte and mode, the exact member set and one XZ stream.

This is a front-end and static-ABI result. No source/data suite, linked closure, stack proof, generated subject, guest run, hardware write or runtime adoption is claimed. Source contract flags remain separate from this actual evidence and do not automatically acquire runtime qualification.

## Caller obligations and remaining scope

Context, workspace and raw are stable, authenticated, resident, disjoint roots held under one exclusive nonreentrant interval. The same actual workspace allocation must flow through admit, prepare and publish; a copied record and cached zero status are not authority. The caller preserves the original packet and must pass the actual current prepare return to publisher.

No CPU or DMA mapping of the new frames may exist before original abort. The real terminal must perform handoff before hardware install; arbitrary unrecorded hardware mutation cannot be detected by an ordinary byte component. After any nonzero private result the caller follows a refusal path, not a successful error return. After publisher zero it still needs the actual callback transport, captured-frame provenance and stack qualification.

Early admit failures, pending-MM adoption, post-handoff repair, cross-CPU synchronization, faults during resident byte stores and full terminal lifetime settlement remain separate. Existing pending and terminal-table candidates remain private bytes and acquire no authority from this error candidate.

# Main-branch brk and exec FD component revalidation — 2026-12-14

Both standalone component workflows completed successfully on the exact main source **`cc58073ab279f8ad483cfa2938867a76d5f2f04d`**. This is independent post-promotion evidence. Earlier branch qualifications retain their original source and execution counts; the runs below are not added to them to enlarge a campaign.

| Component | Actual run and job | UTC interval | Observed calls | Standalone stack |
| --- | --- | --- | --- | --- |
| brk plan/finish | [49316328062](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316328062), job 151747222300 | 15:11:38–15:13:19 | 5,657 original-graph calls + 38 compiled normal-return controls = **5,695** | 28,624 / 65,536 bytes |
| exec FD prepare/validate | [49316328348](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316328348), job 151747223102 | 15:12:33–15:14:20 | 2,635 original-graph calls + 26 caller controls + 10 ordinary provider fixtures = **2,671** | prepare 34,768; validate 32,704 / 65,536 bytes |

## Observed scope

The brk receipt confirms 173 source inputs, 595 artifact files, strict clean Git status, complete replay of 1,093,488 owned payload bytes and 1,457,920 guard bytes, and 235 logical state changes. Physical backend and Linux brk calls remain zero. A modeled backend outcome is not a physical commit receipt.

The exec FD receipt confirms 1,323 prepare and 1,348 validate entries, complete replay of 73,335,042 payload bytes and 1,025,664 guard bytes, and complete preservation of all read-only roots. The whole original provider object remains `2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4`. Its 1,120 original-provider-admitted entries are a source-path classification, **not directly instrumented callbacks or additional owner entries**. Intermediate READY publication, atomic commit and NONBLOCK sidecar freshness are not qualified.

Both runs retain their ordinary object gates, 65,536-byte standalone stack limits and unchanged 3× peak plus 4,096-byte reserve rule. Both report zero guest executions, privileged host executions, deliberate memory faults, invalid/protected-memory probes and machine-code mutations. Neither qualifies a real default syscall, image replacement or full kernel runtime.

## Source and artifact custody

Complete files were fetched again at the main source: **9 brk files and 8 exec FD files**, all byte-identical to their earlier successful standalone sources `e7e0c2a0fbca21e73b52b8b4308770d018f88abd` and `876cfed1ab674a11cde9c1d4ffbdbb2b1f75fe5c`, respectively. Their exact blobs and hashes are in each `source-bindings.json`. This is the independently checked component-file subset; it does not pretend the collector downloaded every host artifact.

The original final receipt JSON is preserved verbatim from each completed job log, together with full logs, run/job API data and artifact identities.

- brk log: **161,053 bytes**, SHA-256 `1b2eb0595d212cb51cf4d13ba4dc5e0b19409326ec986cee666a22fddf48e679`.
- exec FD log: **176,391 bytes**, SHA-256 `503bbe4511f5cc57b63750dc1d59c379ab8cf5e8658648cd28da30134539be13`.
- brk artifact [16766664102](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316328062/artifacts/16766664102): **16,281,005 bytes**, SHA-256 `28ece0831aca6f8df71f32e9e515c137038e80d101aa5555cf150ac19642b6e5`.
- exec FD artifact [16768003379](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49316328348/artifacts/16768003379): **70,252,481 bytes**, SHA-256 `6db2192138285d795715d7c43325b8315024b695b0670a345079c68ec32833be`.

The upload-log and API identities agree. The ZIPs were not downloaded or executed. `manifest.json` binds every other retained evidence file. The collector executed no repository program and changed no source, test, workflow or ref.

**Main's existing runtime87 qualification remains separate. runtime_qualified=false for both components; full_linux_acceptance=HOLD.**

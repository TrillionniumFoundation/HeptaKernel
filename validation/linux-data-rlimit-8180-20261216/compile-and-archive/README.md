# Original Linux data-limit scalar compilation

Source `02d1a95be64c073e35f6e73255a45d631ce03499` passed [run 49768807958](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49768807958), job `153324889770`, with all 19 steps successful. The exact original 1,020-byte HIA source was compiled twice with an empty PATH by the locked scalar compiler. Both complete outputs were identical. Static linking preserves every byte of the original text and the 352-byte HIA ABI record.

| Retained result | Value |
| --- | --- |
| Original object | 1,712 bytes; SHA256 `5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539` |
| Complete original text | 602 bytes; SHA256 `6fa6816a3c69abcfbc80af94d31b506bd5117973e82c36f1f74c666e2771f572` |
| Static linked ELF | 13,544 bytes; SHA256 `577ebe9f744fdd6edfa4b11fc37077b34a6479b9a027030697c8125d7370b18d` |
| Source / compiler / tool inputs | 12 / 26 / 3 |
| Native-build retained artifacts | 49 |
| Downloaded complete archive | 14,382,283 bytes; 2,603 members |
| Archive SHA256, recomputed locally | `6315366f5e406d7e885127e756ad744566b81c5981c5a2c60190ba250fb34464` |

The archive was downloaded through the GitHub artifact endpoint and its complete size and digest matched the API metadata. Independent readback checked every native-build artifact, source snapshot, compiler input and tool snapshot against the original receipts, including complete artifact and compiler member sets. The original archive receipts match the receipts printed in the job log. ZIP extraction does not recreate original CI absolute paths or file modes; that is not claimed by this byte readback.

The archived, hash-verified compiler then performed two fresh original-source compilations on the local host. The local original object and static linked ELF are byte-for-byte identical to the CI outputs. The local receipt records its own host paths, tool identities and modes. Its complete source, compiler and artifact inventories were independently reread. These two local compilations are separate from the two CI compilations.

The component is a pure five-u64 numeric implementation of the pinned Linux x86_64 `check_data_rlimit` relation. Source identity and its three-branch source-level argument remain bound by the frozen ABI/proof files. Compilation and static byte binding do not alone prove emitted arithmetic for all inputs.

Subject entries, native prelink entries, library loads, privileged operations and guest runs are zero in both new compilation campaigns. The scalar is not connected to syscall 12 or to process resource-limit ownership. Physical heap changes, complete brk behavior, machine-code semantic refinement and full Linux acceptance remain separate obligations.

Files here preserve the exact CI log, original archived build/CI receipts, local compile receipt, run/job/artifact metadata, source workflow and independent readback. The downloaded ZIP remains available as artifact `16984657347`; its binary contents are not duplicated in Git.

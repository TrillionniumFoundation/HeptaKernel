# Source-bound compilation of the two Linux scalar components

Both workflows at source `dcd136b4b1cfef7d89c0909468bcae7c98613dd1` completed all 19 steps successfully. Their final receipts require the exact clean source commit, complete source and compiler member sets, and all retained artifact identities.

| Component | Successful run / job | Object | Complete text |
| --- | --- | ---: | ---: |
| Data rlimit | [49773192304](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49773192304) / 153336918458 | 1,712 B | 602 B |
| Nonfixed mmap hint | [49773193128](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49773193128) / 153336920493 | 1,696 B | 586 B |

Each build compiled its unchanged original source twice with empty PATH, retained 13 source inputs, 26 compiler files, three tools and 50 build artifacts, and statically bound every original text and ABI byte to the linked ELF. The data object remains `5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539`. The mmap object is `d9b192f77e61e49e33350f7d5a913a7738033534ba4ee18c3b56eded4102df97`.

Both complete ZIP archives were downloaded and independently hashed:

| Artifact | Bytes | Recomputed SHA256 |
| --- | ---: | --- |
| 16985814400 | 14,377,716 | `d140f8d02507cb469f9cf3d5f0a0b3d6ee1faeec2e73b56611d87d1be215261d` |
| 16987006142 | 14,378,932 | `efe495d12afb35cfd40b96e9e69b16365e9c7fda4cb86a6c8ab666bb4dd50794` |

Independent readback checked complete source snapshots, compiler sets, tools, command streams and all 50 native-build artifacts in each archive. Original archived receipts match job-log receipts. Each object and linked ELF exactly matches its separate local compilation in [shared-compile](../shared-compile/README.md). This byte readback does not recreate original CI host paths or modes and adds no compiler or subject calls.

The new component campaigns report zero subject entries, native prelink entries, subject-library loads, privileged operations and guest runs. They qualify original-source emission and static linked-object binding. Syscall routes, process/global-value custody, arbitrary mmap placement, physical effects and complete Linux acceptance remain open.

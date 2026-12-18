# Actual owned task-group revision2 build

The constant-range borrowing fix in commit `2b5eacb2f06abbc1eb08484b3f4895c8e7d915c9` passes the fixed-backend build and saved-report verification. Root launch `e5dc2e` created session94663; terminal `bacaba` returned exit0. Both build and verification process groups terminated.

| Actual observation | Result |
|---|---:|
| Component source pairs / component compilations | 3 / 6 |
| Linked objects / ABI records | 3 / 10 |
| External rel32 relocations / exports | 7 / 7 |
| Metadata | 3296 bytes |
| Highest required stack / fixed policy | 51616 / 65536 bytes |
| Source inputs / tool sources | 81 / 26 |
| Subject / direct-provider / host entries | 0 / 0 / 0 |

All seven export graphs were checked under the unchanged 3x capacity factor plus4096-byte reserve. This is a standalone bound, not a syscall/IRQ/whole-kernel stack proof. Total compiler invocations remain unknown (`null`); the six completed component compilations and separate recorded gate compile are not a measured total.

Independent root review `e4cbbf` compared both retained archives with all109 current original files, full bytes and modes. After-build and after-verify archives are identical:214020 bytes, SHA256 `f20c7908a22450ee2573b8d3a13c59e2a0925ffc90fefa7921d0009b0111ab9c`, containing2614358 raw bytes. One exact archive is stored as base64 with both original retention receipts.

Build234 remains an actual failure: compiler exit2, empty compiler stdout/stderr and no completed caller object or subject entry. Its controller and full failed-output archive are preserved. No historical failure was rerun or overwritten.

The 929-case ordinary-buffer host campaign is pending. Source245 native composition, real clock and identity sources, scheduler capture, lifetime transitions, reaping, parent transfer and concurrency remain open. Full Linux acceptance is HOLD. This build used the frozen81-file overlay; it does not qualify every file at the current repository head.

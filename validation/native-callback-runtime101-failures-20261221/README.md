# Runtime101 r3/r4 failures and retained r5 preflight

This package preserves two actual failed runtime101 build attempts, a later
static inspection of the old image, and the read-only preflight that checked the
r4 failure point using a private temporary directory. Neither build is relabelled
as successful. No successful runtime campaign or guest boot is included.

## Retained outcomes

| Evidence | Original source | Outcome and scope |
| --- | --- | --- |
| r3 build | `97c0558414d57433aefe013f9038fe300d5d0c72`, 547 source inputs | `BUILD_FAIL`; the old dispatch proof assumed that an export called the finish provider directly, but the actual export first calls its same-object implementation. |
| r4 build | `d863f99caecd654f55da3a8747e1b3fb5ca6f0c9`, 548 source inputs | `BUILD_FAIL`; image stack proof records were produced, but subsequent full verification failed with `OSError(122, 'Disk quota exceeded')` while writing a temporary decoder input. |
| Four r4 dependent groups | The same r4 commit | `bindings`, `stacks`, `guest_core` and `guest_consumers` each retain `status=FAIL` and `results=[]`. Their completed gate count is zero. |
| New checker applied to the retained r3 image | r4 checker; unchanged r3 image | Static terminal and normal callback diagnostics passed. Their receipts explicitly deny runtime qualification and new native or guest execution. |
| r5 failure-point preflight | The same r4 commit and original exec-start library | Read-only decoding passed under private `TMPDIR`: 102,146 text bytes, 15,969 decoded instructions and complete byte coverage. The r4 `FAIL` report remained unchanged. This component preflight does not establish a successful full-runtime retry. |

Source snapshots are compared with the exact Git blobs at those public commits.
The r4 inventory adds `tests/test_disk_init_callback_dispatch_compiled_stack.py`
and changes three existing stack checker/test inputs. No r3 source input
disappears. Both inventories and their original bytes remain in the archive.

### Original first exceptions

The inner builder traces differ from the outer execution-driver stderr. The
reader verifies these exact inner traces and the original exception strings:

| Build | Trace bytes | Trace SHA256 |
| --- | ---: | --- |
| r3 | 2,045 | `663604f816a1d48fd29e9f6a7cf63e8edaa9ec75a3a63cd415b9f243e7060662` |
| r4 | 6,224 | `5dceafc7e1c916e1b3ad0218078bee0cf6acef742ddd4684783348da175cd884` |

The r3 exception is `ProofError('dispatch completion chain differs from its original provider call')`.
The r4 trace reaches `path.write_bytes(raw)` in
`check_disk_init_boot_stack.py`, through the existing exec-start shared-library
stack verifier. It failed before that temporary decoder invocation could start.
The later private-directory preflight did not alter the original failure.

### Retained wrapper accounting

The reader recomputes this arithmetic from both r4 callback proofs and the
separate old-image diagnostics. It does not rerun an instruction decoder:

| Contribution | Bytes |
| --- | ---: |
| Export wrapper frame and its return address | `136 + 8 = 144` |
| Implementation's direct finish-provider contribution | `968 + 8 + 2232 = 3208` |
| Complete dispatcher including its wrapper | `144 + 3208 = 3352` |
| Callback prefix, return address and complete dispatcher | `224 + 8 + 3352 = 3584` |
| Maximum of all retained callback components | `55984` |
| Required stack under the existing policy | `3 × 55984 + 4096 = 172048` |
| Configured syscall stack | `262144` |

The r5 preflight separately retains an exec-start component bound of 20,312
bytes, or 20,320 including one boot call's return address. Its policy requires
65,056 bytes against a 65,536-byte stack. Its receipt still requires the complete
runtime stack proof; the component result is not substituted for that proof.

## Stored files and inventory

`evidence.tar.xz` is the original content-addressed archive. Its first member is
`MANIFEST.json`; all remaining members are regular `objects/<sha256>` files.
The manifest maps each logical retained path to its exact size and blob hash.
Repeated source and report bytes are stored once. The archive has no symlink
members or symlink inventory records.

| Quantity | Value |
| --- | ---: |
| Compressed archive bytes | 4,528,516 |
| Logical retained files | 44,079 |
| Unique stored blobs | 1,148 |
| Logical file bytes | 2,445,791,954 |
| Unique uncompressed blob bytes | 1,549,939,804 |
| Embedded manifest bytes | 29,634,878 |

Archive SHA256:
`b5e78be5fea2c8a710c3cc82d0464d58905d669f399521700eebb2631ae37345`

Embedded manifest SHA256:
`4cf669ae723f15335dab149348e47159bcb12dac7fd890db60829df53d3e41fc`

The other package files are:

- `archive.json`: the unchanged original archive readback receipt; its archive
  name remains `evidence.tar.xz`.
- `verify_saved_archive.py`: a standard-library reader for every blob, selected
  failure, source snapshot and retained diagnostic calculation.
- `readback.json`: this reader's actual completed verification receipt.
- `summary.json`: a small index of the retained outcomes and their scope.

The embedded 29 MB manifest is not duplicated as a loose repository file.
Transfer chunks are not included.

## Read-only verification

Run from a Git checkout containing both original commits:

```sh
python3 -I -S -B \
  validation/native-callback-runtime101-failures-20261221/verify_saved_archive.py \
  --repository .
```

The reader streams all 1.55 GB of unique uncompressed content through SHA256.
It reads JSON members in memory and uses read-only `git rev-parse` and
`git cat-file` to compare all 547 and 548 source files with their original trees.
It does not extract the archive, follow archive links, run a compiler, load a
retained native library, invoke objdump, launch QEMU or execute a guest. An
optional `--output` path writes a new small receipt and refuses to replace an
existing file.

`PASS` means the saved failure evidence was read back and matched. The result
keeps `runtime_qualified=false`, `qualification_credit=false`, zero additional
native/guest/decoder executions, and `full_linux_acceptance=HOLD`.

## External dependencies and privacy boundary

This package is not a self-contained reconstruction of the original machine or
a portable full compiler build. Original reports retain dependency paths and
identities, while these payloads remain external:

- Thirteen locked compiler profiles: core, kernel, views, subviews, disjoint,
  capture, user-frame, irq, vm-views, user-views, anoncall, bootcall and timercall.
  Some original owners keep compiler identities in nested component reports;
  the reader binds those actual records to all 13 original launch options.
- Locked QEMU, SHA256
  `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
- The original Linux cloexec reference report, SHA256
  `1e6a212915a91f69acffdeb14af2ce5557053168d42548f4d8aca9925d9ac651`,
  and its raw host observations. They remain private because they contain host
  identity from uname. No substituted or sanitized report is presented as the
  original bytes.

Generated JSON members are checked for excluded identity field names
`nodename`, `domainname` and `ssh_target`, without printing their values. The
reader also checks that the external compiler, QEMU and original private-report
payload hashes are absent from the stored blob set. Replaying the original
compiler/runtime verifiers would require their external locked dependencies and
original report path environment; this archive readback does not claim to do so.

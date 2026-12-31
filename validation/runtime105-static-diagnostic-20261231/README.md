# Failed runtime105 static diagnostic continuation

The two entry points operate on the original failed CI run **52903257961**.
Their scope is restoration, read-only ELF composition, physical transport
binding, and the existing four synchronous stack proofs. They do not admit a
successful runtime105 checkpoint or change the default runtime.

## Source and execution state

Source commit: `b88422e3925ce3bf47856173f1ae85f205a8f920`.

Both exact source files passed AST parsing and isolated CLI help. The new
observer was executed against the current host Python ELF using one read-only
`nm -u` command; its complete original stdout, empty stderr and report
are retained here. It checked process admission and exact stream capture, and
confirmed that the profiler is disabled when the checked process returns.
It did not read a historical kernel image.

The earlier executor completed two full archive readbacks: 34,214 members and
1,064,088,072 payload bytes, including complete XZ and tar endings and all
restored bytes and modes. The first full composition attempt rejected temporary
source paths. A second attempt used the recorded absolute source paths and was
killed with shell exit 137 before producing a complete composition binding.
The cause of that termination was not observed.

That executor's temporary filesystem was lost before its diagnostic artifacts
were committed. `transcribed-observations.json` therefore records **tool
observations transcribed after reset**, not original preserved execution files.
The source was reconstructed afterwards. Full composition and all four stack
proofs remain pending independent CI; there is no pass result for that work.

## Fixed inputs and invocation

Download GitHub artifact **18310076399** from run **52903257961**. Its ZIP
identity is 69,810,111 bytes and SHA-256
`dd6a75ec3bc7d6dc025c99ad9f2ecf829f98d51d11a64890177bee037d7a87f0`.
The two ZIP members are the original final tar.xz and its index. The restoration
entry point hard-binds both complete identities; the successful-checkpoint
selector is never called or weakened.

Place the current candidate checkout outside
`/__w/HeptaKernel/HeptaKernel` before the replay. The original source
root must be absent, empty, or contain exactly the archived 617 sources with
the selected runtime105 reader overlay. Other trees are refused, not replaced.

```sh
python3.13 -I -S -B tools/restore_hia_runtime105_failed_diagnostic_v1.py \
  --archive "$download/production-kernel-entry-v3-52903257961-1.tar.xz" \
  --index "$download/production-kernel-entry-v3-52903257961-1.tar.xz.index.json" \
  --output "$task/restore"

python3.13 -I -S -B tools/replay_disk_init_user_entry_image_static_v1.py \
  --failed-report /__w/_temp/production-kernel-entry-v3-52903257961-1/entry/runtime105/report.json \
  --builder "$candidate/tools/build_disk_init_user_entry_runtime_v1.py" \
  --output "$task/static-replay"
```

`--verify-existing` on the restoration command reads an already restored
complete tree without replacing any byte. Replay sources and output are kept
separate from original reports and objects. Every phase is written as RUNNING
before work and receives PASS only after its actual reader returns.

The original report pins Python 3.13 and GNU tool identities. Provision gcc-14
and binutils as well as Python: ancestral readers can inspect tool bytes even
though the execution observer allows only the original nm/objdump read-only
forms. A tool mismatch remains an error. The guard always rejects compilers,
linkers, generated-library loading, other subprocess forms and network use.

The original FAIL report, original 105 ELF64/ELF32 images, all archived source
inputs, and the selected builder are checked again after replay. The diagnostic
has no authority to change the archived status or imply guest qualification.

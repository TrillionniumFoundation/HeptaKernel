# Callback result dispatch in the default disk-init runtime

The runtime98 source candidate appends one ordinary HIA dispatcher to the exact
97-object predecessor. Its two-object graph shares the original runtime finish
provider without recompilation. The compiler profiles, physical roots, four
stack capacities, previous native objects and bootcall metadata remain intact.

The architecture supplies the complete bridge RAX in R9 and passes the existing
160-byte frame, 512-byte runtime and opaque frame-address scalar. HIA owns the
terminal/error/normal decision. The caller recognizes terminal action 16 with
full 64-bit equality, routes every other nonzero return to the original fatal
path, and restores the captured frame to RAX before the original epilogue on
zero. The earlier callback_finish boundary labels remain aliases for existing
inspection consumers; the native call now targets callback_dispatch.

Component tests retain the original provider contract. The old runtime97
transport is retained explicitly as a historical fixture; it receives no
runtime98 transport credit. The current transport suite copies the actual
production suffix and binds complete linked text before and after host calls.
The runtime binding and both syscall stack proofs include the dispatcher and
unchanged finish chain. Their policy remains three times the maximum live stack
debt plus 4096 bytes within the existing 262144-byte syscall stack.

The authored transport inventory contains 672 actual dispatch entries: 352 using
the unchanged HIA provider graph and 320 using an explicitly identified C
provider observer. The original provider is reached 96 times; the controlled
provider is reached 64 times. Both paths cover full-width bridge values and
terminal actions. The trace reader derives those counts from complete guarded
root images. The runtime binding campaign rejects 84 changed transport, text,
metadata, custody, symbol and physical-view inputs without executing changed
images. These are separate from the original 1,125-entry component campaign.

After building the current default image, the focused Make targets are
`test-disk-init-callback-dispatch-component`,
`test-disk-init-callback-dispatch-transport`, and
`test-disk-init-callback-dispatch-binding`. They consume the dispatch report
inside the current runtime build. The import-preparation qualification retains
its original 27 campaign readers. `tools/qualify_disk_init_callback_dispatch.py`
authenticates that result together with the three new dispatch reports and
replays their retained host traces. A passing wrapper report contains 30
campaigns and the same 42 focused guest boots; it gives no extra guest credit
to host execution or offline readback. Its inputs are `--runtime-report`,
`--prior-qualification`, `--component-report`, `--transport-report`,
`--binding-report`, `--source-commit`, and `--output`.

The source is a candidate until its complete build, focused guest campaigns and
current runtime matrix pass at the same source identity. Static and host results
carry zero guest execution credit. General process scheduling, faultable user
copies, nested entry and whole-Linux acceptance remain separate obligations.

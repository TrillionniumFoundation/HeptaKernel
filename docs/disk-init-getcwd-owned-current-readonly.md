# Explicit current102 ordinary campaign with read-only media

`test-disk-init-getcwd-owned-current-readonly` runs the existing current102
ordinary qualification entrypoint with `--readonly-media`. It requires the
explicit linked-image report, its matching transport proof, and the qualified
QEMU wrapper and actual binary. Its output directory must be fresh.

```sh
make test-disk-init-getcwd-owned-current-readonly \
  DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT=/absolute/current/image/link-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT=/absolute/current/transport/report.json \
  QEMU=/absolute/qualified-qemu/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  DISK_INIT_GETCWD_OWNED_CURRENT_READONLY_OUTPUT=/absolute/new-readonly-output
```

The target uses `tests/test_disk_init_getcwd_owned_current_runtime.py` and
`tests/disk_init_getcwd_owned_current_runtime_support.py`. Complete current-image
and transport verification precedes the unchanged
`test_disk_init_runtime.run_case` and `disk_init_runtime_support.observe`
functions. The ordinary twelve-case PC/Q35 matrix and its expected 308 syscall
returns remain the same. The QEMU file and raw block nodes both receive
`read-only: true` and `auto-read-only: false`; the launch binding checks the
complete actual argv and the report's boolean media selection.

The separate saved-report verifier already accepts this qualification schema.
Use the existing verification target after the actual command succeeds:

```sh
make verify-disk-init-getcwd-owned-current \
  DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT=/absolute/new-readonly-output/report.json
```

Equivalently, invoke the original entrypoint directly:

```sh
python3 -I -S -B tests/test_disk_init_getcwd_owned_current_runtime.py \
  --verify-only /absolute/new-readonly-output/report.json
```

Saved replay reads the saved `readonly_media` value and binds it to every
actual QEMU launch. Do not add `--readonly-media` to `--verify-only`: the CLI
rejects execution arguments during saved replay. Replay uses the original
full observer in disposable output directories and verifies all original
artifacts before and after it; it adds no guest boots or compiler invocations.

This target has no dependency on `disk-init-runtime`, does not select the
default 101-object builder, and does not synthesize a legacy runtime report.
`DISK_INIT_GETCWD_OWNED_CURRENT_READONLY_OUTPUT` defaults to
`build/disk-init-getcwd-owned-current-readonly`, separately from the normal
ordinary campaign output. The underlying report retains
`default_runtime_integrated=false`, `runtime_qualified=false`, and
`full_linux_acceptance=HOLD`. The ordinary program makes zero getcwd calls.
Adding this target supplies an execution interface; actual acceptance belongs
to the resulting completed campaign and its independent saved verification.

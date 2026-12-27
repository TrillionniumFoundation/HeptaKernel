# Runtime102 boot-stack controls: completed execution and replay

The existing adapter executed the unchanged original boot-stack main against
the complete runtime102 candidate. Five positive controls, 37 assembled
refusals and 11 image/boundary refusals passed. All 42 fixture assemblies were
retained. The original proof records 20,272 maximum stack bytes and 64,912
required bytes under its existing policy.

Fresh saved verification rederived all five positives and all 48 semantic
refusals from the retained objects, images and boundary inputs. It also checked
the complete 102-object graph, original 101-object baseline, source snapshots,
exact terminal output, tools and complete artifact census. The adapter and
original validator were unchanged. This is one completed static target and
contributes zero guest boots, native executions and HIA compiler invocations.

## Process evidence

| Process | Durable job on ai395 | Exit | Elapsed seconds |
| --- | --- | ---: | ---: |
| Original campaign and producer replay | `1a2b54234ac-d253-37f63` | 0 | 332.828 |
| Fresh-process saved replay | `1a2b5487c60-d253-38128` | 0 | 165.980 |

Both used clean source commit `d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
The independent replay added no guest, native-subject or compiler executions.

`execution-evidence.json` retains the exact commands, complete small logs,
authoritative terminal states, source/tool identities, observation summaries
and original report identities. The complete raw corpus remains on ai395 at:

`/home/qq/hkdc873/boot-stack-r1`

The original report has 1,161,619 bytes and SHA256
`31292fd36f69db9fd808e693466c9c24629ff48b83dbc91e18d8de33f2dd2411`.
Its original output tree retains 816 artifacts and 617 source identities.
The committed compact receipt is byte-exact; it does not include the full raw
corpus. All frozen baseline and referenced artifacts remain necessary for
saved verification.

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_boot_stack.py \
  --verify-report /home/qq/hkdc873/boot-stack-r1/report.json
```

This completes `test-disk-init-boot-stack`
through its explicit runtime102 adapter. Full consumer-matrix qualification,
default-profile promotion and full Linux acceptance remain unchanged;
whole-Linux acceptance is `HOLD`.

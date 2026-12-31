# Joint current-context source/data checkpoint

This directory preserves the actual observed author, compiler and same-allocation smoke results for source commit 941097c6a217392a0e264f0f7ab57285caee4ef0. The new test harness is [test_disk_init_exec_joint_bound_context_source_v1.py](../../tests/test_disk_init_exec_joint_bound_context_source_v1.py).

## Observed results

Both source authors and their independent check passes completed. Four actual calls to the selected original compiler produced byte-identical pairs: the 55000-byte bound object and the 15696-byte live-context object. The original commands, complete stdout/stderr and authoritative host outcomes appear unchanged in observations.json.

The separate same-allocation smoke returned zero after 16277891 interpreted HIA instructions. The actual joint caller/owner/PMM/binder/shadow source produced the private allocation; only the privileged preparation boundary used the explicitly labelled packet model. The gate called its canonical provider once, read all 122880 live-context bytes, made no writes or PMM calls, and ended all loans. The fixture used ten original PMM source interpretations.

## Complete suite and evidence boundary

The full 109-case suite was launched once as job 1a2cc217477-13a23-4820. Its last successful status read reported running. Subsequent independent host status and file reads timed out. Its final result is unobserved at this checkpoint. No repeated suite was launched. Planned cases and controls are test source, not a recorded pass.

The complete case roots, selected compiler bytes and original object streams remain at the recorded AI395 paths; they are not included in this small checkpoint. Full archive construction and strict restoration have not completed. This directory contains the complete observed host logs and summaries, not the full data capsule.

## Fixed producer version

fixture-original-db20.py is the exact 29058-byte producer input used by the smoke and launched full suite. The later 23ca final caller suite corrects only two partial-refusal expectations from -EIO to -ENOMEM, matching the unchanged original owner. The complete two-line difference is recorded in observations.json. The successful allocation fixture, roots, VM, execute and verify APIs are unchanged. This checkpoint does not relabel the earlier fixture as the later file.

These are owned-buffer HIA interpretation and actual compilation observations. Generated-subject execution, guest execution, physical publication and adoption of the new joint exec path remain unqualified.

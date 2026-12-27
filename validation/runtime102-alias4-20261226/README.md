# Runtime102 loader-alias refusal4: completed execution and replay

Four actual PC/Q35 boots passed the complete original loader-alias observer.
The unaligned-request variant returned status 6 on both boards. The
occupied-receipt variant retired once, then refused its repeated request with
status 17 on both boards: six native retirement calls, two successes and four
refusals. These are exact bounded caller variants of the frozen runtime102
image; every complete native object and all four stack proofs remain checked.

The guests allocated 24 user pages and freed none. All six claims per boot
remained held. The original observer compared 81,920 initialized code/data
bytes and complete readonly disks. There were zero syscalls and zero completed
returns. Four ordinary user programs were assembled; the repeated-call variant
also used one boot assembly, one link and one ELF conversion. No HIA compiler
was invoked. Standard caller admission and page reclamation remain separate.

## Process evidence

| Process | Durable job on ai395 | Exit | Elapsed seconds |
| --- | --- | ---: | ---: |
| Original campaign and producer replay | `1a2b53a18bc-d253-37ddd` | 0 | 377.436 |
| Fresh-process saved replay | `1a2b54302c9-d253-37f8f` | 0 | 176.854 |

Both used clean source commit `d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
The independent replay added no guest, native-subject or compiler executions.

`execution-evidence.json` retains the exact commands, complete small logs,
authoritative terminal states, source/tool identities, observation summaries
and original report identities. The complete raw corpus remains on ai395 at:

`/home/qq/hkdc873/alias4-r1`

The original report has 9,739,027 bytes and SHA256
`9f6ec58d09b4dd92b337d81906d7f2d9a5b28230da35503804c9157b7b8389ed`.
Its original output tree retains 1264 artifacts and 617 source identities.
The committed compact receipt is byte-exact; it does not include the full raw
corpus. All frozen baseline and referenced artifacts remain necessary for
saved verification.

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_alias.py \
  --verify-report /home/qq/hkdc873/alias4-r1/report.json
```

This completes `test-disk-init-loader-alias-retire-refusal`
through its explicit runtime102 adapter. Full consumer-matrix qualification,
default-profile promotion and full Linux acceptance remain unchanged;
whole-Linux acceptance is `HOLD`.

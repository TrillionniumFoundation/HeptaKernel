# Native HIA wait event path after child lookup

The two exports close a small but useful composition: validate the numeric
wait4/waitid arguments, check the supplied event's wire fields, apply the
ordinary event class filter, and produce the numeric Linux status. The
composer verifies the exact source hashes of both existing HIA members and
includes their function bodies byte for byte. Their previous standalone
objects and tests remain unchanged. No C or assembly computes the result.

The signatures take the corresponding preflight arguments and the status
encoder's three event words (kind, payload, core). The result is the encoder's
packed numeric status, or zero for a well-formed event outside the requested
event class. Invalid numeric requests preserve their signed errno before
examining the event, and an invalid event wire returns -EINVAL after admission.
Ordinary stops require WUNTRACED/WSTOPPED and continues require WCONTINUED.
Terminal exit/signal events are always enabled by wait4 but require WEXITED
in waitid. WNOWAIT is admitted by waitid only; this pure path does not reap.

The caller must already have selected a genuine matching child or pidfd.
The scalar routine does not resolve, authorize or act on a child, and is not
a replacement for wait4/waitid. Unhandled work includes kernel child iteration,
synchronization, ptrace and reaping, scheduler blocking and userspace copies.
The full Linux gate remains HOLD.

```sh
python3 -I -S -B tests/test_linux_wait_selected_event.py \
  --compiler /path/to/native-compiler --linux /path/to/pinned-linux \
  --report /tmp/linux-wait-selected-event.json
```

Two local builds with the pinned compiler produced identical receipts.
The direct ELF has no undefined symbols and exact loaded .text.
244,944 independent comparisons cover the combinations of flag, selector,
event, and precedence. Twelve genuine host child events independently
exercise both composed exports; a changed continue mask is rejected.

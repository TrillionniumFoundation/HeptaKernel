# Exact-wire QMP transport for disk-runtime consumers

`tools/disk_init_strict_qmp_transport.py` provides the existing disk observer's
`QMP(connection, output)` interface and retains each original UTF-8 wire
message alongside its decoded journal entry. Each pair carries the same
monotonic timestamp. CRLF framing and JSON text are preserved in the wire
record. A duplicate JSON member is rejected while receiving the message and
again when reading saved evidence.

The interface includes `command`, `human`, `physical`, `dump` and `close`.
Requests are limited to capability negotiation, status queries, stop/resume,
quit, and the existing exact physical-read, physical-dump and register-read
commands. The transport checks integer response IDs, command results, physical
read addresses and extents, dump errors, and the running/stopped state.
Asynchronous events remain separate from command replies.

For `qmp.jsonl`, the default second output is `qmp-wire.jsonl`. Both outputs
must be new files. Callers can provide an explicit third `wire_output`
argument. The transport uses the caller's existing socket connection and
does not add guest instructions or guest memory writes.

## Saved observation binding

Call `bound_journal(journal_bytes, wire_bytes, started_ns, finished_ns)` to
reparse every original message and require exact correspondence with the
decoded journal. It then runs the established complete synchronous-protocol
reader, including request order, control-event accounting and machine
lifetime checks. The return value has the same transaction/event structure
consumed by `runtime103_qmp_binding.bind_observations`.

A complete guest driver must also call `bind_observations` with its stopped
CPU/PIC snapshots, complete dump inventory, and explicitly admitted polling
reads. Wire correspondence alone does not establish physical-state or
native-execution claims. New drivers select this transport explicitly;
previous evidence keeps its original source identities.

## Actual validation

Run:

```sh
python3 -I -S -B tests/test_disk_init_strict_qmp_transport.py
```

All 12 test methods passed using real socketpairs and a local protocol
fixture. They cover a complete nine-request session, asynchronous control
events, preserved CRLF, duplicate JSON members, nonfinite JSON, boolean IDs,
error and ambiguous replies, wrong physical-read addresses, dump failures,
illegal commands/transitions, missing or reordered wire entries, and altered
timestamps or decoded values. The complete session is read back through the
same saved protocol binder.

The actual command, logs, source identities and zero guest/native-target
execution scope are retained under
`validation/strict-qmp-transport-20261226/`. These tests qualify the transport;
actual runtime102 guest-cohort evidence is recorded separately.

# Clocksource elapsed: completed independent host R2

The frozen three-object HIA build completed its independent R2 host campaign:
25,059 supplied-value cases at offsets 0 and 1, for 50,118 attempted and returned
public calls, with zero raised calls. One sealed library load retains all 4,932
linked text bytes and all three export address bindings. The host compared
9,267,250 complete input/output-root and guard bytes.

The original host job is 1a2a3658350-d253-13b93. Its authoritative exit is zero,
with complete 170-byte stdout and empty stderr. The saved-data verification job
1a2a36e8b93-d253-13c5c independently rechecked all 50,118 saved calls and the same
root/guard bytes. It exited zero with complete 172-byte stdout and empty stderr,
performing zero new compiler, decoder, gate, library-load or subject-call work.

The four JSON files in this directory preserve the original reports and complete
MCP request/start/status/stream responses. The complete host and replay archive
is being prepared separately. The [object capsule](../objects-r1/README.md)
retains the frozen source, qualification tools, build and all earlier failures.

The first host launch, 1a2a3555377-d253-13a1b, remains UNKNOWN. Its later fence
prevents future launch of that original request and does not establish past
execution or current process quiescence. That request was never replayed.
R2 uses a distinct output, temporary directory and idempotency identity; its
actual result does not replace the unknown history.

Only the public elapsed entry was called directly. Provider direct calls are
zero; dynamic provider call counts were not instrumented and remain unknown.
This campaign validates supplied values and exclusive buffers. Full Linux
acceptance remains HOLD; clock-device acquisition, timekeeper state and syscall
integration have their own remaining obligations.

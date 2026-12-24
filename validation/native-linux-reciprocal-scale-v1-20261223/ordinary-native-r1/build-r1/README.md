# Reciprocal scale ordinary BUILD evidence

The original job `1a2a8cb95e7-d253-1dff8` completed with exit 0, full stdout/stderr of 108/0 bytes, and status **COMPILED**. HOST and SAVED remain separate phases requiring root review and execution.

## Actual result

The build used 100 prepared source inputs and produced 28 artifacts totaling 667,495 bytes. Both full 1,376-byte subject compiler outputs equal the saved object. The 13,552-byte library preserves all 271 text bytes and all 352 ABI bytes. Its one export, `native_linux_reciprocal_scale_v1`, takes two u64 words, returns u64, has effect 8, and starts at linked offset 4308 with a 59-byte export span.

Independent inspection of the captured ELF bytes found no nonempty relocation, undefined named symbol, additional executable section, dynamic initializer, or dependent library in the subject. Dynamic metadata and the entire GNU hash table were checked. All 50 saved decoder rows cover all 271 text bytes exactly. The fixed stack requirement remains 6,640 bytes within 65,536 bytes.

The report records two subject compiles, one admission-gate call, zero subject-library loads, zero subject calls, and zero guest executions. The collector launched no process and invoked no compiler, decoder, model, HOST, or SAVED operation.

## Complete originals and public projections

The 43 original files comprise 28 artifacts, 13 durable process records, the report, and the issued record: 767,004 bytes captured through 50 fixed-version pages with unchanged before/after metadata. Nine private capture parts totaling 1,703,631 bytes were separately read back in full. The private index supplies original paths, versions, identities, raw MCP pages, and full request/status/EOF records.

Operational originals remain in private H. Published command text and JSON are explicitly labeled lexical projections with separate identities. Eight unique binary blobs were actually created from captured base64, with three explicit duplicate reuses. Binary integrity is bound to full original pages and actual create acknowledgements; no binary UTF-8 Git GET is claimed. Public text has full Git text readbacks.

One 178,406-byte private capture part already existed. A create-only write refused replacement, and a full read proved exact equality. Its historical create acknowledgement remains UNKNOWN; that gap is retained. No original BUILD artifact is missing. A local byte-array/DataView reader correction is recorded without changing the producer or artifacts.

## Scope

The private runner is `902b3046252017f444a96de4ab2c56f538a72c1d`, with frozen historical parent `d27f800650dd034e4e6888026b83e18863344709`. This does not replace or qualify live shared runner `435acc7f033cf04a27fc9eb84ff0b14dd9310d4c`. Source qualification stays bound to commit `b28dfc54b87fcb4b0b1231b837833ab2d7042da1`.

The future HOST plan is 8,097 scalar calls at offset 0 and zero buffer-root bytes; this BUILD package does not claim those calls occurred. Complete Linux acceptance remains HOLD.

# Alternate ordinary math-only scalar stack reproof

A prior independent math bound was used only to classify 166 math-only
scalar exports under the old 16KiB engineering margin. Forty-three
were over the arithmetic bound and remain HOLD; none of these are run
through a relaxed proof. The 123 arithmetic-within exports are now
independently decoded from both exact alternate math ELF link orders
with the original ordinary path-sensitive frame analyzer at its pinned
SHA. Only native scalar entries are considered; buffer exports are
excluded. Every reachable call/control path is bounded under the same
3*(raw+8)+4096 capacity rule, with ordinary-only opcode restrictions.

The first strict run proved 120 per order; three refused at the exact
register-only SETG AL instruction. The second run adds only the validated
0f9fc0 register encoding with explicit memory and SPL rejection controls
in this invocation; the shared analyzer is unchanged. All 123 actually
pass independently in both math orders (246 proof observations). The
maximum is 16,288 bytes against 16,384, leaving only 96 bytes for the
worst one. Earlier proof refusal is retained, not hidden.

Together with the prior independently rebound 124 original cross-DSO
bounds this establishes 247 of 290 **scoped ordinary** scalar exports
under the unchanged conservative rule. The remaining 43 are still
explicitly HOLD. The already demonstrated full 290 actual host-thread
pass does not override those bounds, and none establishes a real kernel,
interrupt, new typed gate or production callchain.

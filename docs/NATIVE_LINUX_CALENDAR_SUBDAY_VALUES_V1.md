# Copied subday arithmetic (experimental)

The inputs are a supplied signed 64-bit seconds bit pattern and a supplied
signed 32-bit offset bit pattern (explicit narrowing from the low 32 bits).
The implementation never obtains time, timezone or offset from the system.
Modes 0..5 return validity, normalized signed day ordinal, hour, minute,
second and weekday. An invalid selector returns zero. Euclidean
normalization avoids overflow from directly adding the supplied offset to a
signed 64-bit seconds value, and agrees with the original LP64 time64_to_tm
arithmetic which first divides the input before adjusting its remainder.

Exact original C is compiled with UBSan and actually compared for the four
subday/weekday output fields. The normalized day is independently checked
using unbounded integer floor division; no direct original output is claimed
for this intermediate. The full input bit patterns include signed extremal
seconds and offsets. Some normalized day values exceed the earlier isolated
day-to-date adapter's explicit admission range; these are recorded, not
silently dropped or represented as a full composed time64_to_tm pass.

The fixed #442 signed and unsigned division provider is actually linked.
The receipt documents both earlier proof-decoder failures and exact scoped
register-only instruction encodings, actual semantic mutants, gate
refusals, conservative and protected host stack. No production/live
clock/timer or complete kernel integration claim.

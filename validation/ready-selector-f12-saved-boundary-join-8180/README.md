# Saved f12 atomic-boundary frame join

The new data join completed as original process `5c9ffa`, exit 0, with complete 584-byte stdout, empty stderr and no failure marker. It connects the preserved expected qword to the already proved pre-atomic register state for the fixed f12 object. Its complete 98,566-byte result has Git content identity `d184176c8cf1925673b484e03de719756b36c0b6`.

## Connection established

The saved store at .text offset 24823 writes the expected word to frame `[-1552,-1544)`. The saved load at 24868 reads that exact word into RAX. All later writes before the LOCK cut are checked against that cell. Every local write is also checked against the saved output pointer, caller BP and incoming return cells. RBP and RSP remain unchanged on the saved local path.

All 40 records on the compensate boundary path are joined to the original object bytes and the complete suffix decoder result. The final record is LOCK at 24882; it remains untransferred. The join also binds the actual RDX address and RCX desired-word reloads.

For each of the two original entry routes, the recorded parameter substitution makes the saved expected frame cell equal to the source assignment, source atomic argument, boundary RAX and saved algebra expression. The tool substitutes recorded expression trees without evaluating arithmetic or interpreting instructions. The full original preproof and observer source identities, original `21b5c0 / session 34689 -> 5e3dbb` result, complete streams and 22 captured-input records are bound.

The exact reviewed preproof enforces its live frame/control invariant at each local exit. That original conditional result supplies the saved output pointer, saved BP, return address, RBP=P and RSP=P-2224 interface. The new join does not rerun that proof. All original preconditions are retained verbatim.

## Verification and original records

The independent peer read the complete 19,391-byte source before the first invocation. Seven fixed inputs total 4,922,190 bytes; the method and all inputs receive complete postreads. Three new saved-metadata controls reject a wrong expected-value read, an intervening expected-cell write and an overwritten saved output pointer.

The first attempt to display the saved output was truncated by its tool output limit. The original truncated return is retained. A subsequent metadata read and five separately bounded reads recovered the entire report; its full SHA256 and Git identity match the original stdout. The join method was invoked once. No failed or unknown target job was replayed.

## Remaining composition

A normal atomic primitive must still supply RAX=q at 24887 and preserve the private cells under actual physical nonaliasing. The post-CAS tail must then establish the equality branch, normal MFENCE and normal return under its own explicit premises. This packet does not transfer LOCK, prove mappings or memory ownership, qualify SMP/IRQ behavior, or close any whole-system Linux gate. The original strong noninterference premises remain in force.

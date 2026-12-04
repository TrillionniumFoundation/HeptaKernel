# Native occupied descriptor replacement (HOLD)

This extends exact parent 8120c9ccc7d8c0a3e6e07cb248327c76eb6ffeb9 (#350).
The existing empty-destination primitive is unchanged. A distinct subject
takes source index/generation and occupied destination index/generation.
Both slots must have valid shapes, both must be live, both generations
must match, and the indices must differ. Destination generation exhaustion
is rejected. Only destination object, access mode and generation change;
old handles become stale. The old object is neither erased nor reclaimed.
The caller must serialize access and supply stable object identities and
disjoint buffers. This is not an atomic concurrent dup2 implementation:
empty and same-index cases use other primitives or remain unimplemented,
and reference counting, descriptor flags, shared open-description cursor,
guest syscall wiring, and reclamation remain open.

Two independent native builds using the unchanged production compiler
passed byte-identical 19,378-case campaigns, 192 actual Linux dup2
replacements, 192 stale requests, 192 surviving old aliases, 128 reads,
128 writes, 128 access refusals, and six separately compiled detected
mutants. The independent oracle checks the full table and buffer guards,
both files and the still-open old alias, and verifies that the replacement
works after closing the source. The three inherited objects are unchanged.
Native source SHA256 ed6018f9e73593516f29cae86f00a8027f11c235946b26ae1a7c9ce32bd360f4,
object f5077e978d72a97cef12592e9963d739a9d83c7b8408644125670033b8c421cf,
text 5326e15f76d21cc8ed2d9b2087feae39967367957faf6fe27050cd3137e00881.
Report SHA256 df843ecaf8095fd2ee0bc1c341f8ef5c3254a694eec1860a5bda44c8930e10d0.
Independent hosted qualification is required. All 17 gates and 422
syscall obligations remain unchanged.

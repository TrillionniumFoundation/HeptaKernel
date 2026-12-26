# Clean fixed remote sparse replay
A new empty local Git repository fetched exact remote commit
72263c8198e7763bfc5e7313a1228cf0b38d327a with depth 1 and filter blob:none,
then materialized only the fixed Kconfig evidence and verifier paths. The
actual remote tree is 4634d67da62b9c7a56944bd01c32045a145a74a0.
No preexisting local source/evidence copied into this checkout. Git status was
clean before and after; 103 actual files / 6,282,063 bytes independently
matched physical Git blob hashes and path-lock SHA-256. Whole checkout including
Git data was 14,778,811 bytes. Actual remote offline r7 69-profile aggregate
and original 42 residual source-role classification replay both passed.
A second verifier replay with the same lock passed; changing one expected
file SHA actually rejects. This is a clean remote archived-evidence replay,
not a new upstream Kbuild or runtime/kernel execution.

# Owned getcwd callback stack proof

This bundle preserves the complete additional callback proof, its execution receipt, all source inputs recorded by that proof, immutable current-102 link report and both ELF images, and the recovered source test logs. It is supplemental to the current-102 link/guest evidence bundle; it does not duplicate the original 101-object bootstrap and compiler qualification archives.

The actual static proof succeeded on ai395 in job 1a29a058eb0-d253-54a5. It recomputed the entire owned-current syscall prior proof and obtained exactly the canonical JSON digest recorded by immutable R2. It then preserved the original callback restore, dispatch, finish, provider, call-return, frame-debt and policy checks. Maximum stack use is 59,984 bytes; the unchanged threefold margin and 4,096-byte reserve require 184,048 bytes of the 262,144-byte configured stack. The callback restoration is 22 bytes and returns with 160 bytes of captured-frame debt.

Twelve parsed-copy negative controls rejected five restoration mutations plus old-bridge substitution in each ELF format. The original ELF files were never changed. The proof ran under a 512 MiB address-space/service limit, peaked at 309,772 KiB RSS, and took 4.424829760566354 seconds. It invoked objdump twice, no compiler and no guest. All 553 original frozen sources remained unchanged.

The deterministic author pins the complete original checker and unchanged policy. Reversing the explicit prior import, result schema and independent integrity guard restores every byte of the original checker. The original predecessor remains untouched. This proof is for the single-BSP ordinary syscall callback path; IRQ/nested-entry, full runtime qualification and default-entry integration remain unqualified here.

ROG recovery job 1a29a0f519b-d253-5567 subsequently checked both authors, ran the 12 callback and 16 transport tests, and checked CLI help, all with exit code zero. The original source test logs are included. Those 16 transport tests do not claim that the full transport proof has run on a fresh runtime; that remains pending.

Archive member integrity can be checked without any compiler, guest or source import:
    python3 verify_saved.py /path/to/getcwd-owned-callback-stack-r1.tar.xz

The verifier checks the complete archived member set and each SHA256, proof/report/image/source receipt bindings, original source inverse, stack arithmetic, authoritative exit receipt, R2 identity and saved prior proof digest. It is a replay of saved evidence, not a new static proof or runtime execution. Re-running driver.py requires the separately retained original source/runtime object hierarchy and the recorded host objdump; all original absolute paths are intentionally retained.

Original frozen evidence files have not been rewritten. Additional packaging files were created separately after completion.

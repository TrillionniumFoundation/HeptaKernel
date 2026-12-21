# Publication of native uname64 evidence

The original archive is published as two ordered slices under `parts/`, each at most 1 MiB. The original DELIVERY.json, README, manifest, native result and verifier remain byte-for-byte unchanged. Reassemble the original filename using the exact order in archive-parts.json, verify both slice identities and the complete compressed identity, then use the original verifier instructions.

```sh
cat parts/HeptaKernel_Uname64_Native_Evidence_20261221_279157.tar.xz.part000 parts/HeptaKernel_Uname64_Native_Evidence_20261221_279157.tar.xz.part001 > HeptaKernel_Uname64_Native_Evidence_20261221_279157.tar.xz
python3 -I -S -B verify_evidence.py --archive-only --archive HeptaKernel_Uname64_Native_Evidence_20261221_279157.tar.xz --source-root /path/to/HeptaKernel
```

The full archive is 1,182,820 bytes, SHA256 `95595e54bac4a78a2bd4f93be206f58bb62c55b30f79c1f7a0a5134fa22aaefe`. The independent root publication check reread every delivery file, reconstructed exact archive bytes, verified all 291 archive members and the current 106-source byte closure, and replayed the 4,756 full saved observation pairs through the pure model. It executed zero new native calls, HIA compiles or guests. Original actual native and Linux-reference counts remain in README.md.

The original full archive was moved into the local repository staging area after splitting; it is reconstructed from these slices for replay. The original qualification loader is not rerun by this portable byte/saved-observation verifier. Default runtime integration and complete Linux acceptance remain unqualified.

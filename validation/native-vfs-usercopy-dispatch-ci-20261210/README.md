# Published native dispatcher: independent CI readback

GitHub Actions run [48712924490](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48712924490), job `149740402974`, completed successfully at exact main commit `dff902874124938c65d8762ab1ec36b92689b61a`. Its new native HIA syscall-number dispatch step passed on PC and Q35.

The downloaded original workflow artifact was 53,310,046 bytes, SHA-256 `e0bc1ad043360916250d85f9748b2dc31ccce83062313960e20f02feea0e7e1e`. Every one of the dispatcher report's 1,421 artifact hashes was checked against downloaded bytes; its 186 source input hashes were checked against Git objects at that exact published commit.

`originals.tar.xz` retains the complete `vfs-usercopy-dispatch-syscall-guest/` subtree as `campaign/`, plus original job logs and remote metadata. Other subtrees from the larger workflow artifact are not included. The archive and all its members were reread after creation. `artifact-manifest.json` records the exact member mapping, sizes and hashes.

The campaign has 16 guest executions, 48 native dispatch attempts and completed calls, 48 CPL3 returns, 32 classified read/write requests, and 16 unsupported results. Internal read/write leaf entry counts are not independently measured. The selector remains full-u64 and does not implement Linux signed-low32 normalization. No data-copy page fault occurs in this mapped positive workload.

This is evidence for the dedicated dispatcher campaign. It does not claim that every repository workflow passed, that default boot uses this fixture, or that the full Linux rewrite is complete. Whole-target acceptance remains `HOLD`.

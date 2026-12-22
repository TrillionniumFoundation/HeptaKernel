# Fresh wait4 compilation and guest tool qualification

The original runtime101 checkpoint was restored to its recorded absolute paths. The lost r2 wait4 compile report was not recovered or rewritten. Instead, the fixed wait4 source was compiled twice again into a new r3 output directory and passed its complete original saved verifier. Both new native objects contain 123,912 bytes and SHA256 `d667da90a65f8164e6ad86331997e263b7653656650a6a36c6b2806358b81329`, identical to the published r1 object. Its complete ABI and relocation contract also matched.

The restored portable QEMU/e2fs tools were independently qualified again. All 169 QEMU payload bindings passed, and both pc and q35 machines completed actual paused initialization. These two initializations execute no kernel guest and are not guest acceptance. The original consumer's complete tool binding check passed.

The three archives retain the actual compile commands and streams, saved verification, 94-source compile closure, tool qualification and recorded tool manifests, restoration receipts, runtime environment, and full 3,968-file source identities before and after the operations. Every source byte, hash and permission remained identical. Executable tool payloads remain fixed external archive dependencies.

`root-readback.json` independently verifies all 244 members across the three archives and checks their 241 corresponding live payload identities. This readback performs zero additional compilations, native calls or guest boots. The actual producer evidence records two HIA compilations and two paused machine initializations, with zero native subject calls and zero guest boots.

The new 102-object image, full image readback, host campaign and guest campaign are subsequent gates. These input qualifications do not promote the default runtime or establish full Linux compatibility; those statuses remain HOLD.

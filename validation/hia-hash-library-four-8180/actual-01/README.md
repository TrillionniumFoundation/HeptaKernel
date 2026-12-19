# Four-component HIA hash library: first ordinary all build

This is the first ordinary `--components all` build of the four-entry hash catalog at `e94885e88f8684c771dc0b53adcd142d6cc0aa5f`.

The unchanged builder compiled `jhash2-checked`, `jhash-words`, `integer-checked` and `jhash-checked` twice each. All eight original compiler commands completed with exit 0 and empty stderr. Both complete outputs for each component equal its pinned expected object. The four canonical objects contain 24,584 bytes in total, including 18,659 text bytes and 2,688 ABI metadata bytes; they have eight exports and zero external imports or relocations.

`report.json` is retained below `build-output/` with its original bytes. `original-execution.json` contains the actual preparation and build launch/terminal records. `original-scene.tar.gz.base64` preserves all 40 original files (1,840,468 bytes), including the exact builder, catalog, four sources, both compiler copies, all eight stdout/stderr pairs, objects, original report, and preparation/custody methods. The data-only custody check reread every file, decoded the full archive and compared each member with the corresponding original; its result and original execution are retained separately. Archive mtime, uid and gid are normalized, while original file modes are recorded and retained.

This compiler-only build adds no GCC or native invocation. The earlier finite native hash qualifications remain bound to their own original CI run 50430077468 and complete original ZIP evidence. This build does not establish kernel caller adoption, general compiler semantics, or completion of the Linux rewrite. Historical stopped native/guest paths were not resumed.

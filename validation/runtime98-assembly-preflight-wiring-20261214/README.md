# Early assembly preflight wiring for runtime98

This candidate places the existing assembly-only helper before native provider construction. It is based on budget candidate `f8aeb6963208cfeef373dbe29ae88ccc298331eb` and copies the helper and its document **byte-for-byte** from `41df62e95019b35a366f2f8d2a0002f56cc118b8`.

| Unchanged helper input | Git blob |
| --- | --- |
| tools/preflight_disk_init_assembly.py | 166a14409d0606bd2bf7ac693c0ad94f994e3e49 |
| docs/native-disk-init-assembly-preflight.md | 7d6461812ab553980437d7a1f1356a8119b09083 |

The original document's authored-only and no-workflow wording describes the original helper checkpoint. It is retained unchanged for source custody. This new wiring checkpoint adds the workflow step; its own CI result is pending. Any independently observed local helper result remains attributed to its exact earlier source and execution evidence.

## Placement and retention

The new step runs after the compiler/binutils/Python installation, all source checkouts and Git safe-directory/environment recording. It precedes every HIA compiler bootstrap and native provider build. Its command follows the helper's documented CLI:

~~~sh
python3 -B tools/preflight_disk_init_assembly.py \\
  --output build/disk-init-assembly-preflight
~~~

A real full repository checkout is retained, so the current builder's complete source_paths(), including historical validation inputs, can be materialized and compared to Git HEAD. The helper assembles only the original BOOT with the original flags, checks the exact current undefined-symbol set and original disassembly/PLT policy, and binds linker bytes without performing a link.

Both push and pull-request paths explicitly include the helper and its document. The existing final `if: always()` upload includes the entire `build/disk-init-assembly-preflight/` directory, with hidden files still enabled. Successful and failed helper reports, complete source snapshots, raw producer/Git output, the relocatable object and the helper artifact manifest are therefore in the upload scope. This is a configured retention requirement, not an observed upload result.

## Preserved gates

Removing the new step, the four explicit path entries and the one upload directory restores the parent workflow exactly. The parent 360-minute total budget and `cancel-in-progress: false` remain unchanged. All **97 targets**, their exact command block, **23 cache controls**, individual test timeouts, original runtime-builder assertions, fixed stack budgets, PIO, final receipt and previous artifact paths remain byte-for-byte unchanged.

The helper does not build HIA providers, execute native subjects, start guests or replace later native-image verification. This candidate was authored and checked by text/blob comparison only; no workflow or subject was executed, no existing run was cancelled, no manual rerun was requested and no ref was moved. Full runtime qualification remains pending and full Linux acceptance remains HOLD.

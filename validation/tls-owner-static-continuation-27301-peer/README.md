# Independent review of final TLS static continuation

Reviewed exact candidate `27301acb60f2a7c51e8eea4d17e6e1761d91c701`, tree `8e739ec144c334df5713a4d0a43cebc767e9bf57`, parent `ccc7431de35ac6a1636bdcb9d2df8879e39831f0`. All twelve changed/new files, 776,665 bytes, were retrieved in full and SHA256/Git-blob verified. No definite source blocker remains in this review. This is an independent source review, not a preflight, static-continuation or runtime PASS.

## Earlier findings keep their source identities

The original 71788 candidate denied the standard library's second posix_spawn audit event after admitting Popen. Its separate peer remains `1de8ceeeec40fcf9a250ca3959ade95413eed4ce`. The ccc successor repaired that pairing. The current candidate preserves the entire repaired audit class: one matching same-thread, same active standard-library child frame and direct spawner frame, exact executable/argv/cwd/environment and one-use consumption. A stale completed fork-path frame cannot match a later active frame. Named ctypes library loads, symbol resolution and native calls remain denied.

Two additional ccc source-closure conflicts were confirmed before any execution. First, the combined producer step imports prepare_x86_tls_snapshot_compiler.py, which belongs to the original PREPARED producer and is absent from the runtime's 574-source set. Second, the author runner's real __main__.__file__ was beneath the original project root and would also enter unchanged sys.modules-based source collection. The 27301 source addresses these two findings explicitly.

## Exact import and execution boundaries

The original producer body is surrounded by a narrow scope. It requires the specific producer module to be absent, binds all 14,574 original source bytes to c36 Git and the original PREPARED.preparer record, and captures all original module objects and full identities. During readback exactly that one project module may be added. The scope then removes only that exact new object, restores sys.path, compares the entire original module set and object identities, compares every source identity, and checks the unchanged original report digest. Unexpected modules or cleanup errors fail the phase and remain in the evidence. Neither original source_inputs map nor any original source_paths body is rewritten.

All four jobs execute a complete byte-identical copy at the fixed /tmp/heptakernel-tls-static-continuation-execution/continue_disk_init_tls_owner_static.py path. The shell first checks the original author's Git blob, creates a fresh mode-0700 directory, installs mode 0400 and compares all bytes. The runner requires that truthful nonsymlink outside-root __file__, checks its dual source identity before and after verification, saves the complete executed source, and binds it across prior-phase checkpoints. This avoids introducing the author module into the original dynamic source set without falsifying a module filename.

All 229 original Python sources (3,828,685 bytes) were independently retrieved and hashed. The full 688 internal project import edges are top-level source imports. Runtime-root reachability is 228 files; adding the producer step adds exactly the one preparer. The unchanged source graph, initializer review and current inventory were checked against these same complete source bytes. The retained original runtime projection independently provides all 574 keys. The candidate's 228 native-report rows were matched to exact Git source identities; their provenance is the root-retained native report, which this peer did not independently download in full. The executable verifier retains all original native and runtime membership/value assertions.

## Full original checks and custody

The full runner, preflight and workflow transformations were independently applied and reversed as inert text. Thirty-four runner definitions remain byte-identical to ccc. The two original readback bodies and their 4 + 62 ordered assertions are unchanged. The workflow still has twelve run bodies; eight are byte-identical and four only add the exact outside-root copy/launch sequence.

Four ordered complete static phases remain mandatory. Every phase restores the fixed original ZIP, checks all member CRC/SHA/Git identities and original file bytes, and binds the prior phase's complete manifest, source/run context and full gzip payload through EOF. The original BUILDING JSON remains immutable; completion fields are held in a separately checked working record. Original and added output sets are checked separately. All 103 objects, both original ELFs, 30 controls, 31 direct sites, four whole-image stack proofs and original IF conditions remain required. The 31 mixed-gate observations are historical readback, with no new gate entry. Capacities remain 65,536 boot, 16,384 fault, and 262,144 syscall/IRQ bytes, multiplier three and reserve 4,096.

Root independently read the complete original archive inventory and reported zero explicit directory entries and exactly twenty tracked project files outside the archived output prefix. This peer reviewed the full unchanged restore algorithm and that evidence attribution; it did not claim to download or decode the original ZIP itself. GitHub authorization is removed before the signed artifact URL is used, and the signed URL is not saved. No archived Python program or ELF is loaded or executed.

## Source preflight and failure handling

The exact pinned Python preflight parses two new programs and all 229 original Python sources, then all twelve complete literal shell bodies with bash --noprofile --norc -n. Its child environment has only PATH/LANG/LC_ALL. It imports no original verifier and does not evaluate shell bodies or GitHub expressions. All source snapshots, parse outcomes, attempt/return records, stdout/stderr and complete manifests are retained. All 231 AST parses and all twelve shell results are required for SOURCE_PREFLIGHT_PASS. A failed parser, verifier, cleanup or final readback remains failure; diagnostics are always uploaded. Source parsing is not one of the four static passes.

The later suggestion that env=None must change before the posix_spawn audit was withdrawn after independent inspection of fixed CPython v3.13.5: the Python helper passes the original argument, and C audits that same object while using environ internally. It is not a remaining blocker; the pairing stays unchanged.

## Qualification boundary

This peer ran no Python, AST parser, shell, compiler, linker, original verifier, gate, provider or guest, and moved no ref. Hosted JavaScript was used only for source bytes, identities, graph membership and complete text reconstruction. Original run 49480606898/job 152322871000 remains cancelled. Actual source preflight and all four complete static phases remain future results; neither the old cancellation nor this review is a runtime qualification. Full Linux acceptance remains HOLD.

# Linux bitmap_weight_andnot native execution evidence

The existing HIA reduction completed 16,336 actual host calls: 8,168 per
32-bit / 64-bit value profile, covering all 2,042 original cases at eight
pointer alignments. SAVED independently rechecked all calls without executing
the compiler, decoder or subject. Fourteen capture mutations were rejected
after their claimed artifact hashes were consistently updated.

The four source/data categories contain 16 argument, 4 whole-source/scope,
and 2 attempted-execution refusals, plus 14 hand-checked literal positives.
Repeated preflight checks are not counted as new distinct controls.

See summary.json for exact identities and counts. Read the parts in the
numeric order recorded by complete-native-evidence.index.json to recover
the tar.xz. Verify the full SHA256 and Git blob, then each regular member
against complete-native-evidence.manifest.json.xz before using any data.
Every member preserves its original size, mode, SHA256 and absolute source
path in the manifest. The archive has no symlink or special-file members.

The archive contains the complete isolated 231-file source preparation,
154 build source inputs, actual native objects and admission/stack evidence,
original HOST streams, SAVED result, every mutant stream and report,
controllers, authoritative job receipts, preflight and source/mode audit,
both used compiler qualification payload trees and the decoder executable.
Absolute paths inside original reports are unchanged. This is a complete
evidence capture, not a portable host operating system or Python environment.

The 68 original SOURCE20 files and original HIA remain unchanged. SOURCE20's
historical raw-body archive remains pending. These new results apply only to
bitmap_weight_andnot, not the already-qualified binary bitmap_andnot lane.
No guest ran; no kernel default changed; full Linux acceptance remains HOLD.

# Current-file function-closure reference evidence

Scope: FUNCTION_CLOSURE_REFERENCE. This is a Python data-model check, not a full-module import, native test, HIA compilation, physical copy, or guest run.

The current source tests/disk_init_exec_path_capture_v1_cases.py is pinned to SHA256 ec86ee1e03a1c35fb2a9556e48a6aa2790eb32dd54b1806f6d2001aa963a6ed6 (16872 bytes). Nineteen legacy input sources are pinned by their original Git blob identities and SHA256. All 19 pins match recovery parent 892f7c9dc0f13a138076e77a4af9db454a8978d6. No original input source was changed by this evidence run.

The complete top-level source files are parsed as text. The exact reachable Python function, class and constant nodes are selected with their original source text, including function decorators; a boundary newline is added. 223 selected fragments and 4 explicit source aliases form the closure recorded in closure-definition.json. Only explicitly selected standard modules (struct, hashlib, functools and collections) and the selected source namespaces are exposed to those fragments. Original top-level imports, harnesses and module entry points are not executed. Selected fragments forbid import statements, process/native operations and unapproved source dependencies. A runtime audit hook rejects native-library/process/network operations and new imports; no guard violation occurred.

Actual command:

    /usr/bin/python3.13 -I -S -B /tmp/HeptaKernel-exec-path-pure-model-532aafcf-r2/driver.py --run

The original stdout and stderr are stdout.txt and stderr.txt. execution-journal.json preserves the actual tool start/completion result and exact argv. The run exited 0. stderr is empty. The actual result is 202 checked data cases, 38 status-zero results, 32 successful inputs with every requested modeled range owned and 6 successes relying on a terminated owned prefix. Read SUCCESS_INPUTS.md or success-inputs.json for all labels and exact input descriptions.

All source bytes were reread and matched after execution. The input raw bytes, context bytes and byte-page dictionaries were unchanged. Each successful modeled page passed the original pure ownership planner for its complete 4096-byte extent. Full working-buffer and transfer-trace digests and selected inode/epoch identities are retained in report.json. The model checks errno expectations, canonical selection, capture generation, READY invalidation and no-write output-shape behavior. This does not establish that a native implementation matches the model.

Native subject calls: 0. Compiler invocations: 0. Physical-copy executions: 0. Guest executions: 0. Full Linux acceptance: HOLD.

The earlier pre-generation whole-module model run and failed static extraction attempts are separate historical artifacts and are not used for this current-file PASS. The current execution artifacts are preserved without rewriting their original absolute paths. The original recovery commit was f555ac2b60cb074a4756d457c38287215277112a. This directory packages all 237 original evidence files into original-evidence.tar.xz, with per-member hashes and modes in the adjacent index. The complete original report and executed fragments remain inside that archive; summary.json exposes the observed counts without changing those originals.

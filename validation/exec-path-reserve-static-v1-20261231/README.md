# Complete private exec reservation static evidence

This capsule preserves the exact successful 21-object build, all 42 actual selected-compiler invocations, all 28 external rel32 bindings, all 29 exports, all 405 consumed sources, all 736 artifacts, and all 45 original process results. It preserves the original report and linked ELF without editing them.

The source-only diagnostics include five original precheck refusals followed by two successful source checks, and five synthetic process-result controls. Those diagnostics execute no compiler or generated subject. Original durable request/start/exit/witness/stdout/stderr files are retained for every listed job.

Archive members are 0600 evidence copies; file-mode-provenance.json records original paths, modes, sizes, and hashes. No original build/source/runtime file is chmodded. The larger discovery checkout and original selected compiler binaries are outside this capsule; the full consumed closure and original compiler capsule identities are retained.

Restore all members with the unchanged strict evidence reader:

    python3 -I -S -B tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
      --archive validation/exec-path-reserve-static-v1-20261231/evidence.tar.xz \
      --manifest validation/exec-path-reserve-static-v1-20261231/manifest.json \
      --output /tmp/heptakernel-exec-path-reserve-static-v1

The restorer historical reserve-source schema is reused with explicit paths. The actual graph is at attempt-01/build under the fresh destination. An independent new stack proof is separate. No native subject, guest, hardware publication, default syscall adoption, or full Linux qualification is claimed.

# Full selected ordinary inventory link and per-export smoke

This targeted follow-up takes the exact post-v8 static source/object inventory, independently recompiles all 55 native modules twice, verifies every previously qualified source/object SHA and typed import/export edge, links the full selected roster in both the forward and reversed object order, and runs **all 171 exports** through small actual guarded boundary and positive observations in each image. It does not replay the much larger full original-C corpus. The static inventory source and all prior individual/reduced-graph receipt files are retained, including v8's complete original-C corpus.

There are 171 unique exported ABIs (164 new ordinary on this line, five existing main, two exact reused #442 same-repository math exports), and 121 actual native PLT32 relocations resolved to zero. Each object order links byte-identically on repeat, with exact defined symbol roster, no undefined symbols or dynamic dependencies, and no remaining relocations. Both linked images execute 172 actual boundary/positive calls touching all 171 exports, with identical call/result stream SHA-256:

    79ddebe70e3ac9be232aa41187a6bfa403f1b85e54f2f973d5a92be8d3d20143

Both linked images are 576,904 bytes. Omitting each of 22 actual provider modules is rejected by the unresolved typed linker. Forward-order linked ELF SHA-256:

    2ec0092631b0f6f9a9c75193d800f83c042ce1ae8f70fa0374326e49c551d51d

Reverse-order linked ELF SHA-256:

    97deaf0e99a5ff567a5fb452ee9fc108c9f4cde91e83dfb92acd0faedbb2ef42

The guards check actual complete expected mutable byte views as well as returned scalars, including the latest selected shared radix/power/endian sort variants, high-bit valid u64 values and checked forms, and seq-buffer state and append boundaries. Original v8 boundary calls are reused in both images without rerunning the full v8 corpus. All selected images are ordinary caller-owned value/text/array candidates, not bootable kernel images. The complete selected 55-module original-C corpus is NOT_RUN; production symbols replaced remains zero; full Linux acceptance HOLD.

    python3 -B tests/linux_ordinary_post_v8_link_smoke_v1.py /path/to/qualified-hia-compiler /tmp/ordinary-post-v8-link.json

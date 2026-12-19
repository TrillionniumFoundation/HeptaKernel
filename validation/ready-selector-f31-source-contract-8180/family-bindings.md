# Six source bindings for the complete f31 contract

The complete `f31`, `f38` and `f39` bodies are byte-identical in six current HIA modules: `x86_native_dispatch_compose`, `x86_native_dispatch_failstop`, `x86_native_frame_content`, `x86_native_restore_select`, `x86_native_stack_bounded_dispatch`, and `x86_native_terminal_dispatch`.

The binding reads all 492,913 bytes of those modules and compares the 18 complete function bodies with the independently reviewed [source contract](README.md). It also connects the exact current source blobs for all 21 modules in the prior finite family audit. The acceptance formula, generation cases and standalone count-zero trap therefore apply unchanged to all six source triples. Every module and function identity is retained in [family-bindings.json](family-bindings.json).

This extends the source theorem. The emitted bodies and callee locations of each additional object still need their own fixed-byte connection before a machine relation can be transferred. The audit scope remains the named 21 modules; no whole-repository or whole-kernel conclusion follows.

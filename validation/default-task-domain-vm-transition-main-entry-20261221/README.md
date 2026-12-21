# Main-branch entry for the retained VM-transition campaign

The existing native VM-transition behavior workflow now admits main as well as
its original development-branch pattern. It retains a single job. Its full
original workflow can be reconstructed byte for byte and must match SHA-256
c8dc47f5b77dbb586335312d7c66fb671499c6352e40b1743a3a7ac938d1ccf5.
All six retained static producer/compile steps are byte-identical to the
original compile workflow.

The new checker derives 259 exact dependency paths, including the five producer
bootstrap entry points and ignore state. It rejects omissions and changes to
the original job, parses all nine inline Python blocks, and rejects eight
workflow mutations. Source identities are checked before behavior preparation
and reread after execution. The checker refuses optimized Python.

The retained root-level checker run completed successfully; its full source
receipt is included. This is workflow integration evidence with zero subject
calls, zero native compilations and zero guest boots. The separate 6,136-case
native host campaign is not credited by this receipt.

    python3 -I -S -B tools/check_default_task_domain_vm_transition_workflow.py

Use --output to save an initial identity receipt and --verify-report to compare
the complete source state after a campaign. No native gate, fixture or stack
bound is removed to enable main.

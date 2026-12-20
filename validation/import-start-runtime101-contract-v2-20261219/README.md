# Import-start runtime address contract v2

This source-only correction supersedes the overbroad address requirement in the frozen `4625431cd34bd0c918430cb958e22ae8e616cca9` candidate. It does not change the historical source checkpoint or reinterpret its object-level proof as a final-image comparison.

Original storage offsets are section-relative. Original data and BSS roots, including the four stacks, must keep their absolute addresses in the final image. Readonly roots may move because the unchanged linker places them after all native text; their actual addresses, rights, canonical contents and pointer targets must be authenticated in both ELF encodings.

The contract parser and unchanged-function comparison pass. There are zero new HIA compilations, subject entries or guests in this review. A fresh frozen-source build and final-image proof remain required.

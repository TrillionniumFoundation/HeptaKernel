# Independent review of the pinned Kbuild architecture selector

Result: **PASS_FIXED_DIRECT_SELECTOR_SCOPE_WITH_DOCUMENTED_LIMITS** for the final author packet `a755c6bbbee2b1f8e5bf16757d782b5c4ed7ea00`. No blocking finding remains within the declared direct-source projection. This review does not qualify full GNU Make or Kconfig evaluation, active configuration, inventory completeness, or kernel rewriting.

## Fixed subjects and complete reads

The candidate is `tools/linux_kbuild_arch_profiles.py`, Git blob `f4008ea029e638f73c838c160b2ed9e5286863e9`, 30,114 bytes. Its fixed source manifest is `049b5e423c849031cbc276469b6b35be718de054`, 16,626 bytes. All 34 source files, totaling 255,646 bytes, were independently whole-read and checked. Linux is fixed to `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The final author packet's 54 leaves and all 889,077 bytes were subsequently read from immutable Git blobs and checked against their whole SHA256 and Git identities. `packet-readback.json` retains the complete inventory and the manifest/READY relations.

## Make timing concern

The tool expands its selected `=` and `?=` expressions immediately and reevaluates guards at each selected assignment. GNU Make recursive variables and condition entry have different general semantics. We checked whether this difference changes the current fixed direct projection.

The independently written `check-fixed-selector-stability.mjs` reads the fixed source bytes, reconstructs the selected assignment and condition dependency inventory, and performs a read/write stability check without importing or running the candidate Python. Its original execution, terminal chunk `f2e9bf`, exited 0. The complete original 21,288-byte result is preserved as `fixed-selector-stability.json`, Git blob `e9ca0450be3c0dd412d28ca3193725f153938b53`.

The scan covers 24 programs, 40 selected assignments and 24 guard relations. Exactly two assignments have delayed Make flavor: root `ARCH ?= $(SUBARCH)` and hexagon's literal `KBUILD_DEFCONFIG = comet_defconfig`. There is no later selected write to SUBARCH. No selected guard dependency changes between condition entry and the corresponding selected assignment. The complete independent guard relation inventory equals the author's saved proof. This resolves the concrete concern for these pinned direct source spans; it does not implement general deferred-variable or conditional snapshot semantics.

## Other reviewed boundaries

Root selector processing is limited to a final nonmixed config invocation. The SUBARCH stage precedes ARCH/SRCARCH selection. The later headers-target HEADER_ARCH assignment is not imported into this phase. Defined-empty ARCH, command-line precedence, environment SUBARCH replacement when `-e` is false, and rejection of external SRCARCH/HEADER_ARCH inputs match the declared subset.

Host normalization is the fixed subarch sed data projection. It is not also applied to literal target ARCH. Missing host data remains unresolved. UML retains SRCARCH `um` while deriving a separate HEADER_ARCH, including the x86 normalization and explicit `arch/$(HEADER_ARCH)/um/Kconfig` source substitution. Include effects and full Kconfig parsing stay unresolved. Known direct fields do not claim to be final global Make observations.

## Closed preservation finding

The first author packet staged a 15,505-byte test method, `91fe5eb5fc27f934978fcea087af7fdec17cc408`. The original data report actually binds the 15,506-byte method `9390ebef3c35698c50d73071ff36c11a230dae62`. Whole comparison showed exactly one final LF was omitted during staging. Final author READY `a755c6bb` restores the complete executed method and preserves a correction receipt. The original 77-request result and original terminal were unchanged. No test was rerun to close this finding.

## Execution and evidence scope

The reviewer performed one new independent Node lexical data check. Candidate Python, author test methods, old project methods, make, shell macros, compilers, linkers, native subjects and guests were not executed by this review. The author reports 77 requests, 1,252 assertions, 15 negative/unresolved controls, and one public CLI check; these were reviewed as original saved evidence, not independently replayed.

A temporary workspace disconnection delayed reading the original independent result file. Once access returned, its complete bytes and the exact method were read and checked against the original terminal identity. Neither file was regenerated and the check was not rerun.

GNU reference: [GNU Make manual](https://www.gnu.org/software/make/manual/make.pdf), sections 6.2.1 and 7; [primary manual source](https://gnu.googlesource.com/make/+/07eea3aa496184bb763b7306e9de6a40a94605c9/doc/make.texi). Exact source identities and scope decisions are recorded in `source-peer.json`.

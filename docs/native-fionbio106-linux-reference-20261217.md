# Native 106 source freeze and Linux reference execution

Candidate: `5a65bec5e3940a3b60f0f99fc36cae65c8146cb2` (tree `4e6b59d75e98cf4ef50e766b9fb9a96d0fcf89b2`). This checkpoint preserves the fresh build launch and completed reference execution. The frozen candidate is unchanged by this evidence-only commit.

## Completed checks

The new source freeze matched all 3,031 staged files to the candidate Git tree. The initial runtime closure contains 616 files and the native closure contains 549 files. The original Python, compiler inputs, QEMU, source paths and output namespace are bound in the retained requests and freeze. This is an exact Git-API-bound source subset, not a full Git checkout.

The independent reference job `1a286709f85-774e-38c3` exited 0 with durable complete output. It ran the original 604-case NONBLOCK campaign and 222-case CLOEXEC campaign against host Linux and the pinned Linux 7.3.4 kernel on both PC and Q35. The NONBLOCK report records 1,208 host tested syscalls and 2,416 pinned tested syscalls, plus a complete saved readback of all 3,624 observations and 16 corruption controls. CLOEXEC records 738 raw ioctl observations in its complete saved readback. Both campaigns use this candidate's frozen source root. Their combined controller duration was 40.05028963088989 seconds. No HeptaKernel guest ran in this reference job.

The released Linux kernel was reused byte-for-byte from its already retained build; its 15 retained build artifacts and build report were checked again. The source inputs and original kernel artifacts remained unchanged.

## Exact retained data

Under `validation/native-fionbio106-5a65-reference-20261217/`, `originals.tar.xz` contains the complete fresh reference outputs, source freeze and source manifest, namespace and stage records, original execution script/request/logs, and both consumer-layout records. Its 96 members preserve 21,661,038 original file bytes. Every archive member was reopened and hashed; every original input was reread unchanged. The archive is 648,952 bytes, Git blob `d2cb57914a8831eaf1acc34bd4601c8367a0177b`, SHA-256 `49b46f8a053650fbc058bec11c6855541748ff7979aebc737002862b2e0e003a`. The standalone manifest maps the logical source/build names to the actual physical namespace; it does not rewrite the saved reports.

The native build job is `1a2866cae6b-774e-387f`. Its original request, original start record, controller, freeze program, build program, namespace and actual successful freeze output are retained under `validation/native-fionbio106-5a65-build-20261217/`. The source freeze itself is included in the reference archive and has SHA-256 `fbcc14b9a7b9c264b50e57a0674ad683de545ffadbf92ccaada72579a6c2a503`.

## Following execution

The separately retained matrix driver passed its actual syntax and source-entrypoint preflight. Its original 102-target list exactly matches the two original workflow lists and the 101-target Make list after the serial cache test. It additionally invokes the FIONBIO stack, transport and eight-HIA/eight-pinned campaign, then saved readback. The driver has not run at this checkpoint; it requires an independently verified complete 106-object build before launch. Original internal timeouts and producer identities are preserved.

Independent 106 adapters and strict aggregate collectors are still being implemented for the original NONBLOCK four-history, pinned replay and DUPFD behavior campaigns. The 102 baseline targets alone do not cover those additional 105-era behaviors. No old 105 report counts as execution on the new 106 image.

Full runtime qualification and whole-Linux acceptance remain open. The two original failed native attempts retain their original failed outcomes; this evidence checkpoint does not promote a component result or reference result to a complete kernel claim.

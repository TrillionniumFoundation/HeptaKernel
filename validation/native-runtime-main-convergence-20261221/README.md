# Runtime main convergence — 2026-12-21

The source merge is commit `d379a51db8d0abfdcbb917781aa2e18e0d1e3ce7`,
with tree `9046e8f41cf01fc7067b4775672a0669a95a5056` and parents
`49d3bc0226406657ccbb2bccf5b37e5ecf4a7539` and
`d79d117d6f73e1ab9d0d9bd883c16cedadf5edfc`.

All 11 offline suites passed, totaling **297 test methods**. `report.json`
records the exact changed-source identities, unchanged before/after inputs,
commands, counts and raw stdout/stderr identities. Each listed test is run as
`python3 -I -S -B <test>`. These are functional regression checks: this
campaign performs no native or guest qualification and leaves full Linux
acceptance on HOLD.

The merge preserves the complete 64-bit bridge word, compiler export-wrapper
stack debt and return-address path, original finish provider at index 90,
243 current-image binding controls and the complete 87-target ext2 matrix.
It adds the main branch's ELF64/ELF32 encoding and text-section checks,
strict named predecessor traversal, independent image controls and create-only
failure recovery. The similarly named incoming offline binding test has its
own `_contract.py` entry point so it coexists with the existing runtime CLI.

The saved-report Make entry point fully verifies the selected report and
routes direct consumers to it. The callback-dispatch build target uses that
selected report; its saved replay verifies the original report recorded in
the authenticated binding receipt. The coordinated CI helper also requires
that replay to belong to the selected runtime. A stale, failed, incomplete or missing report
cannot silently trigger a fresh build through that interface.

The separately frozen runtime101 and runtime102 host campaigns retain their
original source and image identities. Their execution counts are recorded in
their own evidence and are not contributed by these offline tests. The fresh
merged runtime and its complete matrix require their own qualification.

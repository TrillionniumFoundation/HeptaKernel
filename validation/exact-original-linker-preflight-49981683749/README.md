# Actual exact-original linker dependency preflight

GitHub run [49981683749](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49981683749), job154063998779, completed successfully at exact commit `986f6577901c13598c094ae1c988648dfb69b87e`. All11 steps completed successfully. The unchanged readonly checker ran once, exited0 and produced empty stderr.

The original report is `original-run/preflight/report.json`, Git blob `b4f432a518acb620c391165448a0695901938be7`, 140,612 bytes. Its status is `STATIC_DEPENDENCY_PREFLIGHT_PASS_LINK_NOT_RUN`. It records32 input requests,21 unique inert raw copies,9 ELF nodes and17 dependency edges. The linker bytes exactly match the frozen original SHA-256 `d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b`.

The initial checkout-ownership failure is retained separately under `validation/exact-original-linker-preflight-failure-49974984345/`. This successful attempt changes only the five previously reviewed Git commands' exact-workspace trust arguments. It uses the same checker and fixed container/package declarations.

## Retained evidence and its limits

This directory retains the complete raw job log, original run/jobs API text, the structured artifact observation and all11 original files exported in that log. Each export was decoded and its complete length, SHA-256 and Git-blob identity independently recomputed. The two original source-head files equal the run head and the two tracked-source status files are empty. Original reports were preserved as raw bytes.

The reported dependency graph was checked as saved data: all17 needed edges are present exactly once; each required version name appears in the reported canonical provider definition set; every recorded input identity matches the report's inert-copy inventory.

The uploaded GitHub artifact17085247318 is2,585,704 bytes according to the API. Its original ZIP and21 library/config/source copies have not been downloaded and independently read by root. The original checker reports reading them completely in the fixed container. This receipt distinguishes that actual checker observation from the selected original files recovered here.

No original linker, dynamic-loader diagnostic, ldd, compiler, HIA source model, emitted subject, provider or guest was invoked by the checker. Actual loader search, symbol relocation, the new98-object graph and stack/runtime acceptance remain pending. This result closes the observed checkout setup failure and establishes a successful static dependency preflight, while full Linux acceptance remains HOLD.

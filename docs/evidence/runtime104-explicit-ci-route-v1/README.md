# Explicit runtime104 CI selection

The runtime104 workflow previously invoked bare `make` for its build step. A later repository-default upgrade would therefore send this version-specific job through a different entry. The build command now explicitly requests `production-kernel-v2`; the v2 recipe and repository default remain unchanged.

Validation executed the original and updated Bash argument arrays and four actual Make dry runs with the unchanged v2 recipe. Both commands select v2 under a v2 fixture default. Under a separate v3 routing sentinel, the original command selects the sentinel and the explicit command still selects v2. The sentinel is only a Make routing control, not a kernel or qualified runtime105 image.

All nine workflow Bash blocks pass syntax checks. YAML parsing and the exact inverse comparison verify that only the step label and explicit target changed. Original workflow and recipe bytes match their fixed Git blob identities.

The 61-member archive retains complete old/new inputs, validation source, fixtures, all original argv/exit/stdout/stderr records and the actual report. Every member was read back with complete bytes and modes. Archive: 7,656 bytes; SHA-256 `ed5513add9f92924dbb4dd377bc336f16caff727539abca91408f6d69c71c867`.

No HIA compiler, native subject or guest was executed. This fixes version selection only and supplies no missing runtime105 qualification.

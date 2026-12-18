# Runtime91 callback completion evidence

The tested source is `d7bed0488b6cfd8acd5264cb907531c38127cf5c`. The 91-object runtime build and independent readback passed, as did the host, transport, binding, callback-stack, exit-stack and readonly campaigns. The readonly campaign completed 12 boots and 308 syscall returns. The normal and process attempts remain unqualified after SIGKILL; later runtime93 success does not change those historical outcomes.

## Archived original evidence

The verified archive contains 34,960 entries from the final runtime91 build, six PASS campaigns, 11 compiler profiles and selected qualified environment files. Every archive entry and every original snapshot was checked. Its 77,026,296-byte XZ stream has SHA-256 `cbe014cbb591f1e5ce81a4543d6cdcddba9457553c7d95636ead890219125639`.

The original archive is stored as 49 ordered Git blobs because the connector rejected the single encoded request before transmission. The parts reconstruct the original stream byte for byte. From the repository root:

```sh
python3 validation/native-disk-init-callback-finish-20261218/reassemble_core.py
python3 validation/native-disk-init-callback-finish-20261218/reassemble_core.py --output /tmp/runtime91-evidence.tar.xz
```

The first command verifies all parts and the complete stream without writing a duplicate. The second creates a new archive only after checking all part and whole-stream identities. Existing output files are never replaced. The compressed manifest and reference inventory preserve the original uncompressed identities recorded in `evidence-core.compression.json`.

Use `evidence-core.receipt.json` for archive verification and `receipt.json` for runtime91 qualification. Failed or unfinished campaigns are excluded from the core archive. Complete upstream sources, the entire Python/C environment and the host operating system are outside its scope, so this is not a portable full-bootstrap bundle. Full Linux acceptance remains **HOLD**.

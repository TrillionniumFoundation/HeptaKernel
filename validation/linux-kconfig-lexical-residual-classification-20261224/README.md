# Residual lexical source-role classification
The original 21-physical-architecture structural observation union has 1,901
unique parsed source paths (including one nonlexical path) and 42 lexical
candidates not seen in a kernel-root Kconfig evaluation. All 42 were bound
to the original pinned Git tree and have explicit source roles:

- 3 documentation examples, 17 original upstream test entrypoint fixtures,
  6 negative test include fixtures named in the actual recursive/repeated
  inclusion error diagnostics;
- 1 standalone sched_ext config-assignment fragment (not applied);
- 2 generator templates, 13 generator golden fixtures (not executed here).

Two actual original MIPS64 Kbuild testconfig runs produced 21 passing test
cases and 50 conf invocations each, including expected nonzero original
negative cases. The pinned conftest binds request.fspath to srctree and passes
Kconfig as the input. Source roles and original logs are evidence, not claims
about all possible root configuration inclusions. The two held architectures
remain held for target qualification. No runtime or full-rewrite claim.

Direct file-open tracing of only the local test process was attempted, but
ptrace was denied by the environment. No workaround was attempted. Original
stdout/stderr hashes are retained, with public normalized log archives to
replay actual roster and diagnostic evidence. Run `python3 replay.py`.

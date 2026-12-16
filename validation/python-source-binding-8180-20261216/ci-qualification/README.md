# Remote qualification of verified Python source loading

All four workflows at exact source commit 21825192ebe83ba9e8fc5b2a53f428f310b1182d completed successfully on attempt 1, with all 19 job steps successful in each case.

| Component | Run | Job | Source inputs | Compiler files | Artifacts |
|---|---:|---:|---:|---:|---:|
| ELF accounting | 49786304036 | 153382159147 | 20 | 43 | 74 |
| brk preflight | 49786304151 | 153382159209 | 13 | 26 | 50 |
| data rlimit | 49786304272 | 153382158793 | 13 | 26 | 50 |
| mmap hint | 49786304047 | 153382158527 | 13 | 26 | 50 |

The independent readback checked 44 distinct source files against the exact Git commit, all compiler directories and snapshots, the 224 component artifacts, both compiler outputs and every retained command stream. All four original objects remain identical to their previously frozen baselines. Complete static object and linked ELF parsing confirmed the original text, 352-byte ABI, fixed export, zero entry and absence of runtime dependencies or initialization hooks.

The archived build reports record verified-python-source-bytes loading and bytecode_cache_used=false. Full build and CI reports extracted from logs equal the original reports in the downloaded ZIPs. All four ZIP sizes and SHA256 values match the GitHub artifact records. Their 10,457 members were read and indexed. Raw logs and reports were retained without large-integer numeric rewriting, and every saved blob was read back in full.

Each recorded component job performed two original HIA compilations and static linking. The separate readback performed no compiler, linker, checker import, subject call, shared-library load, guest execution or workflow rerun. Runtime and physical-effect qualification remain separate; full Linux acceptance remains HOLD.

The additional inactive shared-VM workflow at run 49786304066 also completed successfully at this source. Only its API status is included here; its artifact is outside this four-component readback scope.

The manifest contains all source, artifact, log and receipt identities. Component paths are relative to this directory.

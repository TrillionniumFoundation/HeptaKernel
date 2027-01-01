# POSIX-spawn replay guard qualification

The Python 3.13 failure came from the old unconditional os.posix_spawn denial.
Both subprocess.Popen and os.posix_spawn now require the same hash-bound
absolute objdump and the exact static-decode argument vector. Only a canonical
u64 decimal VMA and an absolute hepta-boot-stack-*/text.bin snapshot vary.
Library loading, fork, exec and system remain forbidden.

Final native r3 passed the same 4,160 entries with 217 frozen input files.
The three complete graphs retain six objects, 20 ABI records, seven external
relocations and 13 exports. Maximum stack is still 49,888/65,536 bytes under
the original three-times-plus-4,096 policy. Saved r4 passed the same nine
evidence-corruption controls; no native case was added or removed.

The final launch-control campaign uses ten fresh children. Direct posix_spawn
and Popen(close_fds=False) each execute one real static decode; captured audit
events prove the latter traverses posix_spawn. Eight controls reject wrong
executables and arguments through both APIs, CDLL, fork, exec and system.
A separate preflight retains its own ten probes. Final and preflight counts
stay separate; all probes and saved replay add zero HIA target calls,
compiler executions or subject library loads.

All native/saved raw journals, launch stdout/stderr and child results, frozen
inputs, object/compiler streams, prelink buffers, linked text and complete
compiler qualifications are retained. Earlier r1/r2 archives remain unchanged.
This is desktop qualification with the positive spawn route forced. Hosted
Python 3.13 reproduction is recorded separately, without borrowing its credit.

Portable archive readback, with no extraction or target execution:

~~~sh
python3 -I -S -B validation/native-task-accounting-reap-spawn-guard-v2-20270101/verify_archive.py
~~~

Archive: original-native-r3-saved-r4.tar.xz; 15,459,732 bytes; 887 files; 787,120,104 payload bytes.

SHA256: 580505933cf4ad3c6d0464c3f494796b5e8b86cb0ef0e4dd51c256e865fee7b8.

This repairs saved qualification. Default-runtime adoption and new guest execution remain outside this result; full Linux acceptance remains HOLD.

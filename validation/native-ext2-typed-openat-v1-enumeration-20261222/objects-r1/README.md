# Typed openat ordinary eight-object graph — objects-r1

This capsule preserves the completed fresh graph from builder checkpoint afb6b32d610bd3ed609eb0f891e4e9c8f20ed6c7.
The original durable fresh-build job is 1a2a15fadfa-d253-1022c. It exited 0 after 17 HIA compiler
processes (16 object compilations plus the ordinary gate compiler), one ordinary gate
call and no subject entry, privileged operation, guest, or physical-page access.

The graph has 8 objects, 20 ABI records, 8 relocations, 12 exports and 6,656 metadata
bytes. All 12 complete export stack analyses passed the existing 65,536-byte standalone
policy. The new openat export has an 18,568-byte body result and a 59,824-byte policy
requirement; the maximum remains the old replay path at 65,104 bytes (432-byte margin).
This does not prove a resident/default image or the four full-image stack obligations.

The archive raw-evidence.tar.xz starts with MANIFEST.json; each remaining member is
a regular file with its original bytes and POSIX mode. The payload includes all 381
source files, all 435 graph files (434 declared outputs plus the report), and all 43
qualified-tool files, plus complete original preparation/preflight/build command
records and full durable job streams. The declared graph source closure has 370
inputs. The manifest also binds the original paths. The first manifest is immutable;
the outer manifest adds the archive identity without changing its content.

The original build recorded two objdump process events and retained decoder identities
and derived results, but did not save their complete stdout/stderr streams. This gap
is explicit and was not reconstructed during packaging. Any later independent saved
decode is a separate operation and must keep its own source, command and stream records.

Packaging is file I/O only. It does not import project verifiers, invoke a compiler,
decoder or gate, load a subject library, or call a subject. Every archive member was
read back and compared with its exact source bytes and mode. The package also preserves
the initial rejected relative-executable inventory request (no job launched) and read
errors; these are packaging history, not failed native tests.

The bounded typed-openat contract remains unchanged. It accepts captured paths and an
already-owned context; it does not establish captured usercopy, default syscall 257
routing, Linux permissions/mount/concurrency coverage, or an actual open-to-read lifetime.
No five-allocation harness was accessed or resumed.

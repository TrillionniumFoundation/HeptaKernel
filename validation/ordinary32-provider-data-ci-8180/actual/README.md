# Original ordinary32 provider data recovery — actual evidence

The fixed original run **50423282054**, job **155578569878**, attempt **1**, at head `6b30d5e2d8c32135d00bc0f27a5f6d43ce131168` completed successfully. Independent validation of the saved original API responses, complete job log, six transferred files and pinned source contracts returned **ORIGINAL_DATA_RECOVERY_VERIFIED**.

- [Original workflow run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50423282054)
- [Original job](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50423282054/job/155578569878)
- [Pinned receipt-verifier Git object](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/7bb91842f634695d10ec3b917ceddb4f011fe01a) — the complete source identity is recorded in the verification files.

## What this establishes

| Evidence | Observed result |
| --- | --- |
| Complete original run/job responses | Exact repository, branch, head, first attempt and successful terminal; all seven observed steps successful |
| Original controller result | One restorer invocation, exit zero, no first failure or guard event; complete selected inputs unchanged |
| Original restoration report | All 1,583 indexed regular members / 52,818,184 bytes verified before selected copies were written |
| Selected data copies | 33 files / 1,437,200 bytes, original provider indices 0..25 and 27..31, plus two gates; candidate index 26 absent |
| Independent log reconstruction | Six complete files, 1,532,269 decoded bytes and 142 validated protocol frames |
| Original restorer stderr | Complete and empty |
| Gate payload availability | Full 151,384-byte gate object and 160,552-byte saved shared file reconstructed and retained as reversible base64 text |

The original successful runner's wrapper independently reread all 33 copied files. This evidence package holds six transferred files: the controller report, restorer report, stdout, stderr and both gate payloads. **The 31 provider payloads were not transferred into this review package.** Their complete identities are recorded by the original runner and cross-checked here; a report identity is not a local payload.

The indexed archive member assertions are joined to the exact original successful execution and fixed index/dependency bytes. The reviewer did not repeat archive decompression.

## Complete original bytes retained

`original-run.json`, `original-jobs.json`, `original-artifacts.json` and `full-job.log` preserve the exact decoded UTF-8 body strings received through the GitHub connector. They were not reformatted. The complete log is 2,088,992 bytes with SHA256 `d1efbddab55bcc3fc5a69d5918eaf31d17f7921af118e369a5a0e8fd1d71c8d7`.

`readback/` contains the four original text files unchanged. The two gate payloads are represented by `gate.o.base64.txt` and `gate.so.base64.txt` at their original relative paths with that suffix. Each is canonical unwrapped RFC 4648 base64 with one final newline. Decoding was checked against every original byte, size, SHA256 and Git identity. They were not loaded, mapped, linked or executed.

The connector rejected a raw binary Git read as non-UTF8 after a gate-object blob creation. That partial transport attempt is not claimed as a successful binary readback. The text representations were created and fully read back instead. Original copy mode 0600 remains recorded as metadata; repository evidence uses nonexecutable Git mode 100644.

`readback-index.json` maps every retained representation to the complete original identity. `receipt.json` is the actual output of the fixed receipt verifier. `verification-observation.json` records the execution scope and remaining limits.

## Artifact ZIP boundary

The complete original artifact API response reports artifact **17286762302**, named `ordinary32-provider-data-50423282054-1`, size **542,147 bytes**, digest `sha256:b41d296e85f5169708f5d3e20caa8543c94b44ab9fc04fa0eee46467b4600ec5`, and not expired at observation.

**The ZIP was not downloaded or read by this review.** Its API metadata is retained; neither its whole bytes nor its members are independently qualified here. The six files in this packet came from the complete original log protocol.

## Verification history

Before the environment reset, independent V8 execution of the exact pinned verifier and reader accepted the original receipt. One additional reader invocation retained the six files for packaging. The raw API/log/report files were already saved and fully read back as immutable Git blobs.

The environment reset removed temporary stores while packaging. The same immutable raw blobs were fetched again and checked against all byte/SHA256/Git identities. In a new isolated data-review directory, Node's standard hash functions supplied the data adapter for the unchanged verifier and reader. The receipt was accepted again, and a separate reader invocation reconstructed the six files for retention. No original CI job was rerun.

`verification-method.js` records that pure data reconstruction utility. `verification-inputs.json` lists its nine fixed text inputs and identities. Its local input wrappers held a single `text` field so exact original text, including final-newline state, survived transfer. No project Python module or artifact payload was imported as code.

The JavaScript verification counts are separated in `verification-observation.json`: one verifier and two reader invocations before the reset, and one verifier and two reader invocations after it. These are data validations, not compiler, gate or kernel executions.

## Qualification remains limited

This closes the original provider **data-restoration evidence** stage. Gate ELF/profile checks, gate loading, the new ordinary32 bundle, candidate index 26, real graph execution, default bridge replacement, guest boot and full Linux acceptance remain unqualified. The paused native transport/owner path remains stopped.

No Python, HIA compiler, GCC, linker, gate, native subject or guest was run by the reviewer. No archive was decompressed and no original job was restarted.

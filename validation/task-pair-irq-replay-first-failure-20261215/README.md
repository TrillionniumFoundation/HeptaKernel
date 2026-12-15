# First read-only IRQ replay: paired audit-event refusal

Run 49432923017 / job 152162367034 used source
025e0a50f8a2f05645f632297e94a1ab67a3ccae. The text/model step passed its build
and verify processes: 4 accepted/33 rejected TR cases, 4 accepted/4 rejected
byte-persistence cases, and 23 distinct RF frame cases with twelve interpreted
instructions per model pass. These are pure Python data observations.

The artifact replay step then failed on its first original-history decoding
attempt. Its narrow subprocess.Popen audit accepted the exact original objdump
path, arguments, original input bytes and inherited environment. CPython 3.13.5
internally used os.posix_spawn; the original audit hook rejected that second
event before libc launched the executable. The outer original-failure check
correctly rejected this different error instead of accepting it as the original
row-1 history mismatch.

There was one original-history attempt, one accepted Popen audit event,
zero completed history calls, zero actual objdump processes, zero candidate
history/observe calls, and zero new compilers, native subjects or guests.
The exact original ZIP and 208/204/203 source assertions precede the reached
history call in the source. This evidence operation did not extract the failed
replay artifact's command or selected-member files.

The complete returned job log is 92,870 UTF-8 bytes (92,868 UTF-16 units), SHA256
c599be95470914417db21d8e544e6b9434d6ca429bdb3f1184e3db097182fc1d.
The full traceback and both exact printed text-test JSON records are retained.
Artifact 16828504684 is 74,309,804 bytes, SHA256
cbb7b8296788901df37c89ec9df15cee82c8f8b32d458597d04da973cf96b49d;
the upload log reports 451 files. Its ZIP and members were not extracted here.

Two complete primary files are retained from fixed CPython commit
6cb20a219a860eaf687b2d968b41c480c7461909, resolved from v3.13.5.
Their tag and commit bodies were independently fetched and equal.

Lib/subprocess.py's POSIX path emits subprocess.Popen(executable,args,cwd,env)
then calls _posix_spawn under its documented condition, including
_HAVE_POSIX_SPAWN_CLOSEFROM. _posix_spawn passes the same env argument unchanged.
Modules/posixmodule.c admits env=None, selects the current C environment, emits
os.posix_spawn(path,argv,env), and only then calls libc posix_spawn.
Thus the source-supported matching event has env=None in both places; no
environment mapping needs to be accepted as an alternative.

The proposed fix must pair one internal spawn event with one immediately
preceding exact objdump authorization, compare path/argv/env and a full
in-memory effective-environment snapshot, consume that authorization once,
and recheck the unchanged executable and original user bytes. This document
does not claim that such a fix has run.

The original normal capture remains FAIL with unknown owner count.
The original row-1 mismatch has not yet been reproduced in this replay,
and no strict candidate history or complete post-halt observation passed.
No ref moved and no retry was triggered by this evidence operation.

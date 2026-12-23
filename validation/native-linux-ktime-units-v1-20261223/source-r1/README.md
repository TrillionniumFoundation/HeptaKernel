# Linux ktime units source-stage capsule

This packet preserves the two supplied-value scalar Linux ktime conversions and
their source/model/interpreter evidence. Root remains the sole main publisher.

The fixed Linux commit is 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Nine complete
selected semantic/type/word-size files are locked by original Git, SHA256,
length and mode. This is the CONFIG_64BIT x86-64 LP64 branch; it is not a
recursive C build-input closure.

HIA: two u64-to-u64 exports, four functions, 18 blocks, 70 instructions;
no imports or buffers. The raw result encodes a signed quotient truncated
toward zero, including S64_MIN. Negative time data is not errno.
Two private fixed-divisor helpers reverse completely to the original calendar
div100 helper after the declared name/width/two-constant changes. Original
compiler-source .py.txt fixtures are data and were not imported or executed.

## Actual retained execution

Preparation job 1a2a251aa06-d253-11f35 exited 0.
First source audit 1a2a2530593-d253-11f61 exited 1. Its 18 tests printed OK,
then optional platform.platform() attempted uname -p; the installed execution
barrier refused subprocess.Popen before the process could launch. The final
audit report was not written. The complete authoritative 0-byte stdout and
5,807-byte stderr, partial local files, exact driver and source inputs remain
unaltered. This was the local source-only barrier, not an automatic tool
approval rejection. It remains a failed job.

R2 job 1a2a2539a20-d253-11f6d exited 0 with 214-byte stdout and 2,623-byte stderr.
It used the same 23 source files and changed only the audit wrapper's optional
platform metadata and handling of already-generated files. It reran the same
18 controls; they are not 36 distinct tests. All 23 input bytes/modes are
unchanged before/after, with 23 recorded project reads and six project modules.
The R2 execution barrier observed no prohibited event.

The corpus contains 961 distinct raw words and two exports: 1,922 complete
interpreted observations. Another 36 handwritten endpoint interpretations are
retained separately. There are eight semantic mutant witnesses and two
structural/trap refusals. Full raw u64 values are preserved by Python JSON.
The interpreter operates on actual HIA text but does not execute machine code.

## Qualification boundary

New C/HIA compilations, decoders, gates, native loads/calls, guests and
privileged actions are all zero. No clock read, syscall, default-runtime route,
usercopy or physical-lifetime claim is added. The source audit is not a native
or stack qualification.

## Archive integrity

raw-evidence.tar.xz: 157572 bytes,
SHA256 84986be65f5e45e3932bc2b445181fb3648a93fb85cde3a85576b66a47c7e5a8.
All 144 regular members / 4155028
payload bytes were completely reread and compared to their original files,
including modes. Original project inputs and all captured files were checked
again after archiving. The archive contains complete source, both audit
directories, corpus/observations/mutants, preparation, exact client requests,
raw tool responses, and all original durable job files.
The separate pack-command-records.json retains the pack job's own authoritative
request/start/terminal/full streams after completion. No validation is rerun
during packing.

# Actual second mixed-prelink stack refusal

Run 49432157341 / job 152159776530 used source
6aaf1f6576008b68afb4625ec369d57133b98bbe. The original Core bootstrap passed.
Step 8 reached the ordinary gate's stack proof and failed its unchanged limit:

    transitive = 21,160; caller return = 8
    required = 3 * (21,160 + 8) + 4,096 = 67,600
    configured = 65,536

The excess is 2,064 bytes. The same formula requires a transitive reduction
of at least 688 bytes, to at most 20,472. The capacity, multiplier, reserve and
checker remain unchanged.

job.log retains the complete 189,368-byte UTF-8 returned job log with timestamps.
failure-assertion.txt retains the complete original 66,885-byte assertion
line, followed by a newline. Its separately derived JSON view contains all
87 analyzed functions. maximum-call-chain.json selects the eleven original
functions and only calls whose reported bounds equal their function maxima.
It does not substitute for the complete original table.

The traceback reaches native_stack after two authoring commands and two
identical native outputs under empty PATH, ELF checks and the undefined-symbol
check in the exact compile_gate source. These counts are inferred from the
reached control-flow boundary; individual artifact command receipts have not
been extracted. The original printed Core receipt independently records PASS,
673,903 compiler bytes and SHA256
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.

The gate was not loaded or called. Providers and guests were not executed.
The shared gate link and full admission campaign were not reached.
Post-compile receipt step 9 was skipped; always-upload succeeded.

Artifact 16829318296 is 2,286,505 bytes with API/upload SHA256
36683f4fea7c7326c39cd9d4033f0b776ed5aaffb8d379c4b5b3d3e03b7420bb.
The upload log reports 80 files. This evidence operation read the original
complete log, run API and structured job/artifact views, plus five complete
source files from the exact commit. It did not read the ZIP bytes or extract
its members. These limits remain explicit in report.json.

Files ending api-view.json are the connector's complete structured response
serialized as JSON. run-api.json retains its complete returned raw JSON body.
bootstrap-printed.json removes only timestamp prefixes from the original
printed JSON block; its original form remains in job.log.

No reviewer compiler, native subject, guest, fault, protected-memory or
modified-code execution was performed. No retry was triggered and no Git ref
was moved. The result remains FAIL/HOLD, without gate, mixed-graph,
whole-image-stack, runtime or default syscall 158 qualification.

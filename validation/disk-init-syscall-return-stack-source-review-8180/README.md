# Ordinary SYSCALL return stack checker — independent source review

The new checker `56ea049255cbd8cc38bb7fa0d223acd24816343e` and policy `2264b56c4dca66694ad6055cb09e176b0750638b` passed this source-only review. No blocking source defect was found.

The review read the complete new checker/policy and inherited exit checker, the complete capture overlay/lock and callback observer, and the complete relevant image/decode/runtime-verification functions. The detailed JSON records exact input identities and reading scope.

Independent JavaScript arithmetic and source-data checks passed 45 assertions. The callback unwind is 76 bytes / 16 instructions and reduces debt from 224 to 160. The post-callback path contains 15 bounded guards (scratch peak 168), fifteen GPR pops leaving 40 bytes, and the exact SWAPGS/IRETQ/UD2 tail. Its 64 successful instructions plus 15 refusal traps and the final sentinel account for 80 decoded instructions.

The verifier checks the actual capture export size in both images, the complete loaded return span, the original raw objects, and both complete image bytes again at the end. It retains a fresh complete parent callgraph proof for each candidate image. The original capacity remains 262144 bytes with multiple 3 and reserve 4096.

The saved current capture pointer, ownership/mappings, native callee preservation and architectural mode remain explicit assumptions. Consuming the five-word IRET frame loads the saved user RSP; it does not make RSP equal the kernel stack top.

No Python checker, objdump, compiler, native image or guest was run. No historical subject was restored. Ordinary user return and runtime/guest qualification remain unearned. ROOT alone publishes and decides any subsequent saved-data invocation.

# Original exec pathname static stack evidence

See docs/exec-path-static-stack-v1.md for scope, the thirteen-function longest
chain, source attribution and reproduction instructions.

- Complete invocation: 30,600 entry-relative bytes + 8 external CALL return
  bytes = 30,608.
- Existing margin arithmetic: 3 × 30,608 + 4096 = 95,920 bytes.
- Actual 65,536-byte candidate: MARGIN_INSUFFICIENT, exit 1.
- Actual 131,072-byte candidate: STATIC_STACK_PASS, exit 0.
- No actual kernel stack allocation or default runtime changes.

The 242,648-byte original-evidence.tar.xz has SHA-256
d2c0ca09a1e72a26a09f13edd006da1211ee702d46a4c372648272e6d207c25b.
Its index records all 35 members and full byte/mode/digest readback.
All original 609 input-archive members were also restored and checked again.

These are fresh original executions after an executor reset. Earlier local
reports and a 70-member archive were lost before upload; they are not represented
as retained evidence. The new archive includes both actual candidate reports,
invocations, original streams, full decoder text, pinned analysis sources and
the separate pure-Python source-attribution diagnostic.

The complete graph covers 103 functions, 37,696 native instructions and 696 direct
call sites; all five object texts and four provider rel32 calls are independently
rebound. Compiler invocations, generated-library loads, native subject calls,
physical-copy executions and guest executions are all zero. The combined prepare
graph and full kernel runtime remain separately unqualified.

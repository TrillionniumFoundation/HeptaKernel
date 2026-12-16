# Original MM-policy payload: component stack bound

The original 36,056-byte payload object has a **11,688-byte** public component
stack bound. Including its caller's return address gives **11,696 bytes**.
The existing capacity rule, `3 * depth + 4096`, therefore requires **39,184
bytes** for this component alone. This fits the configured 65,536-byte boot
and 262,144-byte syscall capacities before adding their actual enclosing
callers. It does not qualify either complete runtime stack.

## Bound original bytes

| Input | Identity |
| --- | --- |
| HIA source | `1bac77bc92323f375e7e7fe0fe8924078b16ceb1` |
| Original object SHA256 | `120b2d5ae883db90900c0e519848502bf331fa4fcbebc0c6ddc0900b55aa6a07` |
| Entire text SHA256 | `f9a63324b89d35ec1c0a0426fa9044e6cb019c1da1f7acb3846db9e19c1fe622` |
| Original local compile report | `0fd18fd4b26a13a3aff6206dd3c9b3846d31703a` |
| New stack checker | `942d904f3e638fd512ddd8a152e39b3d92d585cd` |
| Complete raw stack report | `5e8743ed38b8d055a623654da50460784258b659` |
| Independent review | `96d9aa2119cb3444fcb9a364254a29335a119409` |

The checker retains the previous views component analysis helper byte for byte
(`6e9e75f1a4e3293e481e36c28636c350fd8a39bc`) and loads its exact verified
Python source, without a bytecode cache. It selects the same 17 original
Analyzer AST nodes, preserves the original capacity policy, and binds all
24 compilation source inputs plus the retained compiler, tools and outputs.
Its final readback checks 90 complete file identities.

## Public path and retained private helper

All 34,939 original text bytes decode into 5,510 instructions. Seventeen
function spans, 90 direct call sites and their branch boundaries are checked.
The machine graph agrees with all 89 source call sites plus the public ABI
wrapper. Each call equation includes the caller's stack debt, the eight-byte
return address and the child's bound. Ordinary returns must restore the frame;
the 33 UD2 instructions are terminal analysis boundaries.

The public wrapper reaches **16 functions, 5,216 instructions and 83 calls**.
`mm_policy_payload_format_validate` at text offset 6,019 is retained for
separate reuse but is not called by the public payload builder. It occupies
1,855 bytes and 294 instructions. Only after proving that separation does the
checker analyze it as another root, obtaining a **6,712-byte** local bound.
Its seven calls and instructions earn no public execution credit.

The independent reviewer reads the checker and full raw report without
importing either analyzer or invoking objdump. It rechecks all 90 retained
file identities, compares every decoded instruction byte with the original
object, reconstructs direct branch/call targets from their encoded bytes, and
recomputes all 17 frame equations and all 90 call equations. The review has
no unresolved finding.

## Evidence and reproduction

The [complete evidence directory](../validation/mm-policy-payload-8180-20261216/stack/)
contains the original report, all 5,510 decoded instruction records, complete
objdump stdout/stderr streams, independent review and delivery manifest.
The [separate CI readback](../validation/mm-policy-payload-8180-20261216/compile-ci/)
binds run 49914605125 at source `522a4f3f` to an identical original object.
The stack checker itself consumes the local original compilation receipt and
does not claim to authenticate the CI service.

```sh
python3 -I -S -B tools/check_mm_policy_payload_stack.py \
  --compile-report /absolute/path/to/original/compile/report.json \
  --output /tmp/mm-policy-payload-stack-fresh
```

Supply the complete fixed compile inputs and artifacts at the receipt's
original paths. Existing output directories are refused. The checker executes
verified Python analysis and two read-only objdump commands; it performs no
compiler invocation, linker invocation, object load, subject entry, guest run
or privileged operation.

The bound is conditional on the documented entry/borrow contract and ordinary
control flow. The recorded objdump operand rendering and selected original
Analyzer remain trusted. Source-to-machine value equivalence, universal memory
safety, termination, fault-handler stack, real outer caller composition and
runtime activation remain separate obligations. Full Linux acceptance remains
HOLD.

# Complete 21-object static stack evidence

This capsule contains the unchanged actual STATIC_LINKED build, both independently computed candidate reports, the initial checker FAIL, all 17 data-only control inputs and outputs, complete decoder output, the exact checker/Analyzer/policy source, and provenance.

The source and numerical result are described in docs/exec-path-reserve-stack-proof-v1.md. The complete 29-export table and both caller chains are in the original reports. No old graph bound is substituted. No generated ELF is executed or loaded.

## Restore every original byte and file mode

    python3 -I -S -B restore.py --output /absolute/fresh/restored

The restorer validates the complete compressed index, every split archive part, the assembled archive, every regular-file member, and a complete byte/mode readback. It refuses existing destinations and special or escaping members. It only restores inert files.

The restore receipt does not repeat numerical analysis. For a fresh numerical replay:

    python3 -I -S -B /absolute/fresh/restored/source/tools/check_disk_init_exec_path_reserve_stack_v1.py \
      --evidence-root /absolute/fresh/restored/build \
      --output /absolute/another-fresh/stack-262144 \
      --candidate-bytes 262144

Use a separate fresh output for candidate 65536. This needs Python with standard-library modules and an installed objdump. It needs no original compiler execution, generated library load, original host absolute paths, or guest.

## Actual archived outcomes

- 42 source compiles, 45 complete recorded process results, 21 linked objects, 28 external rel32 bindings, and 29 public exports.
- Maximum invocation: 34,384 bytes. Unchanged 3x plus 4,096 policy: 107,248 bytes.
- Candidate 65,536: MARGIN_INSUFFICIENT, exit 1. Candidate 262,144: STATIC_STACK_PASS, exit 0.
- Explicit abort caller: 20,160 raw bytes and 64,576 required bytes.
- All-export union: 386 functions, 104,142 native instructions, 2,253 direct call sites; no unreachable native instructions.
- 104,165 total decoded instructions include 23 exact inter-object NOPs.
- 17 actual controls PASS; all mutated ELF files remain data.
- Initial FAIL remains preserved: the checker mistakenly expected ordinary helper compile timeout 120 instead of the actual fixed 60. Only the reader predicate changed.
- UD2 path debt is included through the trap instruction. Exception delivery, fault handlers, IRQ/NMI nesting, surrounding syscall frames, terminal publication and runtime adoption remain outside this proof.

The 65,536-byte diagnostic is not a kernel budget change. The independent fault stack is 16,384 bytes and is not qualified by these results. runtime_qualified and default_runtime_adopted remain false.

# Original disk-init assembly preflight

This helper is designed to reject a startup-assembly / runtime-builder mismatch before the expensive HIA provider build. It is a separate, optional command. This change adds no workflow step and changes no runtime builder, assertion, source provider, compiler lock, budget, or guest test.

**Qualification status:** authored and statically reviewed only. This helper has not been executed in this change. Its own first observed result must retain its exact checkout and command output; the independently observed assembler-only result and the earlier runtime failures are separate evidence.

## Concrete failure addressed

The integrated runtime98 source at fb4866b9908efda028475d910b6f4486c7a87e05 retained the older startup assembly while using the runtime98 builder. The full runtime build reached the exact undefined-symbol equality assertion only after building native providers. Both Actions jobs failed at that assertion:

- [Full runtime job 151940431085](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49370137571/job/151940431085).
- [Independent IST1 job 151940431917](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49370137596/job/151940431917).

The original logs do not print the undefined-symbol list. The separate source comparison records the two differing arch inputs. Neither that static comparison nor a preflight PASS is a completed native image, stack proof, or guest result. The original runtime builder continues to repeat its full assertions after its own assembly build.

## Intended command and required checkout

From a real Git checkout with this helper and its document committed:

~~~sh
python3 -B tools/preflight_disk_init_assembly.py \
  --output build/disk-init-assembly-preflight
~~~

Use a fresh output directory. The helper refuses an existing directory and does not overwrite an earlier receipt. It imports the current runtime builder for its actual source_paths(), CALLS mapping, BOOT and LINKER paths, and original check_assembly_disassembly() policy. It never calls builder.build(), native.build(), or native.link_native().

Materialize **every file returned by the current builder.source_paths()**, including any historical validation files in that closure. A sparse checkout containing only arch, src, tests, tools and compatibility can be insufficient. Missing files are reported as source-materialization failures before assembly; the helper does not invent replacements, skip declared inputs, fetch another revision, or mistake a local sparse omission for a missing file in Git.

The input snapshot contains the exact declared runtime closure plus this helper and document. Every input must be a regular file in the current HEAD tree; its complete working-tree bytes must reproduce that Git blob. The helper records HEAD, tree, full tracked-file inventory and porcelain status. It requires exact input bytes and an unchanged HEAD, rather than claiming the entire unrelated working tree is clean.

## Checks and original flags

The single subject-related producer command uses the original runtime builder flags:

~~~text
cc -m64 -c -nostdlib -fno-pie <original BOOT> -o <fresh output>/runtime.o
~~~

The current CI's compiler driver, its reported cc1 and assembler programs, nm, objdump, Git and Python are identified by complete-file hashes. The GCC-style program queries only identify producer tools. No compiled output is loaded or executed.

The helper then:

1. Retains complete objdump -dr and nm -u stdout and stderr.
2. Computes the required set from the current CALLS values plus native_syscall_capture, native_disk_init_irq_user, native_disk_init_timer_irq, __kernel_start and __kernel_end.
3. Records both complete sets, their exact missing/extra differences and every target's relocation count before enforcing equality.
4. Calls the unchanged current check_assembly_disassembly(disassembly, observer) policy, including its exact file-header binding.
5. Requires exactly one original R_X86_64_PLT32 relocation for every CALLS target, using the same regular expression as the runtime builder.
6. Retains the builder's startup-source exclusions and frame-adapter exclusions.
7. Rereads all declared source bytes and snapshots, tools, the complete relocatable object, all command output bytes and the original Git revision.

The helper does not guess missing HIA symbols, synthesize provider objects, rename an old assembly site, remove a control, or replace the runtime builder's later assertion. The LINKER file is bound as an input only. Section placement, relocations resolved by a real link, native graph identity, loaded text and physical layout remain unproved here.

## Retained artifacts and result scope

The output includes report.json, commands.json, the complete runtime.o, raw stdout/stderr for every producer and Git command, source snapshots, exception text on failure, and artifact-manifest.json. The manifest includes nested historical report.json snapshots; only the two top-level report/manifest files are excluded from their own recursive inventory. The report records the manifest identity.

A successful receipt uses schema heptakernel.disk-init-assembly-preflight.v1 and status PASS for this limited assembly check. It separately records:

- One completed assembly compilation.
- Zero HIA provider builds, native calls, subject executions, privileged executions and guest executions.
- full_link_performed=false.
- runtime_qualified=false.
- full_linux_acceptance=HOLD.

The complete runtime build and every existing stack, binding, ordinary-host, guest, PIO and final-receipt gate still run independently wherever their workflow is authorized. An assembly preflight PASS cannot replace any of those results.

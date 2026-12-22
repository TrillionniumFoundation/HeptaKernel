# Current103 syscall policy namespace validation

The explicit current103 syscall stack checker formerly aliased the original checker `load_policy` function. Its global `POLICY` still belonged to the original module, so an unchanged original rejection control that replaced the current checker policy path would silently validate the original file. The new regression test reproduces this exact old-alias behavior.

The derived current103 checker now executes the complete original validator code with a private copy of its globals and the current checker policy path. It does not alter the original function, its globals, the frozen policy file, or any of its margin and architecture checks. The author still verifies a complete reversible derivation from the pinned predecessor source. Original observer assembly and linker bytes remain unchanged.

The image/source suite passed 26 tests and the transport/source suite passed 18 tests. The three new tests compare the unchanged baseline, show the actual proof uses the current loader, redirect the policy to an identifiable temporary file, run the unchanged original four policy-refusal control bodies in a private namespace, and reproduce the prior defect. Complete original module dictionaries and the policy bytes are compared after each new test.

The raw outputs and source identities in `report.json` are the original primary run. The image tests include real binutils ELF fixtures but this batch performs no kernel HIA compilation, no native kernel calls, and no QEMU boot. It does not qualify a linked current103 image or the complete syscall/fault control cohorts. Full Linux acceptance remains HOLD. The source run uses the recorded independent frozen tree; concurrently published bootstrap/ext2 changes are outside its runtime scope.

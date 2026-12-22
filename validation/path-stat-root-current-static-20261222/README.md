# Root-stat current 103-object candidate: source and static fixture checks

This batch qualifies the new image and transport **source** and their real ELF
fixtures. It does not contain a completed 103-object kernel image, HIA execution,
or a QEMU boot.

- 23 image fixture tests and 18 transport fixture/admission tests passed in the
  recorded durable jobs with exit 0. Raw stdout, stderr and terminal job state are
  retained separately.
- The observer, linker and stack source are exact, invertible derivations of
  their fixed ancestors. The transport preserves the original 29 binding checks,
  25 observer calls, four stack checks, threefold margin and 4096-byte reserve.
- Original 101 object gates remain mandatory. The proposed image adds the
  separately qualified ordinary root-stat and owned-frame objects, using
  dedicated nonallocated metadata sections.
- Source receipts include repository-local Python import dependencies and the
  explicitly referenced source inputs. Test fixtures emit INT3/RET machine code;
  these tests are not native HIA calls or Linux runtime qualification.
- No default runtime selection, compiler import permission, or Linux acceptance
  gate is changed by this publication.

The native successor compilation is documented in the separate component
evidence. A complete image, independent transport verification and new PC/Q35
campaigns are required before runtime claims.

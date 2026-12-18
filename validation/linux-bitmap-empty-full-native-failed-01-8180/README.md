# Empty/full first native campaign: preserved GCC failure

The unique frozen request 782dbe6813e9078ea15a2a64c81616d2d8da0f23 ran in session 78611 and ended with exit status 1. The original observer report remains FAIL.

Both original 58c HIA invocations succeeded with byte-identical 2,712-byte objects. Canonical ELF/metadata checks, the 6-export/2-import/2-CALL typed graph, and all 29 metadata rejection controls completed. The qualified provider was reused without compilation.

GCC14 failed before producing the native program because the harness unconditionally defined __attribute_const__ after glibc had already defined it. The unchanged -Werror option rejected that redefinition. No native program ran, and physical linked-text validation was not reached.

The full 98-member, 4,733,933-byte original file set is retained in the hash-bound gzip/base64 archive. The complete report, GCC error, object, observer streams, and all 105 session transport responses are retained. The subreaper confirmed all owned descendants were gone and both observer streams were complete, with no cleanup signals or reap events.

The proposed repair guards only this test-local macro using #ifndef. The unchanged successful object and provider can feed a downstream-only GCC/native recovery. That recovery has not run; this package grants no native, kernel, guest, or full-Linux qualification. ROOT alone publishes refs.

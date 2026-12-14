# Import-start compact calling-frame candidate

This source candidate is unqualified. The current admitted mainline is the separately recorded 86-object runtime; this branch is not a released kernel or a successful import-start runtime.

The original import-start component failed its unchanged stack policy with a measured 21,296-byte path including one boot CALL return. The first source split reduced that measurement to 21,024 bytes; the required threefold capacity plus 4,096-byte reserve remains 67,168 bytes, above the fixed 65,536-byte boot reservation. The exact first-split evidence is [run 49211489270](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49211489270), import-start job 151392006425, artifact 16716968434.

This candidate moves all root-length checks and phase/counter publication into a boolean admission helper. The public caller now has twelve distinct SSA values. It still creates the exact [74128,83152) mutable provider subview, calls the original ext2 import once, ends the loan, and returns the complete provider status. The admission helper finishes before the large provider call. Every malformed root shape returns -22 before root payload access or publication.

The candidate names the separate, unreleased `hepta.hia.program.compact.v1` profile. That profile must enforce at most four private parameters, four block-edge arguments and four call arguments, with at most one scalar private result. Its proposed frame layout uses 64 bytes of argument staging plus 16 bytes of result storage. The public export has one 16-byte result slot. These bounds must be enforced by the native compiler and validated with actual emitted frames, native call transport, source refusals and arithmetic control programs before release.

The locked original ext2 source, original provider compiler, provider object bytes, ordinary 24-object prelink gate, startup extent, fixed 64 KiB stack and threefold-plus-4-KiB policy remain unchanged. Source arithmetic suggests the caller can fit, but this document makes no successful native-frame, host-execution, full-image, or guest claim. The previous failed measurement cannot qualify the new source.

Required next evidence: independent compact compiler self-rebuild and qualification; exact frozen candidate lock and released readback; original/controlled import host campaigns; complete runtime image binding and recomputed 64 KiB proof; preserved guest regression. Full Linux acceptance remains HOLD.

# Bitreverse source and finite-validation packet

This packet freezes the new scalar HIA bitreverse component at source status only. The exact implementation is src/linux_bitrev.hepta.in (8a0fc3ca2e3424d8fa436c41dce4eac5625d166e). All three exports are (u32)->u32, effects(trap)=8, contract1. The 8/16 entries explicitly narrow their inputs and zero-extend results.

The complete Linux originals at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, ten exact reference fragments, independent position oracle, full C fixture, proof and ABI are retained. Generic32 is preserved as source data but excluded from the C executable reference; the exact original unsigned constant32 macro provides that reference.

Authored controller arithmetic actually passed 395376 finite inputs, 99 linear basis cases, the original 256 table entries and four wrong-equation controls. This is not HIA or C execution. Future native counts are 790752 HIA calls, including involution, and 1054850 original-reference evaluations. No actual native result is in this packet.

The unchanged original qualified compiler may be invoked twice only after ROOT review and a fresh whole physical/input preflight. The fixed method has four literal/line differences from the original CRC32 double-compile observer, with complete forward and inverse contexts. It adds no unimplemented nested-process or total-wall guarantee. Its request is not a launch receipt.

Local materialization: /tmp/heptakernel-bitreverse-8180-01. A separate ordinary Python data readback confirmed all 23 materialized paths (22 source packet inputs plus the exact method alias) and 812449 bytes. compile-01 was absent. This check does not substitute for the required subsequent 49-file qualification/tool/whole-root budget preflight.

One optional JavaScript diagnostic print failed after three source objects were already composed; its exact source-only observation is retained. It did not alter files or start a subject. No candidate failure or execution success is inferred from that authoring error.

All packet materials are full text. Git source identities and complete readbacks are recorded in the delivery manifest. ROOT alone publishes refs. No HIA compiler, GCC, native image, guest or blocked workflow was executed for this component.

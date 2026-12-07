# Lossless original-evidence capsules

The pending-publication storage limit led to content deduplication against
immutable archives. Every original campaign tar byte, including headers,
padding, extended metadata, logs, generated inputs, prepared/install trees,
and host build outputs, is recoverable. The verifier recomposes the tar stream,
checks its SHA-256 and member inventory, recompresses with the recorded preset,
and checks the exact original `.tar.xz` SHA-256 and size. This is a storage
proof, separate from the header-export qualification.

The complete x86 baseline remains `../x86/original-evidence.tar.xz` at checkpoint
`4fe601d0257cd47a7921fd461d834ee48f04d78e`, SHA-256
`006c919adf714e007917f52d252909f75ea06302746acc0043671c15c5263eac`.
Additional immutable bases and capsules in this directory are:

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| input-and-host-tests.tar.xz | 2,642,760 | e5f40b1b04f017d21b4c4892bfd06cc2dbec5e647fdaf9a251a585084de86d74 |
| source-symlink-update.tar.xz | 234,712 | ebd88217771979b85b5900813c81a27ab12cf1256ad01550b18058f1485dd98b |
| arm64-capsule.tar.xz | 11,660 | 0271bcc6d0c9ff700b316bd58531b7b5195f703014faa2c76cbfe461bf4a9e26 |
| arm64-symlink-inputs-capsule.tar.xz | 827,864 | bed15f7bd2e24f9f322fb3aa3f2709eb7c0b4470b2266821f33d13cf7e817421 |
| riscv-capsule.tar.xz | 800,836 | 31eab982893cc2881bc528a77ca63a6365c99431d7b355daae750236b229b88b |
| arm-capsule.tar.xz | 794,252 | 0b4f9148a0e85e29b2c1990aa76c9ec3a04253e9b1288e6b50692eed0f5fe9a8 |

From the repository root, reconstruct the exact successful arm64 original:

```sh
python3 -I -B tools/linux_headers_capsule.py restore \
  --capsule validation/linux-uapi-exports-20261207/capsule-storage/arm64-symlink-inputs-capsule.tar.xz \
  --base x86=validation/linux-uapi-exports-20261207/x86/original-evidence.tar.xz \
  --base inputs=validation/linux-uapi-exports-20261207/capsule-storage/input-and-host-tests.tar.xz \
  --base source_update=validation/linux-uapi-exports-20261207/capsule-storage/source-symlink-update.tar.xz \
  --base arm64=validation/linux-uapi-exports-20261207/capsule-storage/arm64-capsule.tar.xz \
  --output /tmp/arm64-symlink-inputs-original.tar.xz
```

Expected original: 2,042,012 bytes, SHA-256
`ed769015080330d955641e316b919af6574976e5a41af9a8e877f92f036d5ab1`.
Use operation `verify` without `--output` for readback without writing the
reconstructed archive. The first failed arm64 capsule needs only `x86` and
`inputs`; it restores 2,583,472 bytes with SHA-256
`9f3444df3add23468c3044b3ee13c7a5c1bb7b863ec4f119b0e27886db4bde05`.

The input base includes the complete original all-architecture source snapshot
as `source-all/source-inputs.tar.xz` (2,350,080 bytes, SHA-256
`16af09559db6b5928f81796063d1a1eedca4cb2959ebdd860d2c5041bd167cba`).
The standalone source-all metadata retains that original local member name;
this nested snapshot is intentionally stored once. The update archive adds
both literal Git blobs under `source-all-v2/new-blobs/`, exact commands, raw
14-test output, and the full corrected manifest. Follow
`../source-all-v2/source-reconstruction.json` to reconstruct that source slice.
The initial base also contains recovery logs and the initial 10 exporter plus
10 capsule tests. All baseline identity checks reject missing or changed data.

The successful capsule was generated and verified in the same execution as
the qualification and original tar archive. A concurrent disk-space guard
blocked the first durable copy; the already verified capsule was copied and
reconstructed again immediately after space was released. No qualification
was rerun. The retained receipt describes this storage recovery explicitly.
Publishing these originals adds no claim about ABI layouts or kernel behavior.

The riscv member has its own [restoration command and qualification bounds](../riscv/README.md). Later runs reserve real filesystem blocks for both capsule and receipt before qualification starts, then write into those blocks without first truncating the reservation.

[arm restoration command and qualification bounds](../arm/README.md).

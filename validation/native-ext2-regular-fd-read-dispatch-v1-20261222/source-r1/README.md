# Typed read/pread dispatcher: complete source checkpoint

This capsule preserves the root-owned, ordinary source checkpoint for
`ext2_regular_fd_read_dispatch_v1`. Packaging performs only file I/O and
integrity checks. It adds no source-test, HIA compiler, decoder, ABI-gate,
native subject, privileged operation or guest execution credit.

## Frozen source and original jobs

The complete source tree contains 363 regular files: the 353-file standalone
reader source tree, three new dispatcher author/HIA/ABI files, and seven
installed files (four independent model/test files, two exact published
ancestor adapters, and the new component documentation). The original
preparation preserved all 353 ancestors; the installation preserved all
356 pre-installation files. All 363 source bytes and modes are included.

The four original desktop jobs are preserved with every durable file,
including exact request and stdin bytes, runner, terminal record, stdout
and stderr:

| Stage | Original job | Original result |
| --- | --- | --- |
| Source preparation | 1a2a0e061d8-d253-eccb | exit 0 |
| Models, documentation and ancestor installation | 1a2a0ee7f63-d253-ef1f | exit 0 |
| Root actual-IR source audit | 1a2a0ef3dfd-d253-ef33 | exit 0 |
| Code publication staging | 1a2a0f11ffd-d253-ef7c | exit 0 |

The complete preparation-r1, independent-model-installation-r1,
source-audit-r1 and code-publication-r1 directories are retained. The
installation report is 263,772 bytes, SHA256
`2c8e1fcd3e6a58b201161f7b0f6bcdab51b0ca0946f2d1b988dac17720eec21f`.
The actual-IR audit report is 113,744 bytes, SHA256
`3123d6390a94ce1a27106238c4ed3bb35a9837df1081756a667dbb20ad2d9baf`.

## What the saved source audit actually established

The root audit ran the seven actual-IR source tests. Its complete streams
contain 2,705 stdout bytes and 1,145 stderr bytes, with successful exit and
no cancellation or timeout. It observed 57 existing project files, preserved
all 57 byte/mode-identical input snapshots, and checked the complete
363-file inventory without treating inventory reads as test coverage.

Across the 1,669 supplied-buffer vectors, the test interpreted 1,333 new
dispatcher IR entries and 678 nested published standalone read-entry IR
calls. The other 336 entry operations and retained private helper seams are
explicit Python models. This is not compiled-machine-code execution.
The selector has 905 actual-IR input vectors. The audit also retains 27
guard/error-order vectors, five lifecycle-priority vectors and the five
deliberately wrong IR controls. Complete inverse recovery covers all 126
unchanged full functions and the original 128-function parent module.

The final candidate remains within the original 128-function, 1,536-block
and 8,192 conservative-IR-line limits: 128 functions, 596 blocks and 3,867
such lines. There is no inherited complete-stack or compiled graph credit.

The source audit reports absent bytecode-import attempts separately from
the 57 existing reads. Standard-library ctypes was loaded before its audit
boundary; subsequent native-loader/symbol calls, process creation and source
writes were denied. The original reports and absolute paths are unchanged.

The separate independent model capsule at models-r1 contains its own
14-test run, 58-file read closure and 362-file tree. Those counts must not
be merged with this root audit's seven tests, 57 reads and 363 files.
Both runs are source/model evidence, and packaging reruns neither.

## Published identities

The eight current source/documentation identities are bound by the original
root checkpoint, retained verbatim at publication/root-source-checkpoint.json.
Its Git blob is `6a7060d3810b89fcd329bbe0e932b0f8566da87e`; this identifier
is a blob, not a commit.

The completed source and models were published at commit
`4a259c859a8b46ceecc690462bbfde3530dc8d66`. The capsule retains the exact
Git fetch response for the checkpoint and compares all eight source bytes,
SHA256, Git object identity and mode against it. The old source dependencies
are the seek checkpoint `1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502` and
standalone read checkpoint `5e18e34401a9d7c10fb0eb205372b3b6a7161f8a`.

## Archive integrity and restoration

raw-evidence.tar.xz contains only safe relative-path directories and regular
files. archive-index.json lists every member with bytes, SHA256, Git blob
identity and original file mode. readback.json records complete ordered
member comparison and rereading every original input after packaging.
Directory and file modes are preserved; deterministic tar metadata uses
uid/gid and timestamps zero. All original source, task and job files remain
unchanged.

The original source-audit command is recoverable from its durable
request.json and source-audit-r1/driver.py. A separately restored tree has
new paths and is not the already recorded run. Captured scripts are data in
this archive; the packer never imports or executes project modules.
pack-command-records.json separately records the packing job itself.

This checkpoint concerns ordinary supplied buffers and immutable ext2
images. It does not establish user pointer access, physical adoption,
default-runtime syscall adoption, device lifetime or full Linux acceptance.
The changed linked graph, its all-export stack and actual native calls
require separate qualification.

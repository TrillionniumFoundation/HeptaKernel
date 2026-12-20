# Runtime102 source and component qualification

The immutable runtime candidate is commit
`7fd17ef56f7e360b5794ea0bb120ba006576d313`, tree
`6d4914a7f87df773f8a15fcf856b64c4eed92437`.

`complete-local-evidence.tar.xz` preserves the complete independent local layout
and metadata runs, the producer restoration receipt, and the exact new source
files. `members.json` records every member's bytes, SHA-256, and mode. The
archive was read back and compared with that complete manifest.

The layout campaign assembled and linked real ELF64 and ELF32 files with
explicitly unexecuted stand-ins. It verified 31 call sites, 25 inherited
boundaries, and 31 rejection controls. The metadata campaign separately used
two fresh compilations of the real HIA caller and the original released timer
provider, verified the complete native text and metadata, and rejected all 51
controls. Its unchanged component stack analysis measured 5,576 bytes and
required 20,848 of the existing 65,536-byte capacity.

Producer restoration checked all 1,554 original archive members, restored 776
release files, and passed the original validator. Four additional controls
refused mismatched archive/manifest contents, an existing output directory, and
optimized Python. The restoration tool and its documentation are included in
the evidence as explicitly identified additions to the candidate commit.

There were zero kernel entry calls, privileged terminal executions, and guest
executions in these local checks. Fresh full runtime102 compilation, image
construction, four whole-runtime stack analyses, and guest qualification
remain separate requirements. Full Linux acceptance remains HOLD.

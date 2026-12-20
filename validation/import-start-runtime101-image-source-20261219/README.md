# Import-start full-image source checkpoint

This checkpoint publishes the explicit 101-object / 33-assembly-call image
builder, its derived assembly, and their source-only reviews. It is not a
completed native-image or guest qualification.

The dependency tree is `bcbf8174845fdd4f86da7aee82bd74122e886c22`, formed from
transport `9de1f38f1ccb3ffca0f2fe01994fc3abcf76f9fe` and metadata observer
`84c9ab80421ddc1a7cab0472f02158256f4c1452`. The three new candidate sources
are recorded alongside 546 byte-exact dependency sources in
`git-source-review.json.gz`. All 481 native-build inputs match the frozen
`0dd3fbc2d05a983ae868e91373863bc2bb5ec49a` tree. This equality establishes
source identity only: that native attempt failed while reading the retained
provider report and needs a separately recorded correction and new run.

## Actual checks in this checkpoint

- The current builder source is 47,970 bytes, SHA-256
  `6a92083efd652d100a456e857d71aa6c9ab04a91ba968447ddb6b03fe741f835`.
- Its fixed proof-input closure has 332 files and remains unchanged after
  loading the additional metadata observer. The complete build-input set has
  549 files; every file was read and compared with its recorded identity.
- The saved-image verifier preserves 160 of the original 164 assertion nodes.
  Four assertions change only the explicit profile schema, object inventory,
  physical comparison, and replaced import handoff; the new verifier has 170
  assertion nodes. The original call-binding function is AST-identical.
- Independent source review checks retained native-report verification,
  same-build 100-object comparison images, both ELF encodings, all four
  original stack provers, artifact rereads, and the 619/107-byte authorities.
- The metadata source review recovers the original 50-control function and
  checks the six additional controls. It has not executed those 56 controls
  on a complete 101-object image. The source checks here used Python 3.12;
  cross-version AST representation work is tracked separately.

## Earlier assembly preflight, preserved with its exact sources

`assembly-preflight-r1.tar.xz` contains all seven original preflight files
and the two exact preview Python sources. Every archive member was read back
and matched. The preview builder is 47,707 bytes, SHA-256
`188b28107b2743c04e3915c9ffb9e13a2f103972f677383dbc4aea9dd300f9d6`.
The preview transport source has SHA-256
`7c27dd9c84b729d569a0cbd87c7540b5315c55d756e950e3647863a943dc0c2c`.
The builder preview was recovered by reversing only the recorded proof-closure
change and verifying its original byte length and hash.

That preflight actually assembled both boot sources, preserved all 133 storage
symbols, checked the derived 33-call handoff, and rejected four incompatible
CLI combinations. These are two assembler invocations and four CLI refusal
checks. They are not HIA compilation, native subject execution, final image
linking, stack qualification, or guest execution. The preview result is not
reassigned to the newer source identities.

The candidate requires complete old/new ELF64 and ELF32 comparisons, unchanged
data/BSS and four stack addresses, bound actual readonly addresses, unchanged
original runtime proofs, actual metadata/transport checks, and guest runs.
All execution counters in the source reviews remain zero. Full Linux acceptance
remains HOLD.

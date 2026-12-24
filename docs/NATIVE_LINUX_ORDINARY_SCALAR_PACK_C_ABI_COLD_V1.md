# Direct C ABI repeatable cold consumer

The first full cross-directory integrated check identified an actual
reproducibility defect: generated dispatch assertion diagnostic strings
contained the absolute output-directory path. Arithmetic correctness,
typed signatures and dynamic relocations already passed. The first and
different-output executable identities and failed integration receipt
are retained; no old result is relabeled.

The standalone C ABI runner now sets only deterministic compiler diagnostic
file-prefix mappings for the repository and generated dispatch directory.
This does not change signatures, calls, guard behavior, arithmetic or
negative tests. The actual complete runner was executed twice in distinct
fresh output directories against two earlier independently clean-rebuilt
ordinary proofs. All four forward/reverse C executables are byte-identical
(45,024 bytes, SHA-256
05b398c6715a861c61055de8b1dcda1c9ba69fe90e4943296115d5dccf5f079f),
all 124 direct jump slots remain, 4,991 rows pass per positive arm under
the real protected host stack, and both negative controls retain their
observed failure counts. The consumer has no original local repository
or generated output absolute path. This is same-host/tool reproducibility,
not independent hosted acceptance or a kernel caller gate.

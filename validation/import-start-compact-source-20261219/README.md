# Compact import-start source checkpoint

This checkpoint integrates the original import-start source from
`5ef5eadcb69b38609e2066ecf2e33da772d1dc32` with the restored released compact
source closure at `64d447e91c3f1e4356f74590d6307171a1267203`.

The new source and native builder preserve both original providers and the
original three-export, 65,536-byte stack gate. All 186 native source inputs
were recorded, the exact 53-file released compact source map matched, and the
source transformation was checked against the original fixture. This is a
source checkpoint: it records **zero native compiles, subject entries and
guest executions**. Fresh producer reproduction, consumer native/host gates,
production image binding and guest qualification remain pending.

The source, ABI, builder, exact original fixture and deterministic authoring
tool are in the normal repository paths. `source-preflight.json` records their
identities and complete input map; `derivation.json` records inverse block
transformations. The original failed disjoint build and its full three-export
stack analysis are copied without rewriting their results. The additional
profile lower-bound calculation explains why a smaller source alone cannot
fit the unchanged importer under the original disjoint frame layout.

`original-native-builder.py.txt` preserves the exact frozen r3 builder bytes;
`native-builder-compact.diff` shows the compact adaptation. Neither historical
failure nor the released compiler's earlier qualification is counted as a
successful execution of this successor. The source's predicted 65,440-byte
bound must still be measured from the actual linked graph.

Replay the checkpoint from this repository:

```sh
python3 -I -S -B validation/import-start-compact-source-20261219/verify_source.py
```

The replay binds every saved source identity and the released compiler source
map. It does not compile or execute HIA, instantiate a VM, or grant whole-Linux
acceptance. The manifest covers every evidence file except itself.

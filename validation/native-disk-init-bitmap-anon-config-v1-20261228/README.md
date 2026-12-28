# Native HIA anonymous configuration evidence

The [component description](../../docs/native-disk-init-bitmap-anon-config-v1.md)
explains the admitted state, error order, complete write boundary and scope.

| Result | Observation |
| --- | --- |
| Production calls | 990 |
| Accepted initializations | 10 |
| Repeated configured-state refusals | 8 |
| Compiled incorrect implementations detected | 7 |
| Subject compiler invocations | 16 |
| Prelink admissions | 8 |
| Complete before/after bytes replayed | 153,647,776 |
| Guest boots in this component batch | 0 |

`bitmap-anon-config-native-v1-evidence.tar.xz` preserves all 190 original
members. `manifest.json` binds every member to its exact size and SHA-256.
The archive is 484,176 bytes with SHA-256
`92f7f5d8c1a69c1594a6f638684b44ff1423c6ca4db1f78b8a387cd1a7e003d3`.

The original native report has SHA-256
`f80ce54e5626b544094aa5b7a17b6aa4958f7ce4e52fc9420d445b8328421a70`.
The original replay and the independent root replay are retained separately.
`root-review.json` records the additional archive, source and artifact checks;
none of those readbacks adds execution credit.

The actual state pointer binding, privileged execution, CPL3 entry and default
runtime adoption remain separate integration obligations. The complete Linux
rewrite remains unfinished.

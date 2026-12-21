# Owned-getcwd report type preflight repair

The structural selector rejected real native-build reports before provider
verification because its generic integer guard treated every `_count` suffix
as a numeric count. The original producers also use that suffix in boolean
admission statements, including `selected_by_object_count` and
`caller_capacity_never_used_as_transfer_count`.

The repair recognizes exactly 36 complete JSON paths under three original
report schemas. Each recognized statement must be the boolean `true` as
required by its unchanged producer. Integers, `false`, strings, null, wrong
schemas and relocated lookalike fields remain rejected. Every other numeric
count continues to reject booleans, and the complete original source,
compiler, object, provider and provenance verifiers remain in place.

| Actual input | Boolean declaration paths |
| --- | ---: |
| Retained 64-object VM native report | 25 |
| Ordinary usercopy provider report | 8 |
| Owned-getcwd candidate native report | 3 |
| Privileged transfer report | 0 |
| Retained VM-frame report | 0 |

`report.json` records a complete type preflight over those five real reports,
their exact byte identities and the final two source identities. The same
remote run completed all 67 selector regression tests. `regression.stderr`
contains the complete unittest output; an independent local execution also
passed 67 tests. The source change adds six tests to the preceding 61-test
selector suite, including all 36 allowed locations with eight invalid values
per location and explicit wrong-schema and wrong-position controls.

Reproduce the regression from the repository root:

```sh
python3 -I -S -B tests/test_disk_init_getcwd_owned_selection.py
```

The preflight itself executes no native HIA or guest and does not qualify a
mixed native link or promote the default runtime. Its receipt explicitly
records `type_preflight_only=true` and `native_qualification_claimed=false`.
The raw native-build reports and their objects retain their own identities;
this small repair receipt does not stand in for their complete build evidence.

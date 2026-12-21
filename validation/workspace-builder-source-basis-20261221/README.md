# Workspace source-basis CI closure — 2026-12-21

The final isolated candidate completed the original RAM and mapping workflow
source/build/behavior/replay checks. These are real ai395 executions at private
local commit fd5acce4d94b05ddc4d8eecf8b2bc0703dfdc815. They are not a claim that
GitHub Actions ran this private commit.

| Final R3 campaign | RAM | Mapping |
| --- | ---: | ---: |
| Actual normal native subject returns | 5,209 | 7,940 |
| Fresh subject-object compilations | 10 | 28 |
| Original native gate invocations | 3 | 6 |
| Objects in final component graph | 3 | 6 |
| Complete exported entries | 4 | 11 |
| Whole graph required stack bytes | 35,152 | 65,200 |
| Existing fixed stack capacity | 65,536 | 65,536 |

Each campaign freshly reproduced all five unchanged compiler producers before
the component build. The subject counts exclude producer qualification and gate
implementation work. Preparation preceded compilation. Complete actual
allocations, reuse/lifetime journals and full byte readbacks passed; the
separate original saved-data replay added zero subject calls. Both complete
original compile workflows have byte-identical run steps inside their behavior
workflows, and those steps were executed. Operator-host packages and the two
exact upstream Git checkouts were provisioned before the workflow steps;
GitHub checkout/upload actions and package installation were not simulated.

The two active builder changes separate old derivation bytes from current
executable builders. Both old Python files remain exact data fixtures and are
never executed. Current complete builder identities remain pinned, the
original 526-byte adaptation function is equal in all four versions, and
29 original RAM function bodies are unchanged. Existing HIA, ABI, complete
native object pins, original source-workflow templates, main derivation pins
and retirement locks remain unchanged. A separate new CI workflow exercises
four positive controls and 25 source-drift refusal controls. It also passed in
a clean checkout without any upstream toolchain material.

## Evidence

- identity.json: exact source changes, scope, terminal statuses, counts and
  original object pins.
- reports-and-native-objects.tar.xz: complete original JSON bytes from both
  final build roots, all native component object/shared-library bytes, original
  command records/logs, exact extracted workflow steps, contract reports and
  separately labelled earlier attempts.
- archive-members.json.gz: exact original member paths, byte counts, SHA-256
  and Git blob identities. Every archived member was reread after compression.
- retained-journals.json.gz: complete identities of every original final
  prepared/host file, including large journals retained on ai395. Those raw
  large journals are not represented as copied into Git.
- qualified-source-inputs.json.gz: the union of all final prepared/native/host
  input identities. Current files were reread against every original report.
- run_workflow.py: the exact local driver used. Supply component name, a clean
  matching checkout with the two upstream Git commits materialized, and a fresh
  external output directory. It extracts and executes original workflow shell
  steps and requires clean HEAD before and after.

R1 failed because the manually prepared sparse checkout omitted the workflow's
Python-file pattern; neither R1 reached a native subject. R2 completed all
13,149 calls but still contained added regression steps in the old workflow
templates. R3 restored those templates exactly and repeated the complete
campaign. The R2 calls are recorded separately and are not added to final R3
qualification counts.

This closes ordinary workspace source binding, native compilation and the
existing host behavior/replay CI phases. It does not claim a physical
workspace allocation or exclusive lease, live table installation, activation,
whole-image stack/resident proof, guest execution or complete Linux support.
Full Linux acceptance remains HOLD.

# Runtime105 preparation with an already selected default

The runtime105 preparation command now accepts a canonical root Makefile that
already selects `production-kernel-v3`. This closes the next-run failure
that would otherwise follow a separately authorized change of the repository's
default. This change does not modify the repository Makefile or select a new
default by itself.

## Route behavior

The existing runtime102/v1 and runtime104/v2 paths retain their two reversible
edits: add the runtime105 include immediately after the selected ancestor
include and replace the root `all` prerequisite. Their transformation
metadata and exact source inverse are unchanged.

An already selected v3 route must have the exact canonical production include
lines, one root `all: production-kernel-v3` rule, and the original explicit
default-goal assignment. The v3 include must immediately follow either the
canonical v1 or v2 include. Removing that include and reconstructing the
corresponding ancestor goal must reproduce the submitted bytes exactly when
the existing ancestor transform is applied again.

The additional route checks refuse duplicate or altered production includes,
an extra include operand, an unsupported production version, misplaced v3
includes, ambiguous root all targets, changed all prerequisites, inline or
following all recipes, alternate recipe prefixes, direct root redefinitions
of included entry targets, and production routes hidden inside conditionals or
variable definitions. Unrelated root targets and their recipes are preserved.

This is a check of the admitted production route in the root source. The
existing full Make execution and original runtime105 verifier remain the
authority for actual default adoption.

## Full admission precedes the route decision

The already selected route takes the same preparation path through all the
existing image, report and source checks. Both the actual execution report and
its saved aggregate must have PASS status, the complete unique 24-case matrix,
the correct image and build identities, and their original qualification
flags. The four retained runtime102 through runtime105 source closures are
checked against the checkout. The aggregate must bind the exact execution
report. No early return skips these requirements.

After those checks, the already selected route produces:

```json
{
  "previous_default_target": "production-kernel-v3",
  "selected_default_target": "production-kernel-v3",
  "root_make_changes": 0,
  "complete_source_inverse": true,
  "already_selected_default": true
}
```

The top-level `root_make_changes` comes from this transformation result.
The before and after copies contain identical bytes and the patch is empty.
The Makefile is not rewritten, so its inode, modification time and change time
remain unchanged. The output still reaches `READY_FOR_ADOPTION` for the
existing workflow's actual bare-Make and original-verifier steps.

The output directory must still be fresh. An existing diagnostic directory
is refused and preserved; accepting an already selected source route does not
overwrite prior evidence. The command retains
`main_default_changed=false` and `default_runtime_installed=false`.

## Validation

The original tests and the new already-selected cases were run together:
**25 test methods passed**. This includes the full 278,548-byte repository
Makefile, canonical routes from both ancestors, malformed route controls,
all original image/source and guest-matrix admission controls in the v3 path,
empty-patch and timestamp checks, preservation of an existing output
directory, and the actual isolated CLI with paths containing spaces.

The complete final stdout, stderr, exit code and exact tested source identities
are in `validation/runtime105-default-idempotence-v1-20261231/`.
These tests use Python metadata fixtures. They execute no HIA compiler, native
kernel subject or guest, and do not replace the independently running
24-case production qualification.

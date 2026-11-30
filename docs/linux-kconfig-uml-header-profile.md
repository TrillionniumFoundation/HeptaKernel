# Pinned UML x86 header profile

The existing architecture matrix uses the same directory label for
`SRCARCH` and `HEADER_ARCH`. That is a reproducible lexical comparison, not
the Linux build's UML input. For `SRCARCH=um`, a `HEADER_ARCH=um` profile
cannot resolve the required include on line 132 of `arch/um/Kconfig`.

On the pinned Linux 7.3.4 commit, GNU Make 4.4.1 evaluated the exact,
allowlisted four-statement block beginning on line 27 of
`arch/um/Makefile`. Each explicit x86-family host label (`i386`, `x86`,
`x86_64`) yields `HEADER_ARCH=x86`. The runner does not execute the full
upstream Makefile, derive the host label from uname, or run Kconfig itself.

Replaying the existing root projection with this build-derived name gives:

| UML profile | Reachable lexical files | Tracked followed edges | Reached unresolved or unfollowable directives |
| --- | ---: | ---: | ---: |
| Label-only (`HEADER_ARCH=um`) | 1,688 | 1,687 | 1 |
| Derived on x86 hosts (`HEADER_ARCH=x86`) | 1,690 | 1,689 | 0 |

The two additional file paths are `arch/x86/um/Kconfig` and
`arch/x86/Kconfig.cpu`. The original matrix and its denominator are unchanged.
The companion [receipt](../validation/linux-7.3.4-uml-profile.json) records
both arms, including the failed literal target and the real resolved blob.

## Replay without fetching the full Linux content tree

Starting with the pinned blobless local Git database as described in
[the tree verification](linux-tree-dag.md):

```sh
git -C linux.git remote add upstream https://github.com/gregkh/linux.git
git -C linux.git config remote.upstream.promisor true
git -C linux.git config remote.upstream.partialclonefilter blob:none
python3 -I tools/linux_kconfig_uml_header_profile.py --repo linux.git \
  --object-ids-only > uml-object-ids.txt
git -C linux.git -c fetch.negotiationAlgorithm=noop fetch upstream \
  --no-tags --no-write-fetch-head --recurse-submodules=no --filter=blob:none \
  --stdin < uml-object-ids.txt
python3 -I tools/linux_kconfig_uml_header_profile.py --repo linux.git
python3 -I tests/test_linux_kconfig_uml_header_profile.py
```

The offline replay attests Git SHA-1 object bodies for 1,940 distinct
objects across 1,944 selected paths: `arch/um/Makefile` and regular
`Kconfig`, `Kconfig.*`, and `Kconfig-*` files (including the actual
`arch/arm/Kconfig-nommu` referenced by the ARM tree). A tracked resolved
target outside this finite body subset must not be silently counted.
The two replay invocations produced byte-identical reports. Four
tests passed, including refusal of malformed Make and the missing x86
target-body negative control.

This is one x86-host UML profile and the repository's existing conservative
lexical projection. It does not evaluate Kconfig symbol semantics,
toolchain predicates, build conditions, non-x86 UML host support,
generated includes, or HIA implementation; acceptance stays HOLD.

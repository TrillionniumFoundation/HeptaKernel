# Resident legacy getdents: focused reference and source contracts

Status: `CLEAR_SOURCE_ONLY_UNEXECUTED`.

This package adds a focused Python reference and22 source contracts for the resident FD-owner nr78 path introduced in commit1a7dfea4209893e89a24d58c0dfc9cf6a198e7b9. The HIA implementation remains the kernel candidate; Python describes finite expected behavior and retention checks.

## Behavior covered

The reference carries the complete context and4096-byte output between calls. Aliases share one canonical open-file description. It covers full-width syscall selection, low32 descriptor/count arguments, admission order, legacy LP64 record layout, raw names, directory preflight, first-live cookies,64-slot continuation, EOF and generation limits.

A provider may move its cursor even when it returns an error or zero. The owner commits that actual position when permitted. A changed position at terminal generation returns EOVERFLOW without publishing caller output; a truly unchanged position does not require another generation. Contract revision2 adds three deleted-only EOF and terminal-generation combinations inside the existing test06.

The22 methods use literal records and full-owner comparisons. Retained cases consume the actual prior returned context/output; reset state, scratch, output, image or request header is rejected. The model deliberately handles nr78 and common/unknown-selector admission only. Other recognized syscalls and unsupported fixture geometries raise explicit model-domain exceptions.

## Source inventory

The exact outer cohort has45 source files totaling1,366,943 bytes:42 owner-core sources, the pure coordinator cases, the focused reference and the final contract. The readonly source author has39 original inputs totaling1,012,607 bytes. Four project modules are planned for the source gate. These are separate counts and are not execution results.

The complete history retains64 members totaling1,786,010 logical bytes, including the first contract, both revisions and their source reviews. Files in `validation/native-ext2-dir-fd-stat-owner-legacy-v1-20261230/reference-source-r1/` record the derivation, exact revision, inventory, plan and reviews.

## Validation state

The source and inventory reviews are complete. No candidate import, author check, model call, unittest, compiler, decoder, native target or guest was executed for this new package. The source operator is prepared separately for the original desktop. No compiled stack, user-copy fault behavior, default-runtime adoption or full Linux compatibility is claimed.

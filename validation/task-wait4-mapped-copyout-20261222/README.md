# Native wait4 mapped output

This increment adds the HIA status/rusage output stage following the original
wait4 producer, an independent oracle, seven explicit Make targets, and an
independent CI workflow. The original four provider objects are unchanged.

The frozen campaign actually compiled five complete objects twice and executed
590 copyout plus 36 original producer entries. The saved reader passed, and all
17 saved-record corruption controls were refused. A separate reviewer replayed
all 626 retained entries, checked 1,878 complete after roots and 5,971,488 bytes,
and found zero differences. Fourteen histories cover overlap, output ordering,
partial status/rusage failure, and consumed-event stale/fresh replay.

`raw-evidence.tar.xz` is the complete original 1,993-member, 124,056,516-byte
uncompressed evidence package. `independent-review-and-ci.tar.xz` adds the later
independent review, full integration sources and logs, and publication sealer.
Both archives include complete manifests. `readback.json` records a fresh full
member readback. Historical reports remain unchanged.

The qualified contract is an ordinary, externally bound single 4 KiB page.
Default syscall integration, faultable/cross-page usercopy, scheduler semantics,
and full Linux compatibility remain HOLD. This campaign ran no guest and made
no actual Linux wait4 syscall. The new GitHub workflow has static and recorded
receipt checks here; its end-to-end Actions execution is a separate result.

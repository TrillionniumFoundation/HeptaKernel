# Hosted QEMU namespace policy evidence

The original [run 53129632824](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53129632824)
at `8307339bb9a52de3a7bf9e50fc98cd7d9cf1ce97` restored the unchanged qualified
QEMU runtime and prepared its module-isolated launcher. Ubuntu refused the
first namespace observation with `bwrap: setting up uid map: Permission denied`.
No guest ran in that hosted attempt.

`hosted-8307339b-original.zip` is the unmodified GitHub artifact 18398520001:
64,388 bytes, SHA-256
`b976e5fcaf4bbb37dab38e2161aa3e6018911d31be994c0c34847932356300be`.
All 15 members, totaling 276,086 payload bytes, were read; the restoration,
preparation and refused namespace observation are checked in the readback.
The separate desktop evidence retains its 56 actual successful regression
runs and does not turn this hosted attempt into a success.

The workflow now installs `apparmor-profiles` and loads Ubuntu's original
`bwrap-userns-restrict` profile for `/usr/bin/bwrap`, including its child
capability denial. It records the packaged bytes and package versions,
requires both profiles in enforce mode, and checks that the global AppArmor
namespace restriction remains enabled and unchanged. The original runtime,
module mounts, original launcher and guest assertions remain the inputs to
the following complete hosted campaign. Its outcome must be recorded from
that campaign; preparing this workflow grants no guest execution credit.

Ubuntu's [24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/#unprivileged-user-namespace-restrictions)
describe application-specific profiles for these namespace restrictions.
No system-wide restriction is disabled by this workflow.

## Root-readable restriction values

[Run 53131965093](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53131965093)
at `91476cb6d21cf2535a5788826ebd8a478b2dce61` copied the distribution
profile but stopped before loading it because the runner exposes the
`apparmor_restrict_unprivileged_io_uring` value to root only. The original
908-byte artifact and exact failure excerpt are retained separately.
The workflow now reads the restriction values with read-only `sudo cat`
calls. It retains the complete before/after equality check and keeps the
namespace restriction at one. The extracted inline reader was executed
against all five available desktop restriction values and passed; the
hosted profile load and full guest outcome remain independently required.

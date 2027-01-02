# Runtime109 fresh CI execution budget

The fresh campaign at commit `33eb1772c7de1a311ec491fef1376dbc0664f26c`,
[run 53261832007](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53261832007),
completed its fresh runtime101-to-runtime105 chain before entering the
runtime109 composition and full qualification step.

That next step started at 09:02:27 UTC on 2027-01-02 and was terminated by
its 75-minute Actions step limit at 10:17:27 UTC. Job `164942409431`
reported the step as timed out. This is a failed campaign; its elapsed time
does not constitute full45 guest qualification.

The following archive attempt also failed: a temporary
`hia-uname107-baseline105-*` directory disappeared while the archive was
being assembled. No complete archive readback is claimed for that run.
The original failed logs remain authoritative.

The workflow now grants the composition/full45/saved-replay step 180 minutes.
The 360-minute overall job bound, the unchanged original qualifier,
the complete source checks, every original semantic gate and all required
guest cases remain in force. The runtime101-to-runtime105 step retains its
240-minute bound; the job-wide bound still limits their combined execution.
Increasing this step budget makes no assertion that the campaign has passed.

The independently restored retained109 entry in
[runtime109-retained-guest-resume-v1.md](runtime109-retained-guest-resume-v1.md)
continues to run the original full45 campaign against its already-built
images. The new source-driven120 route in
[prepared-runtime120-fresh-build-v1.md](prepared-runtime120-fresh-build-v1.md)
has its own fresh build, independent readback and guest qualification records.

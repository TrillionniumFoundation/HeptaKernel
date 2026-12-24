# Fixed remote ordinary pack reproducibility

An opt-in, fresh sparse clone of the exact publicly pushed commit
8a4b1d624da44475c6c1139461a8f76d9f40c4cb reproduces the existing ordinary
32-object pack Make entry without using the prior working tree or its index.
The lock specifies 108 actual source files and their Git blob/content
identities, two historical commit/tree anchors, 61 unique required historical
blobs, exact qualified compiler identities, and 104 binary output identities.

Run `python3 tools/ordinary_scalar_clean_remote_replay.py --help`; give new
absolute output directory and the existing independently qualified core and
disjoint compiler paths. The command reads the pinned GitHub repository
using a depth-one blob-filtered checkout, fetches only missing locked history
blobs, and then invokes the frozen Make verify and review entry with Git's
remote protocols disabled. It checks a real remote-protocol refusal, the
clean source state before/after, original gate32/gate24 controls, and all
binary artifacts including ELF objects, linked libraries, bundles, gate
answers/workspaces and model corpus. It never modifies the default build
or existing checkout, and enforces a local storage reserve.

Actual clean remote replay and a second execution of the reproducibility
tool both passed on the Dot with 104/104 binary artifacts byte-identical
to the earlier ordinary pack entry. This is repeatability with the same
qualified tools on this host, not an independent-host attestation, a fully
network-sandboxed build, proof of source availability in perpetuity, or
whole-kernel acceptance. All prior conservative stack holds remain unchanged.

The dedicated receipt records actual positive and preflight-negative tests.

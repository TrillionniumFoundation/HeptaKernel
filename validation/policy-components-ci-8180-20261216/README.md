# RLIMIT_DATA snapshot and mlock-future remote qualification

Both new source-bound workflows completed all 19 job steps successfully.

| Component | Qualified source commit | Run | Job | Original object bytes | Metadata effects |
|---|---|---:|---:|---:|---:|
| RLIMIT_DATA snapshot | ebf9bf0a3431333cbfba2c152fd531e37b3d6a0e | 49788236988 | 153388803189 | 8,208 | 14 |
| mlock future | 5498375da09c73e02b05763a8b3d3854b6f63912 | 49789504048 | 153393151069 | 2,144 | 8 |

The original artifact ZIP digests, saved reports, complete component artifact inventories, every source/compiler/tool snapshot, compiler directories and command streams were independently reread. The full log JSON objects equal the unmodified archived build and CI reports. Both original objects, their entire metadata, and their static text/ABI binding equal their separately produced local results. All nineteen snapshot source files and all thirteen mlock source files have identical bytes across local and CI qualification.

Snapshot retains 43 compiler files and 73 artifacts; mlock retains 26 compiler files and 50 artifacts. The selected native archive member counts include report.json and are therefore 74 and 51 respectively. Archive-wide counts describe storage, not additional semantic coverage.

Each recorded component job ran the unchanged original HIA compiler twice and performed one static link. The verification performed no additional compiler or linker invocation and no subject, library or guest execution. Verified Python source loading remained enforced.

Reports and complete logs are stored in each component's ci-qualification directory. The manifest binds run, source, artifact and local report identities. Process authority, synchronized snapshots, actual policy enforcement, full transitive runtime stack and Linux syscall integration remain separate open obligations.

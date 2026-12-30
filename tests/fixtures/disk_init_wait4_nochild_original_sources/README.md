# Original wait4 runtime101 helper sources

These seven complete Python sources come from HeptaKernel commit
`0956416dfd9789696ed1ccac06ba23f29cd96f2f`. The manifest records each original
Git blob, length, SHA256 and fixed source URL. Their bytes match the unchanged
554-file runtime101 source closure exactly.

Current shared helpers use the newer Python import-closure implementation.
The wait4 candidate still builds its original baseline from the earlier source
domain. The CI materializer maps these seven retained originals and the existing
original Make fragment to that domain before validating and copying all 554
files. The current helpers continue to serve current runtime builds.

The closure digest, original source names, compiler profiles, runtime builder,
qualification policies and execution counts stay unchanged. These fixtures
establish source availability; they do not record a new native or guest run.

# Exact-linker preflight: retained checkout failure

The first run at `3cd9b60dacd630506da995572a7364c59f1fa0e7` completed with a setup failure. Its first custom `git rev-parse HEAD` command rejected the container checkout ownership and exited 128. The workflow never reached the checker-source AST step or the dependency checker. It did not invoke the original linker.

The complete original job log and original run/jobs API text are retained here. The log transport recovered an empty `source-head.before` file and the successful package-install exit stream. The empty file is a shell-redirection artifact, not a successful HEAD observation. The eight-member Actions ZIP was reported uploaded, but its body is not available to this review; only the two explicit raw members are claimed recovered.

The independently reviewed correction changes exactly five Git read commands to select the precise runner-provided checkout with command-scoped `-c safe.directory="$GITHUB_WORKSPACE" -C "$GITHUB_WORKSPACE"`. It creates no persistent configuration or wildcard exception. All original checker bytes, package and image identities, source hashes, clean-source checks, branch filter, AST restrictions and time limits remain unchanged. Reversing those five changes restores every original workflow byte.

The corrected push permits one new observation. No successful dependency result or loader/linker qualification is claimed by this source correction. See `failure-custody.json` and `independent-workflow-fix-review.json` for identities and exact changes.

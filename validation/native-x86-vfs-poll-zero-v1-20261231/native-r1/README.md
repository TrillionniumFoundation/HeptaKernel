# poll0 native campaign r1: first compiler rejection

The frozen 78-file source set and 43 existing qualified tool files passed the first input preflight. All 39 synthetic adapter contracts passed. The public CLI produced the planned 216-call, 14-module campaign.

The first real build failed at the first compilation of the correct HIA leaf: exit 2, empty stdout and stderr. The compiler-attempt journal records one attempt; zero modules completed, zero prelinks ran, and zero target calls occurred. This is not a native PASS.

Static inspection then identified a function-wide SSA name collision: record_ready is a u64 block parameter and a bool instruction result in native_vfs_poll_zero_v1. The proposed minimal rename must pass the original compiler and validation gates in a separately numbered revision. The compiler pin and gates are unchanged.

This directory preserves the first inputs, source history, preflight and contract results, exact requests and terminal outputs, and observed compiler failure files. It does not apply the two production dispatcher candidates or claim default-kernel adoption.

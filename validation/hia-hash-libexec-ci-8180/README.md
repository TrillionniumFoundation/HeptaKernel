# Hash validation with the native Ubuntu libexec prefix

This is a distinct first-attempt campaign for the integer hash and byte hash components. It changes tool admission after two original campaigns stopped before any HIA, GCC or native subject attempt. It does not claim a new native result.

## Original failure

The original tool-resolution run [50420577186](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50420577186), at commit 8a8ceafbbdf645d0cf12f0919d6211d641aa5423, completed with both jobs failed. Jobs 155569594854 and 155569595226 both recorded zero attempts and zero launches, empty command arrays, null restoration/object/native/linked results, and closed ownership with NO_SUBJECT_ATTEMPTED. Their full reports were independently reconstructed from all five original readback records, including the missing subject.o and native records. The original run, jobs, reports and complete job logs are preserved in validation/hia-hash-tool-resolution-ci-8180/original-preflight-failure/ at commit ffdca01be2e43c9cd6ebe11a7ac8cb8b607efad8. Artifact metadata is retained there; ZIP bytes have not been independently read.

The earlier fixed-path failures at run 50410900707 remain required inputs. Neither original campaign is retried or relabeled as successful.

## Reason for the change

The canonical driver filename correctly selected GCC major 13, but the previous script constructed /usr/lib/gcc/x86_64-linux-gnu/13/cc1. The original error reports show that this file was absent. The observed original runner image was ubuntu-24.04 20261129.29.1.

Ubuntu's [cpp-13 native amd64 package file list](https://packages.ubuntu.com/noble/amd64/cpp-13-x86-64-linux-gnu/filelist) places cc1 in /usr/libexec/gcc/x86_64-linux-gnu/13/. The [gcc-13 native amd64 package file list](https://packages.ubuntu.com/noble/amd64/gcc-13-x86-64-linux-gnu/filelist) places collect2 in that same libexec directory. The new script derives the major from the canonical GCC driver and uses this native libexec prefix. Documentation establishes the intended layout; it does not establish the identities or availability of tools on a new runner. All six actual complete tool files must still pass ELF, mode and identity admission before the first subject attempt. No discovery subprocess is added.

## Source and execution boundaries

The new source is tools/validate_hia_hash_libexec_once.py. Its request is validation/hia-hash-libexec-ci-8180/request.json. The workflow template activates only as .github/workflows/hia-hash-libexec-once.yml, on its own path change, in the existing authorized branch, with first-attempt and exact workflow-context requirements. Its concurrency group and output directory differ from both previous campaigns. The original source, request, workflow and results remain unchanged.

The full derivation records all 13 source replacements, their exact reverse, and every unchanged original function. Only admit and main change among the original functions. verify_prior_tool_resolution is added to join the full original run/jobs/log/report data and reject any started or unknown prior state. The old two-report zero-attempt checks also remain. The 44 request roles produce 46 exact sparse checkout paths. Both fixed expected stdout files and all HIA/C/reference/metadata inputs are unchanged.

Per component, the existing maximum remains two HIA compiler invocations, one GCC invocation and one native invocation. The old complete canonical-object, linked-image, output, ownership, postcheck and restoration code is unchanged. The controller keeps its existing 480-second outer deadline, 465-second working period, 15-second reserve, process limits and 15-minute job limit. Its inherited exception-based alarm is not a hard uncatchable deadline. GCC runs with the original sanitized environment. Dynamic SDK closure is not claimed.

The workflow exports complete report.json, subject.o and native log frames when those files are within the fixed limits; it preserves the entire output scene as a separately named artifact, including failures. A failed log export or missing original file cannot qualify the component. No retry endpoint is used.

## Verification status

ROOT checked the whole original source forward and backward, exact unchanged-function identities, complete old report/log/server joins, new request source pins, and the workflow's complete sparse path set. A source peer review is required before workflow activation. These are source/data checks in JavaScript. Python parsing, HIA compilation, GCC linking and native invocation have not been performed for this new campaign at preparation time.

The qualified native-component total remains 24. No syscall or whole-system gate is marked complete by this source change. Full Linux replacement still requires the open integration, scheduling, concurrency, compatibility and workload gates.

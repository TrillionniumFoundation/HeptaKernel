# Fixed f12 conditional composition: first observation retained

The first invocation of the new saved-data composition method `983301bc` **failed** as original terminal `cfc258`, exit 1. There is no successful composition report.

The failed assertion treated `pre.callee_contract.selector_result_interval_not_strengthened` as a Boolean. The fixed original report stores the complete u64 interval as `["0","18446744073709551615"]`; its result type is `u64` and width is 64. The preceding ROOT and independent source reviews missed this field representation. The original method is not rerun.

[Original execution](original-execution.json) retains the exact reviewed launch, unique terminal, complete empty stdout, complete stderr, complete failure document, subsequent read-only schema inspection and the failed attempt to obtain final input postreads. The standard failure reader `81c05d` observed the failure and absence of a success report; schema reader `a7d72e` observed the original field shape.

The later independent input postread could not start because the executor transport disconnected. The method itself failed before its final input postreads. No successful 21-file postread is claimed. The complete prior preparation remains separately retained in [the source packet](../READY.json).

The method source is preserved as [method-source.py](method-source.py). The [ROOT adoption record](root-adoption.json) adopts this failure evidence only. A minimal separately reviewed source correction must test the exact two full-u64 boundaries, type/width and original non-narrowing flag, use a distinct output directory, and obtain its own original outcome. No corrected invocation has occurred in this record.

This package invokes no target, compiler, old decoder, old proof, CPU emulator or guest. It closes no whole-system gate; all 17 remain open.

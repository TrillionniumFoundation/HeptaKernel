# 256 independently stack-admitted ordinary external scalar C ABI (v4)

Distinct v4 profile from exact nine-object alternate, prior 247/249/252 profiles preserved. Mechanical reconstruction checks original 290 ABI names, 496 cross-DSO and 264 math-only strict independent bounds, all 166 math-only arithmetic classifications with original 3*(raw+8)+4096 <= 16384. All former 252 ABI names unchanged, four exact additions: native_linux_castable_type_projection_v1, native_linux_div64_alias_kernel_value_v1, native_linux_mul_s64_u64_shr_scalar_v1, native_linux_overflows_type_projection_v1. 34 scalar HOLD and 22 buffer exclusions remain; this header is not a security boundary.

Actual `tools/rebuild_ordinary_admission_lock_v4.py --math-catalog <frozen-original-catalog> --output <fresh-output>` mechanically reproduces the 56,938-byte manifest SHA-256 0cd1bbac81b2f41348dd141211eabcf012ff8f8b72f2d593f2f9f565b73aa5c8, all five manipulated receipt controls reject. Header SHA-256 f8e19ffac19934b6f26357d3b36e53bea300d12eefa9adc26ed157301ca048ab.

The new actual C runner `tests/linux_ordinary_admitted_scalar_c_abi_v4_run.py` uses the exact prior v4 alternate output, immutable original combined corpus, original math catalog and fresh output. All four real library combinations, 256 actual native UND/JUMP_SLOT, 5,180 valid rows each, 20,720 native calls zero mismatches, actual 16 KiB guarded stack/4 KiB verified caller reserve, both real guard faults. 58 excluded corpus rows. All four C consumers identical 82,128 bytes SHA-256 58c3c7e3e5561e84011084c70ede02b3aa128420b4a4e8372f07584fc9a1ff6a. Bad index/arity each refuse before any native call; excluded header symbol compile refuses.

Separate original full 290 actual guarded host replay remains PASS, full conservative HOLD. No actual kernel caller, default, production, whole Linux or new typed gate qualification.

Evidence: `docs/evidence/native-linux-ordinary-admission-lock-rebuild-v4-20261224.json`, `docs/evidence/native-linux-ordinary-admitted-scalar-c-abi-v4-20261224.json`.

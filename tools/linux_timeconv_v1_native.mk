# SPDX-License-Identifier: GPL-2.0-only
# Explicit Linux time64_to_tm routes. Run from the repository root.
# Each route starts exactly its named foreground driver mode. Every output
# path must be supplied and must be fresh; the driver records and verifies it.
# No author, old source suite, tool restoration or unrelated campaign runs here.
HIA_TIMECONV_NATIVE_PYTHON ?= $(or $(strip $(HIA_SCALAR_NATIVE_PYTHON)),/usr/bin/python3)
HIA_TIMECONV_CORE_COMPILER ?= $(HIA_SCALAR_CORE_COMPILER)
HIA_TIMECONV_DISJOINT_DIR ?= $(HIA_SCALAR_DISJOINT_DIR)
HIA_TIMECONV_BUILD_OUTPUT ?=
HIA_TIMECONV_BUILD_REPORT ?=
HIA_TIMECONV_RUN_OUTPUT ?=
HIA_TIMECONV_CAMPAIGN_REPORT ?=
HIA_TIMECONV_REPLAY_OUTPUT ?=

.PHONY: build-linux-timeconv-v1 run-linux-timeconv-v1 replay-linux-timeconv-v1

# Build only; use the existing qualified Core and disjoint tool directories.
build-linux-timeconv-v1:
	$(if $(strip $(HIA_TIMECONV_NATIVE_PYTHON)),,$(error Set HIA_TIMECONV_NATIVE_PYTHON to the qualified Python executable))
	$(if $(strip $(HIA_TIMECONV_CORE_COMPILER)),,$(error Set HIA_TIMECONV_CORE_COMPILER or HIA_SCALAR_CORE_COMPILER to the qualified Core compiler))
	$(if $(strip $(HIA_TIMECONV_DISJOINT_DIR)),,$(error Set HIA_TIMECONV_DISJOINT_DIR or HIA_SCALAR_DISJOINT_DIR to the qualified disjoint tool directory))
	$(if $(strip $(HIA_TIMECONV_BUILD_OUTPUT)),,$(error Set HIA_TIMECONV_BUILD_OUTPUT to a fresh explicit build directory))
	@test -f "$(HIA_TIMECONV_CORE_COMPILER)" && test -x "$(HIA_TIMECONV_CORE_COMPILER)" || { printf '%s\n' 'The qualified Core compiler must already exist and be executable.' >&2; exit 2; }
	@test -d "$(HIA_TIMECONV_DISJOINT_DIR)" || { printf '%s\n' 'The qualified disjoint tool directory must already exist.' >&2; exit 2; }
	@test ! -e "$(HIA_TIMECONV_BUILD_OUTPUT)" && test ! -L "$(HIA_TIMECONV_BUILD_OUTPUT)" || { printf '%s\n' 'HIA_TIMECONV_BUILD_OUTPUT must not exist, including as a dangling symlink.' >&2; exit 2; }
	"$(HIA_TIMECONV_NATIVE_PYTHON)" -I -S -B tests/test_linux_timeconv_v1_native.py --build --core-compiler "$(HIA_TIMECONV_CORE_COMPILER)" --disjoint-compiler-dir "$(HIA_TIMECONV_DISJOINT_DIR)" --output "$(HIA_TIMECONV_BUILD_OUTPUT)"

# Acquire only from an already completed, fully verified HIA build report.
# This mode includes its own two fresh original-C compilations and actual calls.
run-linux-timeconv-v1:
	$(if $(strip $(HIA_TIMECONV_NATIVE_PYTHON)),,$(error Set HIA_TIMECONV_NATIVE_PYTHON to the qualified Python executable))
	$(if $(strip $(HIA_TIMECONV_BUILD_REPORT)),,$(error Set HIA_TIMECONV_BUILD_REPORT to the existing HIA build report))
	$(if $(strip $(HIA_TIMECONV_RUN_OUTPUT)),,$(error Set HIA_TIMECONV_RUN_OUTPUT to a fresh explicit acquisition directory))
	@test -f "$(HIA_TIMECONV_BUILD_REPORT)" && test -r "$(HIA_TIMECONV_BUILD_REPORT)" || { printf '%s\n' 'The existing HIA build report must be a readable file.' >&2; exit 2; }
	@test ! -e "$(HIA_TIMECONV_RUN_OUTPUT)" && test ! -L "$(HIA_TIMECONV_RUN_OUTPUT)" || { printf '%s\n' 'HIA_TIMECONV_RUN_OUTPUT must not exist, including as a dangling symlink.' >&2; exit 2; }
	"$(HIA_TIMECONV_NATIVE_PYTHON)" -I -S -B tests/test_linux_timeconv_v1_native.py --run "$(HIA_TIMECONV_BUILD_REPORT)" --output "$(HIA_TIMECONV_RUN_OUTPUT)"

# Saved replay only; the original decoder audit and all frozen evidence gates
# remain in the driver. This route does not depend on the build or run targets.
replay-linux-timeconv-v1:
	$(if $(strip $(HIA_TIMECONV_NATIVE_PYTHON)),,$(error Set HIA_TIMECONV_NATIVE_PYTHON to the qualified Python executable))
	$(if $(strip $(HIA_TIMECONV_CAMPAIGN_REPORT)),,$(error Set HIA_TIMECONV_CAMPAIGN_REPORT to the existing native campaign report))
	$(if $(strip $(HIA_TIMECONV_REPLAY_OUTPUT)),,$(error Set HIA_TIMECONV_REPLAY_OUTPUT to a fresh explicit saved-replay directory))
	@test -f "$(HIA_TIMECONV_CAMPAIGN_REPORT)" && test -r "$(HIA_TIMECONV_CAMPAIGN_REPORT)" || { printf '%s\n' 'The existing native campaign report must be a readable file.' >&2; exit 2; }
	@test ! -e "$(HIA_TIMECONV_REPLAY_OUTPUT)" && test ! -L "$(HIA_TIMECONV_REPLAY_OUTPUT)" || { printf '%s\n' 'HIA_TIMECONV_REPLAY_OUTPUT must not exist, including as a dangling symlink.' >&2; exit 2; }
	"$(HIA_TIMECONV_NATIVE_PYTHON)" -I -S -B tests/test_linux_timeconv_v1_native.py --replay "$(HIA_TIMECONV_CAMPAIGN_REPORT)" --output "$(HIA_TIMECONV_REPLAY_OUTPUT)"

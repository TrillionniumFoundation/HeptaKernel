# SPDX-License-Identifier: GPL-2.0-only
TYPED_OPENAT_V1_PYTHON ?= python3
# Concatenation preserves spaces in CURDIR; the restorer requires canonical paths.
TYPED_OPENAT_V1_WORK ?= $(CURDIR)-typed-openat-v1-work
TYPED_OPENAT_V1_TMPDIR ?= $(TYPED_OPENAT_V1_WORK)/tmp
TYPED_OPENAT_V1_CORE_COMPILER ?=
TYPED_OPENAT_V1_VIEWS_COMPILER_DIR ?=
TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR ?=
TYPED_OPENAT_V1_SOURCE_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/source
TYPED_OPENAT_V1_MODEL_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/models
TYPED_OPENAT_V1_TOOLS_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/restored-tools
TYPED_OPENAT_V1_TOOLS_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/restore-command
TYPED_OPENAT_V1_GRAPH_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/graph
TYPED_OPENAT_V1_GRAPH_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/graph-command
TYPED_OPENAT_V1_GRAPH_REPORT ?= $(TYPED_OPENAT_V1_GRAPH_OUTPUT)/report.json
TYPED_OPENAT_V1_SAVED_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/saved-graph
TYPED_OPENAT_V1_HOST_SOURCE_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-source
TYPED_OPENAT_V1_HOST_SOURCE_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-source-command
TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-controls
TYPED_OPENAT_V1_HOST_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host
TYPED_OPENAT_V1_HOST_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-command
TYPED_OPENAT_V1_HOST_REPORT ?= $(TYPED_OPENAT_V1_HOST_OUTPUT)/report.json
TYPED_OPENAT_V1_REPLAY_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-replay
TYPED_OPENAT_V1_REPLAY_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/host-replay-command
TYPED_OPENAT_V1_LIFECYCLE_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/lifecycle
TYPED_OPENAT_V1_LIFECYCLE_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/lifecycle-command
TYPED_OPENAT_V1_LIFECYCLE_REPORT ?= $(TYPED_OPENAT_V1_LIFECYCLE_OUTPUT)/report.json
TYPED_OPENAT_V1_LIFECYCLE_REPLAY_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/lifecycle-replay
TYPED_OPENAT_V1_LIFECYCLE_REPLAY_LOG_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/lifecycle-replay-command
TYPED_OPENAT_V1_LIFECYCLE_CONTROLS_OUTPUT ?= $(TYPED_OPENAT_V1_WORK)/lifecycle-controls

# First argument is a fresh command-log directory. The optional second argument
# is reserved for a producer, which must create its own fresh output directory.
define typed_openat_v1_prepare_output
	@umask 077; "$(TYPED_OPENAT_V1_PYTHON)" -I -S -B -c 'from pathlib import Path; import os,stat,sys; root=Path.cwd().resolve(); temporary=Path(sys.argv[1]); fresh=[Path(p) for p in sys.argv[2:] if p]; paths=[temporary,*fresh]; assert fresh; assert all(p.is_absolute() and p.resolve()==p and not p.is_relative_to(root) for p in paths), "Use absolute canonical paths outside the checkout"; assert all(not p.is_relative_to(q) for i,p in enumerate(paths) for j,q in enumerate(paths) if i!=j), "Temporary and output directories must be disjoint"; assert all(not p.exists() and not p.is_symlink() for p in fresh), "Fresh outputs required"; temporary.mkdir(parents=True,exist_ok=True,mode=0o700); assert temporary.stat().st_uid==os.geteuid() and stat.S_IMODE(temporary.stat().st_mode)==0o700, "TMPDIR must be owned by this user and mode 0700"; fresh[0].mkdir(parents=True,exist_ok=False,mode=0o700)' "$(TYPED_OPENAT_V1_TMPDIR)" "$(1)" "$(2)"
endef

# Preserve both streams and the original command exit code; no tee/pipeline
# can replace a failed producer status with a logging command's success.
define typed_openat_v1_run_logged
	@set -eu; umask 077; status=0; \
	TMPDIR="$(TYPED_OPENAT_V1_TMPDIR)" "$(TYPED_OPENAT_V1_PYTHON)" -I -S -B $(2) >"$(1).stdout" 2>"$(1).stderr" || status=$$?; \
	printf '%s\n' "$$status" >"$(1).exit-code"; \
	if test "$$status" -ne 0; then cat -- "$(1).stderr" >&2; fi; \
	exit "$$status"
endef

.PHONY: check-ext2-typed-openat-v1-source check-ext2-typed-openat-v1-models \
 restore-ext2-typed-openat-v1-tools build-ext2-typed-openat-v1-graph \
 verify-ext2-typed-openat-v1-graph check-ext2-typed-openat-v1-host-source \
 check-ext2-typed-openat-v1-host-controls run-ext2-typed-openat-v1-host \
 verify-ext2-typed-openat-v1-host run-ext2-typed-openat-v1-lifecycle \
 verify-ext2-typed-openat-v1-lifecycle check-ext2-typed-openat-v1-lifecycle-controls

check-ext2-typed-openat-v1-source:
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_SOURCE_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_SOURCE_OUTPUT)/author,tools/author_ext2_typed_openat_v1.py --check --manifest "$(TYPED_OPENAT_V1_SOURCE_OUTPUT)/author-manifest.json")
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_SOURCE_OUTPUT)/controls,tests/test_author_ext2_typed_openat_v1.py)

check-ext2-typed-openat-v1-models:
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_MODEL_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_MODEL_OUTPUT)/models,tests/test_ext2_typed_openat_v1_models.py)

restore-ext2-typed-openat-v1-tools:
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_TOOLS_LOG_OUTPUT),$(TYPED_OPENAT_V1_TOOLS_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_TOOLS_LOG_OUTPUT)/restore,tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(TYPED_OPENAT_V1_TOOLS_OUTPUT)")

build-ext2-typed-openat-v1-graph:
	@test -n "$(TYPED_OPENAT_V1_CORE_COMPILER)" && test -n "$(TYPED_OPENAT_V1_VIEWS_COMPILER_DIR)" && test -n "$(TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR)" || (echo "Set all three TYPED_OPENAT_V1 qualified compiler paths" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_GRAPH_LOG_OUTPUT),$(TYPED_OPENAT_V1_GRAPH_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_GRAPH_LOG_OUTPUT)/build,tests/ext2_typed_openat_v1_enumeration_build_support.py --core-compiler "$(TYPED_OPENAT_V1_CORE_COMPILER)" --views-compiler-dir "$(TYPED_OPENAT_V1_VIEWS_COMPILER_DIR)" --disjoint-compiler-dir "$(TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR)" --output "$(TYPED_OPENAT_V1_GRAPH_OUTPUT)")

verify-ext2-typed-openat-v1-graph:
	@test -f "$(TYPED_OPENAT_V1_GRAPH_REPORT)" || (echo "Set TYPED_OPENAT_V1_GRAPH_REPORT to a completed graph report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_SAVED_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_SAVED_OUTPUT)/verify,tests/ext2_typed_openat_v1_enumeration_build_support.py --verify-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)")

check-ext2-typed-openat-v1-host-source:
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_HOST_SOURCE_LOG_OUTPUT),$(TYPED_OPENAT_V1_HOST_SOURCE_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_SOURCE_LOG_OUTPUT)/source,tests/test_ext2_typed_openat_v1_host.py --source-only --output "$(TYPED_OPENAT_V1_HOST_SOURCE_OUTPUT)")

check-ext2-typed-openat-v1-host-controls:
	@test -f "$(TYPED_OPENAT_V1_GRAPH_REPORT)" || (echo "Set TYPED_OPENAT_V1_GRAPH_REPORT to a completed graph report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT)/controls,tests/test_ext2_typed_openat_v1_host_controls.py --graph-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)")
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT)/loader,tests/test_hia_ordinary_elf.py)
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT)/linker,tests/test_ext2_typed_openat_v1_linker.py --graph-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)")
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_CONTROLS_OUTPUT)/admission,tests/test_ext2_typed_openat_v1_host_admission_controls.py --graph-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)")

run-ext2-typed-openat-v1-host:
	@test -f "$(TYPED_OPENAT_V1_GRAPH_REPORT)" || (echo "Set TYPED_OPENAT_V1_GRAPH_REPORT to a completed graph report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_HOST_LOG_OUTPUT),$(TYPED_OPENAT_V1_HOST_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_HOST_LOG_OUTPUT)/native,tests/test_ext2_typed_openat_v1_host.py --graph-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)" --output "$(TYPED_OPENAT_V1_HOST_OUTPUT)")

verify-ext2-typed-openat-v1-host:
	@test -f "$(TYPED_OPENAT_V1_HOST_REPORT)" || (echo "Set TYPED_OPENAT_V1_HOST_REPORT to a completed native host report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_REPLAY_LOG_OUTPUT),$(TYPED_OPENAT_V1_REPLAY_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_REPLAY_LOG_OUTPUT)/replay,tests/test_ext2_typed_openat_v1_host.py --verify-only "$(TYPED_OPENAT_V1_HOST_REPORT)" --output "$(TYPED_OPENAT_V1_REPLAY_OUTPUT)")

run-ext2-typed-openat-v1-lifecycle:
	@test -f "$(TYPED_OPENAT_V1_GRAPH_REPORT)" || (echo "Set TYPED_OPENAT_V1_GRAPH_REPORT to a completed graph report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_LIFECYCLE_LOG_OUTPUT),$(TYPED_OPENAT_V1_LIFECYCLE_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_LIFECYCLE_LOG_OUTPUT)/native,tests/ext2_typed_openat_v1_lifecycle.py --graph-report "$(TYPED_OPENAT_V1_GRAPH_REPORT)" --output "$(TYPED_OPENAT_V1_LIFECYCLE_OUTPUT)")

verify-ext2-typed-openat-v1-lifecycle:
	@test -f "$(TYPED_OPENAT_V1_LIFECYCLE_REPORT)" || (echo "Set TYPED_OPENAT_V1_LIFECYCLE_REPORT to a completed native report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_LIFECYCLE_REPLAY_LOG_OUTPUT),$(TYPED_OPENAT_V1_LIFECYCLE_REPLAY_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_LIFECYCLE_REPLAY_LOG_OUTPUT)/replay,tests/ext2_typed_openat_v1_lifecycle.py --verify-only "$(TYPED_OPENAT_V1_LIFECYCLE_REPORT)" --output "$(TYPED_OPENAT_V1_LIFECYCLE_REPLAY_OUTPUT)")

check-ext2-typed-openat-v1-lifecycle-controls:
	@test -f "$(TYPED_OPENAT_V1_LIFECYCLE_REPORT)" || (echo "Set TYPED_OPENAT_V1_LIFECYCLE_REPORT to a completed native report" >&2; exit 2)
	$(call typed_openat_v1_prepare_output,$(TYPED_OPENAT_V1_LIFECYCLE_CONTROLS_OUTPUT))
	$(call typed_openat_v1_run_logged,$(TYPED_OPENAT_V1_LIFECYCLE_CONTROLS_OUTPUT)/controls,tests/test_ext2_typed_openat_v1_lifecycle_controls.py --native-report "$(TYPED_OPENAT_V1_LIFECYCLE_REPORT)")

TIME64_NATIVE_PYTHON ?= python3
TIME64_NATIVE_WORK ?= $(abspath ../heptakernel-time64-work)
TIME64_NATIVE_COMPONENT ?= values
TIME64_NATIVE_CORE_COMPILER ?= $(TIME64_NATIVE_WORK)/restored-tools/qualified-tools/core/native-compiler-rebuilt-2
TIME64_NATIVE_DISJOINT_DIR ?= $(TIME64_NATIVE_WORK)/restored-tools/qualified-tools/disjoint
TIME64_ALIAS_NATIVE_OUTPUT ?= $(TIME64_NATIVE_WORK)/readonly-alias-native
TIME64_ALIAS_REPLAY_OUTPUT ?= $(TIME64_NATIVE_WORK)/readonly-alias-replay
TIME64_PREDICATES_PROTECTED_OUTPUT ?= $(TIME64_NATIVE_WORK)/predicates-protected-native
TIME64_PREDICATES_PROTECTED_REPLAY ?= $(TIME64_NATIVE_WORK)/predicates-protected-replay

.PHONY: check-linux-time64-native-controls restore-linux-time64-native-tools test-linux-time64-values-source test-linux-time64-arithmetic-source test-linux-time64-timeval-source test-linux-time64-calendar-source test-linux-time64-predicates-source build-linux-time64-native run-linux-time64-native verify-linux-time64-native
.PHONY: check-linux-time64-alias-controls qualify-linux-time64-alias verify-linux-time64-alias
.PHONY: check-linux-time64-predicates-protected-controls qualify-linux-time64-predicates-protected verify-linux-time64-predicates-protected
.PHONY: test-linux-time64-jiffies-source test-linux-time64-ktime-source test-linux-time64-ktime_scalars-source
.PHONY: test-linux-time64-kstrtoull-source test-linux-time64-kstrtoll-source test-linux-time64-kstrto32-source
.PHONY: test-linux-time64-hweight-source test-linux-time64-kstrtobool-source

define time64_alias_logged
	@set -eu; umask 077; \
	  records="$(TIME64_NATIVE_WORK)/$(1)-command"; \
	  test ! -e "$$records" && test ! -L "$$records"; \
	  mkdir -p "$(TIME64_NATIVE_WORK)"; mkdir -m 700 "$$records"; \
	  set -- "$(TIME64_NATIVE_PYTHON)" -I -S -B $(2); \
	  printf '%s\0' "$$@" > "$$records/argv.bin"; \
	  printf '%s\n' "$(CURDIR)" > "$$records/cwd.txt"; \
	  status=0; "$$@" </dev/null > "$$records/stdout.bin" 2> "$$records/stderr.bin" || status=$$?; \
	  printf '%s\n' "$$status" > "$$records/exit-code.txt"; \
	  cat "$$records/stdout.bin"; cat "$$records/stderr.bin" >&2; \
	  exit "$$status"
endef

check-linux-time64-native-controls:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_hia_ordinary_elf.py
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_time64_native.py
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_time64_native_replay_controls.py
	@set -eu; umask 077; \
	  records="$(TIME64_NATIVE_WORK)/additional-control-commands"; \
	  test ! -e "$$records" && test ! -L "$$records"; \
	  mkdir -p "$(TIME64_NATIVE_WORK)"; \
	  mkdir -m 700 "$$records"; \
	  command_dir="$$records/static-admission"; \
	  mkdir -m 700 "$$command_dir"; \
	  mkdir -m 700 "$$command_dir/tmp"; \
	  temporary=$$(cd "$$command_dir/tmp" && pwd -P); \
	  output="$(TIME64_NATIVE_WORK)/static-admission-source"; \
	  set -- "$(TIME64_NATIVE_PYTHON)" -I -S -B "$(CURDIR)/tests/test_linux_time64_native_static.py" --output "$$output"; \
	  printf '%s\0' "$$@" > "$$command_dir/argv.bin"; \
	  printf '%s\n' "$(CURDIR)" > "$$command_dir/cwd.txt"; \
	  printf '%s\n' DEVNULL > "$$command_dir/stdin.txt"; \
	  printf '%s\0' "TMPDIR=$$temporary" > "$$command_dir/environment-override.bin"; \
	  set +e; \
	  TMPDIR="$$temporary" "$$@" </dev/null > "$$command_dir/stdout.bin" 2> "$$command_dir/stderr.bin"; \
	  result=$$?; \
	  set -e; \
	  printf '%s\n' "$$result" > "$$command_dir/exit-code.txt"; \
	  failed=0; \
	  if test -f "$$output/report.json"; then \
	    printf '%s\n' yes > "$$command_dir/report-present.txt"; \
	  else \
	    printf '%s\n' no > "$$command_dir/report-present.txt"; \
	    failed=1; \
	  fi; \
	  cat "$$command_dir/stdout.bin"; \
	  cat "$$command_dir/stderr.bin" >&2; \
	  if test "$$result" -ne 0; then failed=1; fi; \
	  printf '%s\n' "$$failed" > "$$records/target-exit-code.txt"; \
	  exit "$$failed"


restore-linux-time64-native-tools:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools --output "$(TIME64_NATIVE_WORK)/restored-tools"

test-linux-time64-values-source:
	@set -eu; \
	  records="$(TIME64_NATIVE_WORK)/values-check-commands"; \
	  test ! -e "$$records" && test ! -L "$$records"; \
	  mkdir -p "$(TIME64_NATIVE_WORK)"; \
	  mkdir -m 700 "$$records"; \
	  failed=0; \
	  for mode in models source; do \
	    command_dir="$$records/$$mode"; \
	    output="$(TIME64_NATIVE_WORK)/values-$$mode"; \
	    mkdir -m 700 "$$command_dir"; \
	    set -- "$(TIME64_NATIVE_PYTHON)" -I -S -B "$(CURDIR)/tools/run_linux_time64_values_v1_checks.py" \
	      --root "$(CURDIR)" --mode "$$mode" --output "$$output" --timeout-seconds 300; \
	    printf '%s\0' "$$@" > "$$command_dir/argv.bin"; \
	    printf '%s\n' "$(CURDIR)" > "$$command_dir/cwd.txt"; \
	    printf '%s\n' DEVNULL > "$$command_dir/stdin.txt"; \
	    set +e; \
	    "$$@" </dev/null > "$$command_dir/stdout.bin" 2> "$$command_dir/stderr.bin"; \
	    result=$$?; \
	    set -e; \
	    printf '%s\n' "$$result" > "$$command_dir/exit-code.txt"; \
	    if test -f "$$output/report.json"; then \
	      printf '%s\n' yes > "$$command_dir/report-present.txt"; \
	    else \
	      printf '%s\n' no > "$$command_dir/report-present.txt"; \
	      failed=1; \
	    fi; \
	    cat "$$command_dir/stdout.bin"; \
	    cat "$$command_dir/stderr.bin" >&2; \
	    if test "$$result" -ne 0; then failed=1; fi; \
	  done; \
	  printf '%s\n' "$$failed" > "$$records/target-exit-code.txt"; \
	  exit "$$failed"

test-linux-time64-arithmetic-source:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_time64_arithmetic_v1_models.py
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_author_linux_time64_arithmetic_v1.py --output "$(TIME64_NATIVE_WORK)/arithmetic-source"

test-linux-time64-timeval-source:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tools/author_linux_timeval64_values_v1.py --check
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_timeval64_values_v1_models.py
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_timeval64_linux_reference.py --output "$(TIME64_NATIVE_WORK)/timeval-linux-reference"
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_author_linux_timeval64_values_v1.py --output "$(TIME64_NATIVE_WORK)/timeval-source"

test-linux-time64-calendar-source:
	$(call time64_alias_logged,calendar-author,tools/author_linux_calendar64_values_v1.py --check)
	$(call time64_alias_logged,calendar-models,tests/test_linux_calendar64_values_v1_models.py)
	$(call time64_alias_logged,calendar-observer-controls,tests/test_linux_calendar64_native.py)
	$(call time64_alias_logged,calendar-linux-reference,tests/test_linux_calendar64_linux_reference.py --output "$(TIME64_NATIVE_WORK)/calendar-linux-reference")
	$(call time64_alias_logged,calendar-source,tests/test_author_linux_calendar64_values_v1.py --output "$(TIME64_NATIVE_WORK)/calendar-source")

test-linux-time64-predicates-source:
	$(call time64_alias_logged,predicates-author,tools/author_linux_time64_predicates_v1.py --check)
	$(call time64_alias_logged,predicates-models,tests/test_linux_time64_predicates_v1_models.py)
	$(call time64_alias_logged,predicates-linux-reference,tests/test_linux_time64_predicates_linux_reference.py --output "$(TIME64_NATIVE_WORK)/predicates-linux-reference")
	$(call time64_alias_logged,predicates-source,tests/test_author_linux_time64_predicates_v1.py --output "$(TIME64_NATIVE_WORK)/predicates-source")

test-linux-time64-jiffies-source:
	$(call time64_alias_logged,jiffies-author,tools/author_linux_jiffies64_v1.py --check)
	$(call time64_alias_logged,jiffies-models,tests/test_linux_jiffies64_v1_models.py)
	$(call time64_alias_logged,jiffies-native-models,tests/test_linux_jiffies64_native_models.py --output "$(TIME64_NATIVE_WORK)/jiffies-native-models")
	$(call time64_alias_logged,jiffies-observer-controls,tests/test_linux_jiffies64_native.py)
	$(call time64_alias_logged,jiffies-linux-reference,tests/test_linux_jiffies64_linux_reference.py --output "$(TIME64_NATIVE_WORK)/jiffies-linux-reference")
	$(call time64_alias_logged,jiffies-source,tests/test_author_linux_jiffies64_v1.py --output "$(TIME64_NATIVE_WORK)/jiffies-source")

test-linux-time64-ktime-source:
	$(call time64_alias_logged,ktime-author,tools/author_linux_ktime_units_v1.py)
	$(call time64_alias_logged,ktime-models,tests/test_linux_ktime_units_v1_models.py)
	$(call time64_alias_logged,ktime-observer-controls,tests/test_linux_ktime_units_native.py)
	$(call time64_alias_logged,ktime-linux-reference,tests/test_linux_ktime_units_linux_reference.py --output "$(TIME64_NATIVE_WORK)/ktime-linux-reference")
	$(call time64_alias_logged,ktime-source,tests/test_author_linux_ktime_units_v1.py)

test-linux-time64-ktime_scalars-source:
	$(call time64_alias_logged,ktime-scalars-source,tools/run_linux_ktime_scalars_v1_checks.py --root "$(CURDIR)" --output "$(TIME64_NATIVE_WORK)/ktime-scalars-source")

.PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source test-linux-time64-nsecs_to_jiffies_hz-source test-linux-time64-jiffies64_to_units_hz-source test-linux-time64-jiffies_to_units_hz-source test-linux-time64-units_to_jiffies_hz-source test-linux-time64-jiffies_clock_hz-source

test-linux-time64-ktime_order-source:
	$(call time64_alias_logged,ktime-order-source,tools/run_linux_ktime_leaf_checks.py --component ktime_order --output "$(TIME64_NATIVE_WORK)/ktime-order-source")

test-linux-time64-ktime_set-source:
	$(call time64_alias_logged,ktime-set-source,tools/run_linux_ktime_leaf_checks.py --component ktime_set --output "$(TIME64_NATIVE_WORK)/ktime-set-source")

test-linux-time64-ktime_add_safe-source:
	$(call time64_alias_logged,ktime-add-safe-source,tools/run_linux_ktime_leaf_checks.py --component ktime_add_safe --output "$(TIME64_NATIVE_WORK)/ktime-add-safe-source")

test-linux-time64-ktime_delta-source:
	$(call time64_alias_logged,ktime-delta-source,tools/run_linux_ktime_leaf_checks.py --component ktime_delta --output "$(TIME64_NATIVE_WORK)/ktime-delta-source")

test-linux-time64-clocksource_delta-source:
	$(call time64_alias_logged,clocksource-delta-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_delta --output "$(TIME64_NATIVE_WORK)/clocksource-delta-source")

test-linux-time64-clocksource_cyc2ns-source:
	$(call time64_alias_logged,clocksource-cyc2ns-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_cyc2ns --output "$(TIME64_NATIVE_WORK)/clocksource-cyc2ns-source")

test-linux-time64-clock_mult_shift-source:
	$(call time64_alias_logged,clock-mult-shift-source,tools/run_linux_ktime_leaf_checks.py --component clock_mult_shift --output "$(TIME64_NATIVE_WORK)/clock-mult-shift-source")

test-linux-time64-clocksource_limits-source:
	$(call time64_alias_logged,clocksource-limits-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_limits --output "$(TIME64_NATIVE_WORK)/clocksource-limits-source")

test-linux-time64-clockevent_delta2ns-source:
	$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py --component clockevent_delta2ns --output "$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source")

test-linux-time64-nsecs_to_jiffies_hz-source:
	$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py --component nsecs_to_jiffies_hz --output "$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source")

test-linux-time64-jiffies64_to_units_hz-source:
	$(call time64_alias_logged,jiffies64-to-units-hz-source,tools/run_linux_ktime_leaf_checks.py --component jiffies64_to_units_hz --output "$(TIME64_NATIVE_WORK)/jiffies64-to-units-hz-source")

test-linux-time64-jiffies_to_units_hz-source:
	$(call time64_alias_logged,jiffies-to-units-hz-source,tools/run_linux_ktime_leaf_checks.py --component jiffies_to_units_hz --output "$(TIME64_NATIVE_WORK)/jiffies-to-units-hz-source")

test-linux-time64-units_to_jiffies_hz-source:
	$(call time64_alias_logged,units-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py --component units_to_jiffies_hz --output "$(TIME64_NATIVE_WORK)/units-to-jiffies-hz-source")

test-linux-time64-jiffies_clock_hz-source:
	$(call time64_alias_logged,jiffies-clock-hz-source,tools/run_linux_ktime_leaf_checks.py --component jiffies_clock_hz --output "$(TIME64_NATIVE_WORK)/jiffies-clock-hz-source")

test-linux-time64-kstrtoull-source:
	$(call time64_alias_logged,kstrtoull-source,tools/run_linux_ktime_leaf_checks.py --component kstrtoull --output "$(TIME64_NATIVE_WORK)/kstrtoull-source")

test-linux-time64-kstrtoll-source:
	$(call time64_alias_logged,kstrtoll-source,tools/run_linux_ktime_leaf_checks.py --component kstrtoll --output "$(TIME64_NATIVE_WORK)/kstrtoll-source")

test-linux-time64-kstrto32-source:
	$(call time64_alias_logged,kstrto32-source,tools/run_linux_ktime_leaf_checks.py --component kstrto32 --output "$(TIME64_NATIVE_WORK)/kstrto32-source")

test-linux-time64-hweight-source:
	$(call time64_alias_logged,hweight-source,tools/run_linux_ktime_leaf_checks.py --component hweight --output "$(TIME64_NATIVE_WORK)/hweight-source")

test-linux-time64-kstrtobool-source:
	$(call time64_alias_logged,kstrtobool-source,tools/run_linux_ktime_leaf_checks.py --component kstrtobool --output "$(TIME64_NATIVE_WORK)/kstrtobool-source")

build-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py build --component "$(TIME64_NATIVE_COMPONENT)" --core-compiler "$(TIME64_NATIVE_CORE_COMPILER)" --disjoint-compiler-dir "$(TIME64_NATIVE_DISJOINT_DIR)" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-build"

run-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py run --build-report "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-build/report.json" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-host"

verify-linux-time64-native:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/linux_time64_native.py verify --report "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-host/report.json" --output "$(TIME64_NATIVE_WORK)/$(TIME64_NATIVE_COMPONENT)-replay"

check-linux-time64-alias-controls:
	$(call time64_alias_logged,readonly-alias-models,tools/run_linux_time64_alias_models.py)
	$(call time64_alias_logged,readonly-alias-controls,tests/test_linux_time64_native_alias.py)

qualify-linux-time64-alias:
	$(call time64_alias_logged,readonly-alias-native,tests/linux_time64_native_alias.py qualify --core-compiler "$(TIME64_NATIVE_CORE_COMPILER)" --disjoint-compiler-dir "$(TIME64_NATIVE_DISJOINT_DIR)" --output "$(TIME64_ALIAS_NATIVE_OUTPUT)")

verify-linux-time64-alias:
	$(call time64_alias_logged,readonly-alias-replay,tests/linux_time64_native_alias.py verify --report "$(TIME64_ALIAS_NATIVE_OUTPUT)/report.json" --output "$(TIME64_ALIAS_REPLAY_OUTPUT)")

check-linux-time64-predicates-protected-controls:
	$(call time64_alias_logged,predicates-protected-controls,tests/test_linux_time64_predicates_protected_native.py)

qualify-linux-time64-predicates-protected:
	$(call time64_alias_logged,predicates-protected-native,tests/linux_time64_predicates_protected_native.py qualify --build-report "$(TIME64_NATIVE_WORK)/predicates-build/report.json" --output "$(TIME64_PREDICATES_PROTECTED_OUTPUT)")

verify-linux-time64-predicates-protected:
	$(call time64_alias_logged,predicates-protected-replay,tests/linux_time64_predicates_protected_native.py verify --report "$(TIME64_PREDICATES_PROTECTED_OUTPUT)/report.json" --output "$(TIME64_PREDICATES_PROTECTED_REPLAY)")

# The original 27 component routes retain their existing recipes.
.PHONY: check-linux-bitmap-native-controls qualify-linux-bitmap-native

check-linux-bitmap-native-controls:
	"$(TIME64_NATIVE_PYTHON)" -I -S -B tests/test_linux_bitmap_native_integration.py

qualify-linux-bitmap-native: check-linux-bitmap-native-controls
	@set -eu; for component in bitmap_pos_to_ord bitmap_replace; do \
	  $(MAKE) --no-print-directory -f tools/linux_time64_native.mk build-linux-time64-native TIME64_NATIVE_COMPONENT="$$component"; \
	  $(MAKE) --no-print-directory -f tools/linux_time64_native.mk run-linux-time64-native TIME64_NATIVE_COMPONENT="$$component"; \
	  $(MAKE) --no-print-directory -f tools/linux_time64_native.mk verify-linux-time64-native TIME64_NATIVE_COMPONENT="$$component"; \
	done

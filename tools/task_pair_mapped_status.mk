# Explicit version-two task-pair campaign; all original providers are preserved.
PYTHON ?= python3
HEPTA_COMPILER ?=
HEPTA_LINK_DISJOINT_COMPILER_DIR ?=
QEMU ?= qemu-system-x86_64
TASK_PAIR_MAPPED_STATUS_OUTPUT ?= build/task-pair-mapped-status
.PHONY: test-task-pair-mapped-status

test-task-pair-mapped-status:
	@test -n "$(HEPTA_COMPILER)" && test -n "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" || { echo 'Set both released compiler paths.' >&2; exit 1; }
	@test ! -e "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)" || { echo 'Use a fresh output directory.' >&2; exit 1; }
	@mkdir -p "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)"
	$(PYTHON) -I -S -B tests/task_pair_mapped_status_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_task_pair_mapped_status_host.py \
	  --native-report "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/native/report.json" \
	  --output "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/host"
	$(PYTHON) -I -S -B tests/task_pair_mapped_status_guest_build_support.py \
	  --native-report "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/native/report.json" \
	  --output "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/images"
	$(PYTHON) -I -S -B tests/test_task_pair_mapped_status_guest.py --prepare-only \
	  --image-report "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/images/report.json" \
	  --output "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/prepared"
	$(PYTHON) -I -S -B tests/test_task_pair_mapped_status_guest.py \
	  --image-report "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/images/report.json" \
	  --qemu-binary "$(QEMU)" --output "$(TASK_PAIR_MAPPED_STATUS_OUTPUT)/guest"

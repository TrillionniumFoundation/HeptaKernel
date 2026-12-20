# Bounded task authority and disjoint initial-pool behavior with original providers.
# Every run requires a fresh output directory; previous evidence is never replaced.
TASK_LIFECYCLE_TEST_OUTPUT ?= build/task-lifecycle-native
DEFAULT_TASK_AUTHORITY_TEST_OUTPUT ?= $(TASK_LIFECYCLE_TEST_OUTPUT)/authority
DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT ?= $(TASK_LIFECYCLE_TEST_OUTPUT)/pool-pair
TASK_PAIR_NORMAL_TEST_OUTPUT ?= build/task-pair-normal
TASK_DOMAIN_TEST_OUTPUT ?= build/task-domain-native
DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT ?= $(TASK_DOMAIN_TEST_OUTPUT)/owner
DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT ?= $(TASK_DOMAIN_TEST_OUTPUT)/paging

.PHONY: test-task-lifecycle-native test-native-default-task-authority test-native-default-task-pool-pair
.PHONY: test-task-pair-normal
.PHONY: test-task-domain-native test-native-default-task-domain-owner test-native-default-task-domain-paging

test-task-lifecycle-native: test-native-default-task-authority test-native-default-task-pool-pair

test-native-default-task-authority: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_AUTHORITY_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_authority.py --prepare-only \
	  --output "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/prepared" \
	  > "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_authority_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_authority.py \
	  --native-report "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/host" \
	  > "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_AUTHORITY_TEST_OUTPUT)/host/report.json"

test-native-default-task-pool-pair: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_pool_pair.py --prepare-only \
	  --output "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/prepared" \
	  > "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_pool_pair_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_pool_pair.py \
	  --native-report "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/host" \
	  > "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_POOL_PAIR_TEST_OUTPUT)/host/report.json"

# The complete normal lifecycle fixture owns separate images and retained resources.
# A PASS here does not enable two-task scheduling in the default disk-init image.
test-task-pair-normal: check-compiler | build
	@test ! -e "$(TASK_PAIR_NORMAL_TEST_OUTPUT)" || { echo 'Use a fresh TASK_PAIR_NORMAL_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(TASK_PAIR_NORMAL_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_task_pair_qmp_stdio.py \
	  --output "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/qmp-stdio"
	$(PYTHON) -I -S -B tests/task_pair_authority_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/task_pair_normal_guest_build_support.py \
	  --native-report "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/native/report.json" \
	  --output "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/images"
	$(PYTHON) -I -S -B tests/test_task_pair_normal_guest.py --prepare-only \
	  --image-report "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/images/report.json" \
	  --output "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/prepared"
	@qemu=$$(command -v "$(QEMU)") || { echo 'Set QEMU to the qualified emulator.' >&2; exit 1; }; \
	  $(PYTHON) -I -S -B tests/test_task_pair_normal_guest.py \
	    --image-report "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/images/report.json" \
	    --qemu-binary "$$qemu" --output "$(TASK_PAIR_NORMAL_TEST_OUTPUT)/host-observation"

# Versioned domains retain their own identity and exact owner set. These targets
# never reinterpret a domain as an old full-window pool or claim record.
test-task-domain-native: test-native-default-task-domain-owner test-native-default-task-domain-paging

test-native-default-task-domain-owner: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_domain_owner.py --prepare-only \
	  --output "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/prepared" \
	  > "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_domain_owner_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_domain_owner.py \
	  --native-report "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/host" \
	  > "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_DOMAIN_OWNER_TEST_OUTPUT)/host/report.json"

test-native-default-task-domain-paging: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_domain_paging.py --prepare-only \
	  --output "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/prepared" \
	  > "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_domain_paging_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_domain_paging.py \
	  --native-report "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/host" \
	  > "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_DOMAIN_PAGING_TEST_OUTPUT)/host/report.json"

# Versioned VM consumers use the exact current owner/paging graph. The aggregate
# behavior target runs one journal writer at a time, even when make uses -j.
TASK_DOMAIN_VM_TEST_OUTPUT ?= build/task-domain-vm-native
DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT ?= $(TASK_DOMAIN_VM_TEST_OUTPUT)/state
DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT ?= $(TASK_DOMAIN_VM_TEST_OUTPUT)/request
DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT ?= $(TASK_DOMAIN_VM_TEST_OUTPUT)/transition
DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT ?= $(TASK_DOMAIN_VM_TEST_OUTPUT)/workspace-memory
DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT ?= $(TASK_DOMAIN_VM_TEST_OUTPUT)/workspace-mapping

.PHONY: compile-task-domain-vm-native test-task-domain-vm-native compile-native-default-task-workspace-memory
.PHONY: test-native-default-task-workspace-memory
.PHONY: compile-native-default-task-workspace-mapping test-native-default-task-workspace-mapping
.PHONY: compile-native-default-task-domain-vm-state test-native-default-task-domain-vm-state
.PHONY: compile-native-default-task-domain-vm-request test-native-default-task-domain-vm-request
.PHONY: compile-native-default-task-domain-vm-transition test-native-default-task-domain-vm-transition

compile-task-domain-vm-native: compile-native-default-task-domain-vm-state compile-native-default-task-domain-vm-request compile-native-default-task-domain-vm-transition compile-native-default-task-workspace-memory compile-native-default-task-workspace-mapping

test-task-domain-vm-native:
	$(MAKE) test-native-default-task-domain-vm-state
	$(MAKE) test-native-default-task-domain-vm-request
	$(MAKE) test-native-default-task-domain-vm-transition
	$(MAKE) test-native-default-task-workspace-memory
	$(MAKE) test-native-default-task-workspace-mapping

compile-native-default-task-domain-vm-state: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/default_task_domain_vm_state_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/native"

test-native-default-task-domain-vm-state: compile-native-default-task-domain-vm-state
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_state.py --prepare-only \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/prepared" > "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_state.py \
	  --native-report "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/native/report.json" --prepared "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_DOMAIN_VM_STATE_TEST_OUTPUT)/host/report.json"

compile-native-default-task-domain-vm-request: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/default_task_domain_vm_request_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/native"

test-native-default-task-domain-vm-request: compile-native-default-task-domain-vm-request
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_request.py --prepare-only \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/prepared" > "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_request.py \
	  --native-report "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/native/report.json" --prepared "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_DOMAIN_VM_REQUEST_TEST_OUTPUT)/host/report.json"

compile-native-default-task-domain-vm-transition: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/default_task_domain_vm_transition_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/native"

test-native-default-task-domain-vm-transition: compile-native-default-task-domain-vm-transition
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_transition.py --prepare-only \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/prepared" > "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/test_default_task_domain_vm_transition.py \
	  --native-report "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/native/report.json" --prepared "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/host.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_DOMAIN_VM_TRANSITION_TEST_OUTPUT)/host/report.json"

# This workspace target admits data and checks native structure; it does not run
# the workspace subject or activate a physical mapping.
compile-native-default-task-workspace-memory: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/default_task_workspace_memory_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/native"

# Prepare the independent ordinary-RAM expectations before building the subject.
# This target qualifies data admission, not active physical-memory ownership.
test-native-default-task-workspace-memory: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_memory.py --prepare-only \
	  --output "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/prepared" > "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_workspace_memory_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_memory.py \
	  --native-report "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/host.stdout"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_memory.py --replay-only \
	  --output "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/replay.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_WORKSPACE_MEMORY_TEST_OUTPUT)/host/report.json"

# The complete mapping graph retains the original five provider objects and
# fixed stack policy. Boot-layout assembly compares relocatable data only.
compile-native-default-task-workspace-mapping: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/default_task_workspace_mapping_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/native"

# Prepare all independent expectations before the fresh strict build, retain
# every actual call, then separately replay the complete saved journals.
test-native-default-task-workspace-mapping: check-compiler | build
	@test ! -e "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)" || { echo 'Use a fresh DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT.' >&2; exit 1; }
	@mkdir -p "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_mapping.py --prepare-only \
	  --output "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/prepared" > "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/prepare.stdout"
	$(PYTHON) -I -S -B tests/default_task_workspace_mapping_build_support.py \
	  --core-compiler "$(HEPTA_COMPILER)" \
	  --views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
	  --disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/native"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_mapping.py \
	  --native-report "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/native/report.json" \
	  --prepared "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/prepared" \
	  --output "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/host.stdout"
	$(PYTHON) -I -S -B tests/test_default_task_workspace_mapping.py --replay-only \
	  --output "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/host" > "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/replay.stdout"
	@$(PYTHON) -c 'import json,sys; from pathlib import Path; r=json.loads(Path(sys.argv[1]).read_bytes()); print(json.dumps({k:r[k] for k in ("schema","status","actual_subject_calls","host_qualified","runtime_qualified","guest_executions")}))' "$(DEFAULT_TASK_WORKSPACE_MAPPING_TEST_OUTPUT)/host/report.json"

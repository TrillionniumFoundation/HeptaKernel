# Separate CAS32 provider; never changes the default kernel toolchain.
PYTHON ?= python3
CAS32_UPSTREAM_ROOT ?=
CAS32_SEED_COMPILER_DIR ?=
CAS32_SEED_QUALIFICATION_ROOT ?=
CAS32_OUTPUT ?=
CAS32_PROVIDER ?=

.DEFAULT_GOAL := help
.PHONY: help author qualify check-compiler data-controls

help:
	@printf '%s\n' \
	  'author: pinned upstream Python sources -> new candidate source directory' \
	  'qualify: original qualified kernel seed -> new independent CAS32 provider' \
	  'check-compiler: pure readback of a complete retained CAS32 provider' \
	  'data-controls: synthetic ELF/readback checks and Python optimization guards'

author:
	@test -n "$(CAS32_UPSTREAM_ROOT)" -a -n "$(CAS32_OUTPUT)"
	$(PYTHON) -I -B tools/author_hia_kernel_cas32_v1.py \
	  --upstream-root "$(CAS32_UPSTREAM_ROOT)" --output "$(CAS32_OUTPUT)"

qualify:
	@test -n "$(CAS32_UPSTREAM_ROOT)" -a -n "$(CAS32_SEED_COMPILER_DIR)" \
	  -a -n "$(CAS32_SEED_QUALIFICATION_ROOT)" -a -n "$(CAS32_OUTPUT)"
	$(PYTHON) -I -B tools/qualify_hia_kernel_cas32_v1.py \
	  --upstream-root "$(CAS32_UPSTREAM_ROOT)" \
	  --compiler-dir "$(CAS32_SEED_COMPILER_DIR)" \
	  --qualification-root "$(CAS32_SEED_QUALIFICATION_ROOT)" \
	  --output "$(CAS32_OUTPUT)"

check-compiler:
	@test -n "$(CAS32_PROVIDER)"
	$(PYTHON) -I -B tools/qualify_hia_kernel_cas32_v1.py \
	  --check-compiler "$(CAS32_PROVIDER)"

data-controls:
	@test -n "$(CAS32_OUTPUT)"
	$(PYTHON) -I -B tests/test_kernel_cas32_qualifier_data_v1.py "$(CAS32_OUTPUT)"

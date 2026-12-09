# SPDX-License-Identifier: GPL-2.0-only
# Native HIA readv/writev composition over the unchanged canonical providers.
HEPTA_LINK_DISJOINT_COMPILER_DIR ?= $(dir $(patsubst %/,%,$(HEPTA_LINK_SUBVIEWS_COMPILER_DIR)))link-disjoint-compiler
NATIVE_VFS_IOVEC_BUILD_OUTPUT ?= build/native-vfs-iovec-build
NATIVE_VFS_IOVEC_OUTPUT ?= build/native-vfs-iovec

.PHONY: build-native-vfs-iovec test-native-vfs-iovec
build-native-vfs-iovec:
	python3 -I -S -B tools/build_hia_vfs_iovec.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_IOVEC_BUILD_OUTPUT)"

test-native-vfs-iovec:
	python3 -I -S -B tests/test_x86_vfs_iovec_syscalls.py \
		--disjoint-compiler-dir "$(HEPTA_LINK_DISJOINT_COMPILER_DIR)" \
		--views-compiler-dir "$(HEPTA_LINK_VIEWS_COMPILER_DIR)" \
		--core-compiler "$(HEPTA_COMPILER)" \
		--output "$(NATIVE_VFS_IOVEC_OUTPUT)"


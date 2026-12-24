/* SPDX-License-Identifier: GPL-2.0-only
 * Reuse the exact proven six-word transport. The original default link-views
 * provider keeps its real public symbol and machine text. Candidate name is
 * separate, never selected by the existing disk-init graph.
 */
#define f0 candidate_native_disk_init_pmm_pages
#define default_pmm_core_f0 native_disk_init_pmm_pages
#include "default_pmm_serialized_entry_v1.S"

# Original Linux claim and steal metadata prefixes

Exact selected Linux 7.3.4 mm/page_alloc.c prefixes of __rmqueue_claim and
__rmqueue_steal stop immediately before the original get_page_from_free_area
call. The original CONFIG_ZONE_DMA32 definition of ALLOC_NOFRAGMENT
is selected from mm/page_alloc.h. Full original Git blob identities, exact
excerpt identities and upstream SPDX copyright/license are recorded in
the base and route source locks; see original Linux COPYING material.

The C fixture runs this actual original control flow on a local list
emptiness snapshot and returns a metadata candidate/order or stop reason.
It may invoke either original C or the actual HIA fallback predicate,
but never calls any of the original effectful allocation/movement helpers.

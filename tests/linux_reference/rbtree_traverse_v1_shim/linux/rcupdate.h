/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_RB_HOST_RCUPDATE_H
#define HEPTA_RB_HOST_RCUPDATE_H
#include <linux/compiler.h>
/* Host-only serial declarations. No RCU/concurrency qualification is claimed. */
#define rcu_assign_pointer(p,v) WRITE_ONCE(p,v)
#define rcu_dereference_raw(p) READ_ONCE(p)
#endif

/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_EXPORT_H
#define HEPTA_CMDLINE_HELPERS_EXPORT_H
/* Ordinary host compilation emits no kernel export tables. */
#define EXPORT_SYMBOL(symbol)
#define EXPORT_SYMBOL_GPL(symbol)
#endif

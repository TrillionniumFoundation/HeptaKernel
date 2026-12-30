/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEPTA_GLOB_MODULE_H
#define HEPTA_GLOB_MODULE_H
#if !defined(MODULE) || MODULE != 1
#error "This fixture selects the original MODULE metadata branch"
#endif
#include <linux/compiler.h>
#include <linux/stringify.h>
#include "../../glob_v1_regions/linux-static-assert.h"
#include "../../glob_v1_regions/linux-module-prefix.h"
#include "../../glob_v1_regions/linux-module-info.h"
#include "../../glob_v1_regions/linux-module-file.h"
#include "../../glob_v1_regions/linux-module-license.h"
#include "../../glob_v1_regions/linux-module-description.h"
#endif

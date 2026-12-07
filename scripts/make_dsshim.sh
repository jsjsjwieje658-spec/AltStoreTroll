#!/bin/sh
# Recreate the minimal Darwin shim used by scripts/engine_syntax_check.py on
# Linux (the sandbox recycle wipes /tmp, so re-run this before the checker).
# Only the Mach types ds_common.h references are needed — the mach_vm_* function
# declarations live in ds_common.h itself.
set -e
mkdir -p /tmp/dsshim/mach /tmp/dsshim/sys
cat > /tmp/dsshim/mach/mach.h <<'EOF'
#ifndef DSSHIM_MACH_H
#define DSSHIM_MACH_H
#include <stdint.h>
typedef int kern_return_t;
typedef void *vm_map_t;
typedef uint64_t mach_vm_address_t;
typedef uint64_t mach_vm_size_t;
typedef uint64_t mach_vm_offset_t;
typedef void *mem_entry_name_port_t;
typedef uint64_t memory_object_offset_t;
typedef int vm_prot_t;
typedef unsigned int vm_inherit_t;
typedef int boolean_t;
#endif
EOF
cat > /tmp/dsshim/sys/syslimits.h <<'EOF'
#ifndef DSSHIM_SYSLIMITS_H
#define DSSHIM_SYSLIMITS_H
#include <limits.h>
#endif
EOF
cat > /tmp/dsshim/sys/sysctl.h <<'EOF'
#ifndef DSSHIM_SYSCTL_H
#define DSSHIM_SYSCTL_H
#include <stddef.h>
int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, const void *newp, size_t newlen);
#endif
EOF
echo "shim ready: /tmp/dsshim"

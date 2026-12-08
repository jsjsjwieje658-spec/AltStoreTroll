//
//  ds_chain.h — the verified self-chain: socket → thread → proc_ro → proc → task → pmap.
//

#ifndef DS_CHAIN_H
#define DS_CHAIN_H

#include "ds_common.h"
#include "ds_offsets.h"

typedef struct ds_chain_result {
    uint64_t self_proc;
    uint64_t self_proc_ro;   // 0 on pre-split builds (iOS < 15.2)
    uint64_t self_task;
    uint64_t self_pmap;
    uint64_t kernel_pmap;    // translation root owner (kernel_task's pmap)
    uint64_t kernel_pmap_root; // the root VA the kernel pmap uses (its tte)
    uint64_t bias;           // APERTURE bias (VA-PA) — the self pair's constant the walk uses
    char     geometry[32];   // which page-table geometry proved ("subPageL1-16k" / "fullL1-16k")
} ds_chain_result;

/// Resolve the full chain for THIS process. Every hop is verified against a kernel
/// invariant before the next hop uses it (back-reference or known value). The
/// t_ro / task.map / map.pmap candidates are tried in order; a wrong candidate costs
/// safe reads only. Returns 0 on success.
int ds_chain_resolve(const ds_branch *branch, uint64_t kernel_base, ds_chain_result *out);

#endif /* DS_CHAIN_H */

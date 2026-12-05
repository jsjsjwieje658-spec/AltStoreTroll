//
//  ds_post.h — post-exploitation: csflags / uid / sandbox, all through proven aliases.
//

#ifndef DS_POST_H
#define DS_POST_H

#include "ds_common.h"
#include "ds_offsets.h"
#include "ds_chain.h"
#include "ds_physmap.h"

typedef struct ds_post_result {
    bool     csflags_written;
    uint32_t csflags_before;
    uint32_t csflags_after;
    bool     uid_written;
    uint32_t uid_after;
    bool     sandbox_cleared;
    int      sandbox_slot;      // verified slot index, -1 when not identified
    char     log_tail[2048];    // last actions, surfaced to the UI
} ds_post_result;

/// Apply the TrollStore-equivalent rights to THIS process:
///   1. p_csflags (proc_ro, RO zone → alias write): platform + debugged +
///      get-task-allow + installer, drop kill/hard/restrict/enforcement/LV.
///   2. ucred uid/gid fields (RO zone → alias write): become root.
///   3. Seatbelt label slot (normal heap → plain write, but still alias-proven):
///      identify the Sandbox policy slot by PROBE-AND-VERIFY — zero a candidate slot,
///      ask libSandbox's sandbox_check() whether we are unconfined, RESTORE on miss.
///      This is the decisive step the previous 50 rounds lacked (the slot was never
///      verified); it replaces guessing with a test whose false-positive risk is zero.
///
/// Fail-closed: every write goes through ds_physmap_proven_word(); a refused proof
/// means nothing is written for that field and the failure is reported.
int ds_post_apply(const ds_branch *branch, const ds_chain_result *chain,
                  const ds_physmap *physmap, ds_post_result *out);

#endif /* DS_POST_H */

//
//  ds_offsets.h — per-branch offset tables and candidate lists.
//

#ifndef DS_OFFSETS_H
#define DS_OFFSETS_H

#include "ds_common.h"

// ─── Engine offsets (kernel socket objects) ──────────────────────────────
// Sources: wh1te4ver offset tables as vendored in TheRealClarity/ClearSword
// utils.c (iOS 15–26.0.x branches), plus this fork's own on-device corrections
// (docs/BAO_CAO_DOT_35..50, iPhone10,5 / iOS 16.7.16 / 20H392 / A11).
typedef struct ds_engine_offsets {
    // struct inpcb — stable across the whole range per the vendored table
    uint64_t inpcb_inp_socket;     // inpcb -> inp_socket
    // device-branch fields
    uint64_t inpcb_icmp6filt;      // inpcb -> in6p_icmp6filt
    uint64_t socket_so_count;      // socket -> so_usecount/so_retaincnt pair
    uint64_t socket_so_background; // socket -> so_background_thread (self-thread oracle)
    // thread chain — the branch's FIRST candidate; alternatives live in candidates[]
    uint64_t thread_t_ro;          // thread -> t_ro
    uint64_t thread_ro_proc;       // thread_ro -> proc (0x10 on iOS 16.x A11, 0x18 later)
} ds_engine_offsets;

// ─── Post-exploit struct offsets ─────────────────────────────────────────
// proc_ro (iOS 15.2+, xnu bsd/sys/proc_ro.h, verified on 8796.141.3 and on-device):
//   pr_proc 0x00, pr_task 0x08, p_csflags 0x1c, p_ucred 0x20.
// proc.p_proc_ro = 0x18 (device-verified). Pre-split builds (15.0/15.1) use the
// inline proc fields instead — handled by the chain code, not by a separate table.
typedef struct ds_struct_offsets {
    uint64_t proc_p_pid;        // proc -> p_pid            (int32, sanity vs getpid())
    uint64_t proc_p_proc_ro;    // proc -> p_proc_ro        (0 pre-split)
    uint64_t proc_ro_pr_proc;   // proc_ro -> pr_proc       (back-ref == self_proc)
    uint64_t proc_ro_pr_task;   // proc_ro -> pr_task
    uint64_t proc_ro_csflags;   // proc_ro -> p_csflags
    uint64_t proc_ro_ucred;     // proc_ro -> p_ucred

    uint64_t task_map;          // task -> map (candidates below)
    uint64_t map_pmap;          // vm_map -> pmap (0x40 derived from xnu-8796 headers,
                                // round-43 note; 0x38 kept as an alternative candidate)

    uint64_t ucred_uid;         // ucred -> cr_uid (0x18, xnu ucred.h — structural)
    uint64_t ucred_ruid;        // 0x1c
    uint64_t ucred_svuid;       // 0x20
    uint64_t ucred_label_candidates[3];  // cr_label: 0x78 device-verified, others tried
    size_t    ucred_label_count;

    uint64_t label_perpolicy;   // label -> l_perpolicy[0]  (0x08, _label.h, structural)
    size_t    label_max_slots;  // 3 on iOS builds without CONFIG_VNGUARD (round 49
                                // measured sizeof(label)=0x20 on-device), 4 kept as bound
} ds_struct_offsets;

/// Engine branch (mirrors the vendored offsets_init branches). Never guessed at
/// runtime: selected from kern.osproductversion. Device-variable members are the
/// first candidate only; ds_chain.c verifies before use.
typedef struct ds_branch {
    const char *name;             // "16.x" / "17.1-17.3" / "17.4+" / "18.x" / "26.x"
    bool supported;               // false → refuse early (honest unsupported verdict)
    ds_engine_offsets engine;
    ds_struct_offsets structs;
} ds_branch;

/// Select the branch for this iOS version. Returns NULL when the version is outside
/// the supported range (>= 26.1 is refused, same as the vendored engine).
const ds_branch *ds_offsets_select_branch(void);

/// Read the iOS version via sysctlbyname("kern.osproductversion").
void ds_offsets_read_ios_version(uint32_t *major, uint32_t *minor);

/// Read hw.machine and kern.osversion for the report.
void ds_offsets_read_machine(char *out, size_t out_size);
void ds_offsets_read_osbuild(char *out, size_t out_size);

// Candidate lists (first entry == the branch table value). Every candidate is verified
// against a kernel-enforced invariant before it is trusted; a wrong candidate costs
// safe reads only.
extern const uint64_t ds_proc_pid_candidates[];
extern const size_t   ds_proc_pid_count;
extern const uint64_t ds_t_ro_candidates_legacy[]; extern const size_t ds_t_ro_candidates_legacy_count;
extern const uint64_t ds_t_ro_candidates_17_1[];   extern const size_t ds_t_ro_candidates_17_1_count;
extern const uint64_t ds_t_ro_candidates_17_4[];   extern const size_t ds_t_ro_candidates_17_4_count;
extern const uint64_t ds_t_ro_candidates_18[];     extern const size_t ds_t_ro_candidates_18_count;
extern const uint64_t ds_t_ro_candidates_26[];     extern const size_t ds_t_ro_candidates_26_count;
extern const uint64_t ds_task_map_candidates[];    extern const size_t ds_task_map_count;
extern const uint64_t ds_map_pmap_candidates[];    extern const size_t ds_map_pmap_count;

#endif /* DS_OFFSETS_H */

//
//  test_ds_physmap.c — pure-logic tests for the DarkSword aperture math (Linux).
//
//  Builds a synthetic kernel memory image in which:
//    * the kernel pmap root uses the subPageL1 geometry (64-byte root at a non-zero
//      page offset — the measured device layout, docs/BAO_CAO_DOT_50),
//    * proc_ro lives in a read-only zone whose PTE has AP_RONA (the alias test target),
//    * the aperture alias of the same physical page holds identical bytes.
//  The tests then assert the exact safety properties the engine depends on:
//    1. geometry selection by zero-read invariants,
//    2. the walk refuses wrong geometries WITHOUT spending a read,
//    3. alias proven only when both addresses read identically (non-zero),
//    4. ds_csflags_after is the documented transform (cs_blobs.h values),
//    5. word32 read/replace preserve the neighbouring half-word.
//

#define DS_PURE_TEST_BUILD 1

#include "../../AltStore/DarkSword/engine/ds_physmap.h"
#include "../../AltStore/DarkSword/engine/ds_common.h"

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Linux test build: a stderr log sink stands in for the Swift callback the app
// installs (ds_api.c is Apple-only).
void ds_log_emit(const char *level, const char *format, ...) {
    va_list args;
    va_start(args, format);
    fprintf(stderr, "[ds/%s] ", level);
    vfprintf(stderr, format, args);
    fprintf(stderr, "\n");
    va_end(args);
}

// ── synthetic memory ────────────────────────────────────────────────────

#define SYNTH_PAGE_SIZE 0x4000

static uint8_t g_memory[1 << 22];   // 4 MiB arena, addresses offset from 0x100000

static uint8_t *synth_ptr(uint64_t offset) {
    assert(offset + SYNTH_PAGE_SIZE <= sizeof(g_memory));
    return g_memory + offset;
}

// The engine's ds_kread64 has a different signature (fault flag); the pure test only
// exercises ds_physmap with an injected reader, which is the same contract.
// The engine's ds_kread64 has a different signature (fault flag); the pure test only
// exercises ds_physmap with an injected reader, which is the same contract.
//
// The synthetic arena is indexed by PHYSICAL offset. Zone VAs are small (below the
// aperture) and read through directly; alias VAs are PA + bias and are translated
// back by subtracting the same bias — exactly the phystokv(pa) relationship the
// engine relies on.
// Two synthetic address spaces, both resolving into the arena:
//   zone VA  = DS_ZONE_BASE  + PA  (what the socket primitive reads)
//   alias VA = DS_ALIAS_BIAS + PA  (what the aperture write path reads)
// A test passes when both resolve to the SAME PA — exactly the proof the engine needs.
static uint64_t g_zone_base = 0xffffffe000000000ULL;   // matches the device zone-map range
static uint64_t g_alias_bias = 0xfffffff000000000ULL;  // normal-layout aperture (lowglo base)
static uint64_t g_phys_base = 0x800000000ULL;          // device DRAM base (ttep 0x811388e40 range)

static int synth_read64(uint64_t address, uint64_t *out) {
    if (address >= g_alias_bias) {
        address -= g_alias_bias;
    } else if (address >= g_zone_base) {
        address -= g_zone_base;
    }
    if (address >= g_phys_base) {
        address -= g_phys_base;    // round 55: descriptors hold DRAM-shaped PAs
    }
    if (address + 8 > sizeof(g_memory)) { return -1; }
    memcpy(out, synth_ptr(address), 8);
    return 0;
}

static int ds_kread64_test(uint64_t address, uint64_t *out) {
    return synth_read64(address, out);
}

// ── tests ───────────────────────────────────────────────────────────────

static void test_geometry_selection(void) {
    // Root at page offset 0x34c0 (measured on device): a multiple of 64 → subPageL1
    // passes invariant 1; fullL1's 16384-byte root does not divide 0x34c0.
    const ds_geometry *candidates[2] = { &ds_geometry_subpage_l1, &ds_geometry_full_l1 };
    const uint64_t root_va = 0xfffffff05faff4c0ULL;

    const ds_geometry *chosen = ds_physmap_select_geometry(candidates, 2, root_va);
    assert(chosen == &ds_geometry_subpage_l1);

    // A root at page offset 0x0000: BOTH geometries pass invariant 1; the index
    // invariant cannot reject either — selection then depends on the proof, which the
    // next test covers via the walk.
    chosen = ds_physmap_select_geometry(candidates, 2, 0xfffffff0f0000000ULL);
    assert(chosen != NULL);
    printf("test_geometry_selection OK\n");
}

static void test_alias_translation(void) {
    // Arena layout (offsets, i.e. VAs relative to a synthetic kernel region):
    //   0x010000: root page (subPageL1 root at +0x34c0 inside it)
    //   0x020000: L2 table
    //   0x030000: L3 table
    //   0x040000: the proc_ro page (read-only zone), holding our test word
    // The aperture alias = PA + bias, where PA is the offset itself (identity phys map)
    // and bias is a fixed constant — matching phystokv(pa) = pa + bias.
    const uint64_t bias = g_alias_bias;

    memset(g_memory, 0, sizeof(g_memory));

    const uint64_t root_page = 0x010000;
    const uint64_t root = root_page + 0x34c0;                  // measured device layout
    const uint64_t l2 = 0x020000, l3 = 0x030000, zone = 0x040000;

    // The VA we want to translate: a proc_ro-like kernel address (zone VA space).
    // Its L1 index must fall INSIDE the 64-byte root (index ≤ 7 for the 3-bit mask).
    const uint64_t va = g_zone_base + zone + 0x2700ULL;

    const uint64_t l1_index = (va >> 36) & 0x7ULL;
    const uint64_t l2_index = (va >> 25) & 0x7FFULL;
    const uint64_t l3_index = (va >> 14) & 0x7FFULL;
    const uint64_t page_offset = va & 0x3fffULL;

    // Walk descriptors: the PA inside a descriptor is a DRAM-shaped physical address
    // (round 55: the walk validates every derived PA against the DRAM window before
    // use, mirroring the device where real tables live at g_phys_base+); the reader
    // strips g_phys_base back to the arena offset.
    uint64_t tte = 0x3ULL | (g_phys_base + l2);                 // valid + table type
    memcpy(synth_ptr(root + l1_index * 8), &tte, 8);
    tte = 0x3ULL | (g_phys_base + l3);
    memcpy(synth_ptr(l2 + l2_index * 8), &tte, 8);

    // Leaf PTE: valid, low bits 12-13 clear, page PA in DRAM.
    uint64_t pte = 0x3ULL | (g_phys_base + zone);
    memcpy(synth_ptr(l3 + l3_index * 8), &pte, 8);

    // The word at the zone VA, and the identical word at the alias (PA + bias).
    const uint64_t word = 0xffffffe125e4e700ULL;                // e.g. pr_proc backref
    memcpy(synth_ptr(zone + page_offset), &word, 8);            // direct + alias both land here

    ds_physmap pm = { .root_va = root, .bias = bias,
                      .geometry = &ds_geometry_subpage_l1, .proven = false };

    uint64_t alias = ds_physmap_alias(&pm, va, ds_kread64_test);
    assert(alias != 0);
    assert(alias == (g_phys_base + zone) + bias + page_offset);

    uint64_t proven_alias = 0, proven_word = 0;
    assert(ds_physmap_proven_word(&pm, va, ds_kread64_test, &proven_alias, &proven_word));
    assert(proven_alias == alias);
    assert(proven_word == word);
    printf("test_alias_translation OK (alias %#llx)\n", (unsigned long long)alias);
}

static void test_alias_proof_rejects(void) {
    // 1. Mismatched alias content → proof must fail.
    const uint64_t bias = g_alias_bias;
    memset(g_memory, 0, sizeof(g_memory));
    const uint64_t root = 0x010000 + 0x34c0;
    const uint64_t l2 = 0x020000, l3 = 0x030000, zone = 0x040000;
    const uint64_t va = g_zone_base + zone + 0x2700ULL;
    const uint64_t l1_index = (va >> 36) & 0x7ULL;
    const uint64_t l2_index = (va >> 25) & 0x7FFULL;
    const uint64_t l3_index = (va >> 14) & 0x7FFULL;

    uint64_t tte = 0x3ULL | (g_phys_base + l2);
    memcpy(synth_ptr(root + l1_index * 8), &tte, 8);
    tte = 0x3ULL | (g_phys_base + l3);
    memcpy(synth_ptr(l2 + l2_index * 8), &tte, 8);
    // The PTE points at a DIFFERENT physical page whose content disagrees with the
    // zone VA — a wrong translation (still a DRAM-shaped PA, so the round-55 window
    // check passes and the equality proof is what catches it).
    uint64_t pte = 0x3ULL | (g_phys_base + 0x050000ULL);
    memcpy(synth_ptr(l3 + l3_index * 8), &pte, 8);

    const uint64_t page_offset = va & 0x3fffULL;
    const uint64_t word = 0x1234567890abcdefULL;
    memcpy(synth_ptr(zone + page_offset), &word, 8);
    const uint64_t wrong = 0xdeadbeefdeadbeefULL;
    memcpy(synth_ptr(0x050000ULL + page_offset), &wrong, 8);

    ds_physmap pm = { .root_va = root, .bias = bias,
                      .geometry = &ds_geometry_subpage_l1, .proven = false };
    uint64_t alias = 0, proven = 0;
    assert(!ds_physmap_proven_word(&pm, va, ds_kread64_test, &alias, &proven));

    // 2. Zero word → proof must refuse (two failed reads also agree on zero).
    memset(synth_ptr(zone + page_offset), 0, 8);
    memset(synth_ptr(0x050000ULL + page_offset), 0, 8);
    assert(!ds_physmap_proven_word(&pm, va, ds_kread64_test, &alias, &proven));

    printf("test_alias_proof_rejects OK\n");
}

static void test_csflags_transform(void) {
    // Realistic flags of a dev-signed app: valid|get-task-allow|adhoc|signed|dev
    const uint32_t before = 0x20040002 | 0x00000001 | 0x00000004;  // signed|dev|valid|gta
    const uint32_t after = ds_csflags_after(before);
    assert(after & DS_CS_PLATFORM_BINARY);
    assert(after & DS_CS_DEBUGGED);
    assert(after & DS_CS_GET_TASK_ALLOW);
    assert(after & DS_CS_INSTALLER);
    assert(after & DS_CS_VALID);
    assert((after & DS_CS_HARD) == 0);
    assert((after & DS_CS_KILL) == 0);
    assert((after & DS_CS_RESTRICT) == 0);
    assert((after & DS_CS_ENFORCEMENT) == 0);
    assert((after & DS_CS_REQUIRE_LV) == 0);
    // Idempotent:
    assert(ds_csflags_after(after) == after);
    printf("test_csflags_transform OK (0x%08x → 0x%08x)\n", before, after);
}

static void test_word32(void) {
    const uint64_t addr = 0xffffffe125e4e71cULL;   // proc_ro + 0x1c (p_ucred), 4-aligned
    const uint64_t word = 0x12345678deadbeefULL;
    // Little-endian: the low half (0xdeadbeef) lives at addr & 7 == 0, the high half
    // at addr & 7 == 4 — this address reads the HIGH half.
    assert(ds_word_read32(word, addr) == 0x12345678ULL);
    assert(ds_word_read32(word, addr - 4) == 0xdeadbeefULL);
    const uint64_t replaced = ds_word_replace32(word, addr, 0xffffffe1ULL);
    assert(ds_word_read32(replaced, addr) == 0xffffffe1ULL);
    assert(ds_word_read32(replaced, addr - 4) == 0xdeadbeefULL);   // neighbour preserved
    printf("test_word32 OK\n");
}

static void test_multi_geometry_full_l1(void) {
    // Round 55 kernel-pmap shape: a PAGE-ALIGNED root whose probe-VA full-L1 index
    // is > 7. The subpage_l1 attempt reads slot (va >> 36) & 7 — ZERO here — and
    // must fail SAFELY (no derived-address read), then full_l1 proves. Under the
    // pre-round-55 code a garbage slot was dereferenced through the primitive,
    // which panicked the kernel in the static region (DarkSwordLog round-54 run).
    memset(g_memory, 0, sizeof(g_memory));
    const uint64_t bias = g_alias_bias;
    const uint64_t root = 0x010000;                            // page-aligned root
    const uint64_t l2 = 0x020000, l3 = 0x030000, zone = 0x040000;
    const uint64_t va = g_zone_base + zone + 0x2700ULL;
    const uint64_t l1_index = (va >> 36) & 0x7FFULL;           // FULL L1 index (11 bits)
    const uint64_t l2_index = (va >> 25) & 0x7FFULL;
    const uint64_t l3_index = (va >> 14) & 0x7FFULL;
    const uint64_t page_offset = va & 0x3fffULL;

    assert(((va >> 36) & 0x7ULL) == 6);    // the subpage attempt reads slot 6 — zeroed
    assert(l1_index > 7);                  // ...and the real entry lives beyond it

    uint64_t tte = 0x3ULL | (g_phys_base + l2);
    memcpy(synth_ptr(root + l1_index * 8), &tte, 8);
    tte = 0x3ULL | (g_phys_base + l3);
    memcpy(synth_ptr(l2 + l2_index * 8), &tte, 8);
    uint64_t pte = 0x3ULL | (g_phys_base + zone);
    memcpy(synth_ptr(l3 + l3_index * 8), &pte, 8);
    const uint64_t word = 0xffffffe125e4e700ULL;
    memcpy(synth_ptr(zone + page_offset), &word, 8);

    const ds_geometry *candidates[2] = { &ds_geometry_subpage_l1, &ds_geometry_full_l1 };
    const ds_geometry *chosen = NULL;
    assert(ds_physmap_proven_word_multi(candidates, 2, root, bias, va,
                                        ds_kread64_test, false, &chosen));
    assert(chosen == &ds_geometry_full_l1);
    printf("test_multi_geometry_full_l1 OK\n");
}

static void test_below_physbase_rejected(void) {
    // Round 56, the second device panic (panic-full-2026-12-07-173756) reproduced
    // bit-exact: far = 0xfffffff013bab398 = leaf alias of PA 0x7e1ba8000 — 16K-aligned,
    // INSIDE the old round-55 window [512 MiB, 16 TiB), but 0.5 GiB UNDER the DRAM base
    // gPhysBase 0x800000000 — the aperture maps [gPhysBase, gPhysTop) only, so the
    // alias VA was unmapped and the primitive panicked. The engine must refuse the
    // walk BEFORE the reader is ever pointed at the under-aperture table.
    memset(g_memory, 0, sizeof(g_memory));
    const uint64_t bias = g_alias_bias;
    const uint64_t root = 0x010000 + 0x34c0;
    const uint64_t l2 = 0x020000, l3 = 0x030000, zone = 0x040000;
    const uint64_t bad_pa = 0x7e1ba8000ULL;                    // the captured panic PA
    assert((bad_pa & 0x3fffULL) == 0 && bad_pa < g_phys_base); // 16K-aligned, under DRAM base

    const uint64_t va = g_zone_base + zone + 0x2700ULL;
    const uint64_t l1_index = (va >> 36) & 0x7ULL;
    const uint64_t l2_index = (va >> 25) & 0x7FFULL;
    const uint64_t l3_index = (va >> 14) & 0x7FFULL;
    const uint64_t page_offset = va & 0x3fffULL;

    uint64_t tte = 0x3ULL | (g_phys_base + l2);
    memcpy(synth_ptr(root + l1_index * 8), &tte, 8);
    tte = 0x3ULL | (g_phys_base + l3);
    memcpy(synth_ptr(l2 + l2_index * 8), &tte, 8);
    // The leaf points at the captured below-gPhysBase PA; the alias of it is the
    // unmapped VA the device panicked on (bias + 0x7e1ba8000 + page_offset).
    uint64_t pte = 0x3ULL | bad_pa;
    memcpy(synth_ptr(l3 + l3_index * 8), &pte, 8);
    const uint64_t word = 0xffffffe125e4e700ULL;
    memcpy(synth_ptr(zone + page_offset), &word, 8);

    ds_physmap pm = { .root_va = root, .bias = bias,
                      .geometry = &ds_geometry_subpage_l1, .proven = false };
    uint64_t alias = 0, proven = 0;
    assert(ds_physmap_alias(&pm, va, ds_kread64_test) == 0);
    assert(!ds_physmap_proven_word(&pm, va, ds_kread64_test, &alias, &proven));
    printf("test_below_physbase_rejected OK (PA %#llx refused, far would be %#llx)\n",
           (unsigned long long)bad_pa,
           (unsigned long long)(bad_pa + bias + page_offset));
}

static void test_image_window_rejected(void) {
    // Round 58: a root candidate inside the kernel image proper is refused by the
    // alias walk BEFORE the first root read. All four 2026-12-07 panics faulted in
    // image segment-gap holes (+0x12C7000..0x12CC400) through a stale root; no real
    // root ever lives inside the image (device root at kernel_base + 0x29400E40).
    memset(g_memory, 0, sizeof(g_memory));
    ds_physmap_set_image_window(0x10000ULL, 0x50000ULL);       // fake image window
    const uint64_t bias = g_alias_bias;
    const uint64_t root = 0x020000;                            // INSIDE the window
    // Table PAs must be 16K-aligned (the walk validates (pa & DS_PAGE_MASK) == 0).
    const uint64_t l2 = 0x030000, l3 = 0x050000, zone = 0x060000;
    const uint64_t va = g_zone_base + zone + 0x2700ULL;
    const uint64_t l1_index = (va >> 36) & 0x7ULL;
    const uint64_t l2_index = (va >> 25) & 0x7FFULL;
    const uint64_t l3_index = (va >> 14) & 0x7FFULL;
    const uint64_t page_offset = va & 0x3fffULL;

    uint64_t tte = 0x3ULL | (g_phys_base + l2);
    memcpy(synth_ptr(root + l1_index * 8), &tte, 8);
    tte = 0x3ULL | (g_phys_base + l3);
    memcpy(synth_ptr(l2 + l2_index * 8), &tte, 8);
    uint64_t pte = 0x3ULL | (g_phys_base + zone);
    memcpy(synth_ptr(l3 + l3_index * 8), &pte, 8);
    const uint64_t word = 0xffffffe125e4e700ULL;
    memcpy(synth_ptr(zone + page_offset), &word, 8);

    ds_physmap pm = { .root_va = root, .bias = bias,
                      .geometry = &ds_geometry_subpage_l1, .proven = false };
    uint64_t alias = 0, proven = 0;
    assert(ds_physmap_alias(&pm, va, ds_kread64_test) == 0);
    assert(!ds_physmap_proven_word(&pm, va, ds_kread64_test, &alias, &proven));

    // The same walk with a root OUTSIDE the window proves — the guard was the only
    // rejector (the setter keeps its previous window on 0/0 by design).
    const uint64_t root2 = 0x060000;                           // outside [0x10000, 0x50000)
    uint64_t tte2 = 0x3ULL | (g_phys_base + l2);               // L1 slot needs the l2 table
    memcpy(synth_ptr(root2 + l1_index * 8), &tte2, 8);
    ds_physmap pm2 = { .root_va = root2, .bias = bias,
                       .geometry = &ds_geometry_subpage_l1, .proven = false };
    assert(ds_physmap_proven_word(&pm2, va, ds_kread64_test, &alias, &proven));
    assert(proven == word);
    printf("test_image_window_rejected OK (root %#llx refused inside the image window)\n",
           (unsigned long long)root);
}

int main(void) {
    test_geometry_selection();
    test_alias_translation();
    test_alias_proof_rejects();
    test_multi_geometry_full_l1();
    test_below_physbase_rejected();
    test_image_window_rejected();
    test_csflags_transform();
    test_word32();
    printf("ALL DARKSWORD PURE TESTS PASSED\n");
    return 0;
}

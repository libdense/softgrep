/*
 * sg_t4_regex_jit.h — Pure C11 C5 T4 W^X Micro-JIT for Structured Regexes (Tier 1)
 *
 * Adapted from softenwik9 & aquarius-computer Wave-3 Win #2 (047ad5e):
 *   - Allocates one 4 KiB RW page, emits branchless x86-64 machine code for regexes
 *     consisting of literal/wildcard/character-range sequences, transitions W^X (RW -> RX)
 *     via mprotect, and validates via N5 V_BAD fail-closed fallback to Tier 2 SWAR NFA.
 *   - ~15-60 us compile time, 0 external compiler subprocesses, 0 static LUTs.
 */
#ifndef SG_T4_REGEX_JIT_H
#define SG_T4_REGEX_JIT_H

#include "softgrep_abi.h"
#include "sg_swar_nfa.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*SgJitLineFn)(const uint8_t *line, size_t len);

typedef struct {
    void       *code_page;
    size_t      code_len;
    SgJitLineFn fn;
    uint32_t    n_atoms;
    int         jit_active;     /* 1 = native RX JIT active, 0 = fell back cleanly (V_BAD) */
    uint32_t    mac32;
} SgT4RegexJit;

/* Compile fixed-width regex sequence (literals, '.', '[a-z]') into W^X native x86-64 code.
 * Returns 1 if JIT compiled & RX-sealed, 0 if pattern cleanly defers to Tier 2 SWAR NFA. */
int  sg_t4_jit_compile(SgT4RegexJit *jit, const char *pattern, uint8_t ignore_case);
void sg_t4_jit_destroy(SgT4RegexJit *jit);

/* Match a line via Tier-1 W^X JIT if active, else Tier-2 SWAR NFA fallback. */
static inline int sg_t4_match_line(const SgT4RegexJit *jit, const SgSwarNfa *fallback_nfa,
                                   const uint8_t *line, size_t len) {
    if (jit && jit->jit_active && jit->fn) {
        return jit->fn(line, len);
    }
    return sg_swar_nfa_match_line(fallback_nfa, line, len, NULL);
}

#ifdef __cplusplus
}
#endif

#endif /* SG_T4_REGEX_JIT_H */

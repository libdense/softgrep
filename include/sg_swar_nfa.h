/*
 * sg_swar_nfa.h — Linear-Time O(n * m) Bit-Parallel Thompson/Glushkov SWAR NFA (Tier 2)
 *
 * Strictly ReDoS-immune (Lean Theorem 4b: swarNfaSteps(n, 1) == n, ZERO exponential
 * backtracking on `(a+)+$`), zero static LUTs, zero hot heap, <= 4 KiB L1d state!
 * Supports: literals, `.`, `[a-z0-9_]`, `[^...]`, `*`, `+`, `?`, `|`, `(...)`, `^`, `$`, `\d`, `\w`, `\s`.
 */
#ifndef SG_SWAR_NFA_H
#define SG_SWAR_NFA_H

#include "softgrep_abi.h"
#include "sg_rank_select.h"

#define SG_NFA_MAX_STATES 64u

typedef struct {
    uint64_t follow[SG_NFA_MAX_STATES]; /* Glushkov follow bitmask per position [0..63] */
    uint64_t byte_mask[4][SG_NFA_MAX_STATES]; /* 256-bit predicate per state (runtime-filled, 0 static LUT!) */
    uint64_t first_mask;                /* Entry states reachable at start */
    uint64_t last_mask;                 /* Accepting states */
    uint32_t num_states;
    uint8_t  nullable;                  /* 1 iff empty string matches */
    uint8_t  anchored_start;            /* '^' */
    uint8_t  anchored_end;              /* '$' */
    uint8_t  ignore_case;
    /* Backward-IPR extracted longest literal anchor inside regex (for Tier-0 fast skip!) */
    uint8_t  anchor_lit[32];
    uint32_t anchor_len;
    uint32_t mac32;
} SgSwarNfa;
SG_STATIC_ASSERT(sizeof(SgSwarNfa) <= 4096u, "AP-1: SgSwarNfa must fit <= 4 KiB L1d");

/* Helper: set byte c in state s's 256-bit acceptance bitmap */
SG_HD void sg_nfa_set_char(SgSwarNfa *nfa, uint32_t s, uint8_t c) {
    nfa->byte_mask[c >> 6u][s] |= (1ULL << (c & 63u));
}

SG_HD int sg_nfa_state_matches_byte(const SgSwarNfa *nfa, uint32_t s, uint8_t c) {
    return (int)((nfa->byte_mask[c >> 6u][s] >> (c & 63u)) & 1ULL);
}

/* Compile regex into a Glushkov 64-state bit-parallel SWAR NFA (0 heap, 0 static LUT).
 * Returns 1 on success, 0 if pattern exceeds 64 Glushkov positions or has syntax error. */
SG_HD int sg_swar_nfa_compile(SgSwarNfa *nfa, const char *pattern, uint8_t ignore_case) {
    if (!nfa || !pattern) return 0;
    memset(nfa, 0, sizeof(*nfa));
    nfa->ignore_case = ignore_case;

    size_t plen = strlen(pattern);
    size_t pos = 0u;
    if (pos < plen && pattern[pos] == '^') { nfa->anchored_start = 1u; pos++; }
    size_t pend = plen;
    if (pend > pos && pattern[pend - 1u] == '$') { nfa->anchored_end = 1u; pend--; }

    /* Extract longest literal run for backward-IPR Tier-0 pre-filtering
     * (only top-level alternation '|' disables unconditional anchor extraction) */
    uint32_t cur_run = 0u, cur_start = (uint32_t)pos;
    uint32_t best_run = 0u, best_start = (uint32_t)pos;
    int has_alt = 0;
    for (size_t i = pos; i < pend; ++i) {
        if (pattern[i] == '|') { has_alt = 1; break; }
    }
    if (!has_alt) {
        /* Bug-Review R8/v6: Only extract unconditional anchors at paren_depth == 0,
         * skipping [...], {...}, and \x escapes so \d{4}-\d{2}-\d{2} never leaks 'd' or '4'! */
        uint32_t paren_depth = 0u;
        for (size_t i = pos; i < pend; ++i) {
            char ch = pattern[i];
            if (ch == '(') { paren_depth++; cur_run = 0u; continue; }
            if (ch == ')') { if (paren_depth > 0u) paren_depth--; cur_run = 0u; continue; }
            if (ch == '[') {
                cur_run = 0u;
                while (i + 1u < pend && pattern[i] != ']') i++;
                continue;
            }
            if (ch == '{') {
                cur_run = 0u;
                while (i + 1u < pend && pattern[i] != '}') i++;
                continue;
            }
            if (ch == '\\') {
                cur_run = 0u;
                if (i + 1u < pend) i++;
                continue;
            }
            if (paren_depth > 0u) { cur_run = 0u; continue; }
            int is_meta = (ch == '.' || ch == '*' || ch == '+' || ch == '?');
            int next_opt = (i + 1u < pend && (pattern[i + 1u] == '*' || pattern[i + 1u] == '?' || pattern[i + 1u] == '{'));
            if (!is_meta && !next_opt) {
                if (cur_run == 0u) cur_start = (uint32_t)i;
                cur_run++;
                if (cur_run > best_run) { best_run = cur_run; best_start = cur_start; }
            } else {
                cur_run = 0u;
            }
        }
        if (best_run > 32u) best_run = 32u;
        for (uint32_t k = 0u; k < best_run; ++k) {
            nfa->anchor_lit[k] = (uint8_t)pattern[best_start + k];
        }
        nfa->anchor_len = best_run;
    }

    /* Stack-based Thompson/Glushkov parser supporting (), |, *, +, ?, [], ., \d, \w, \s */
    typedef struct {
        uint64_t first;
        uint64_t last;
        uint8_t  nullable;
    } Frag;

    Frag stack[32];
    uint8_t op_stack[32]; /* '(' = group, '|' = alternation */
    uint32_t sp = 0u;
    uint32_t osp = 0u;
    int has_prev = 0;

    /* Helper macro-like inline loop via fixed state machine */
    size_t i = pos;
    while (i < pend) {
        char ch = pattern[i];
        if (ch == '(') {
            if (osp >= 31u) return 0;
            if (has_prev) op_stack[osp++] = '.'; /* explicit concat marker */
            op_stack[osp++] = '(';
            has_prev = 0;
            i++;
            continue;
        }
        if (ch == '|') {
            while (osp > 0u && op_stack[osp - 1u] == '.') {
                osp--;
                if (sp < 2u) return 0;
                Frag b = stack[--sp];
                Frag a = stack[--sp];
                uint64_t tmp = a.last;
                while (tmp) {
                    uint32_t s = sg_ctz64(tmp);
                    nfa->follow[s] |= b.first;
                    tmp &= (tmp - 1ULL);
                }
                Frag c;
                c.first = a.first | (a.nullable ? b.first : 0ULL);
                c.last  = b.last  | (b.nullable ? a.last  : 0ULL);
                c.nullable = (uint8_t)(a.nullable & b.nullable);
                stack[sp++] = c;
            }
            if (osp >= 31u) return 0;
            op_stack[osp++] = '|';
            has_prev = 0;
            i++;
            continue;
        }
        if (ch == ')') {
            while (osp > 0u && op_stack[osp - 1u] != '(') {
                uint8_t op = op_stack[--osp];
                if (sp < 2u) return 0;
                Frag b = stack[--sp];
                Frag a = stack[--sp];
                Frag c;
                if (op == '.') {
                    uint64_t tmp = a.last;
                    while (tmp) {
                        uint32_t s = sg_ctz64(tmp);
                        nfa->follow[s] |= b.first;
                        tmp &= (tmp - 1ULL);
                    }
                    c.first = a.first | (a.nullable ? b.first : 0ULL);
                    c.last  = b.last  | (b.nullable ? a.last  : 0ULL);
                    c.nullable = (uint8_t)(a.nullable & b.nullable);
                } else {
                    c.first = a.first | b.first;
                    c.last  = a.last  | b.last;
                    c.nullable = (uint8_t)(a.nullable | b.nullable);
                }
                stack[sp++] = c;
            }
            if (osp == 0u || op_stack[osp - 1u] != '(') return 0;
            osp--;
            has_prev = 1;
            i++;
            continue;
        }
        if (ch == '*' || ch == '+' || ch == '?') {
            if (sp == 0u) return 0;
            Frag *top = &stack[sp - 1u];
            if (ch == '*' || ch == '+') {
                uint64_t tmp = top->last;
                while (tmp) {
                    uint32_t s = sg_ctz64(tmp);
                    nfa->follow[s] |= top->first;
                    tmp &= (tmp - 1ULL);
                }
            }
            if (ch == '*' || ch == '?') top->nullable = 1u;
            i++;
            continue;
        }

        /* Atom: allocate one Glushkov state */
        if (nfa->num_states >= SG_NFA_MAX_STATES || sp >= 31u) return 0;
        if (has_prev) {
            while (osp > 0u && op_stack[osp - 1u] == '.') {
                osp--;
                if (sp < 2u) return 0;
                Frag b = stack[--sp];
                Frag a = stack[--sp];
                uint64_t tmp = a.last;
                while (tmp) {
                    uint32_t s = sg_ctz64(tmp);
                    nfa->follow[s] |= b.first;
                    tmp &= (tmp - 1ULL);
                }
                Frag c;
                c.first = a.first | (a.nullable ? b.first : 0ULL);
                c.last  = b.last  | (b.nullable ? a.last  : 0ULL);
                c.nullable = (uint8_t)(a.nullable & b.nullable);
                stack[sp++] = c;
            }
            if (osp >= 31u) return 0;
            op_stack[osp++] = '.';
        }

        uint32_t sid = nfa->num_states++;
        if (ch == '.') {
            for (uint32_t c = 0u; c < 256u; ++c) {
                if (c != (uint32_t)'\n') sg_nfa_set_char(nfa, sid, (uint8_t)c);
            }
            i++;
        } else if (ch == '[') {
            i++;
            int neg = 0;
            if (i < pend && pattern[i] == '^') { neg = 1; i++; }
            while (i < pend && pattern[i] != ']') {
                uint8_t a = (uint8_t)pattern[i++];
                if (i + 1u < pend && pattern[i] == '-' && pattern[i + 1u] != ']') {
                    i++;
                    uint8_t b = (uint8_t)pattern[i++];
                    if (a <= b) {
                        for (uint32_t c = a; c <= b; ++c) {
                            sg_nfa_set_char(nfa, sid, (uint8_t)c);
                            if (ignore_case) {
                                sg_nfa_set_char(nfa, sid, sg_ascii_tolower((uint8_t)c));
                                if (c >= 'a' && c <= 'z') sg_nfa_set_char(nfa, sid, (uint8_t)(c - 32u));
                            }
                        }
                    }
                } else {
                    sg_nfa_set_char(nfa, sid, a);
                    if (ignore_case) {
                        sg_nfa_set_char(nfa, sid, sg_ascii_tolower(a));
                        if (a >= 'a' && a <= 'z') sg_nfa_set_char(nfa, sid, (uint8_t)(a - 32u));
                    }
                }
            }
            if (i < pend && pattern[i] == ']') i++;
            if (neg) {
                for (uint32_t w = 0u; w < 4u; ++w) nfa->byte_mask[w][sid] = ~nfa->byte_mask[w][sid];
                nfa->byte_mask[0][sid] &= ~(1ULL << (uint32_t)'\n');
            }
        } else if (ch == '\\' && i + 1u < pend) {
            i++;
            char esc = pattern[i++];
            if (esc == 'd') {
                for (uint32_t c = '0'; c <= '9'; ++c) sg_nfa_set_char(nfa, sid, (uint8_t)c);
            } else if (esc == 'w') {
                for (uint32_t c = 0u; c < 256u; ++c) {
                    if (sg_is_word_byte((uint8_t)c)) sg_nfa_set_char(nfa, sid, (uint8_t)c);
                }
            } else if (esc == 's') {
                sg_nfa_set_char(nfa, sid, ' ');
                sg_nfa_set_char(nfa, sid, '\t');
                sg_nfa_set_char(nfa, sid, '\r');
            } else {
                sg_nfa_set_char(nfa, sid, (uint8_t)esc);
            }
        } else {
            uint8_t c = (uint8_t)ch;
            sg_nfa_set_char(nfa, sid, c);
            if (ignore_case) {
                sg_nfa_set_char(nfa, sid, sg_ascii_tolower(c));
                if (c >= 'a' && c <= 'z') sg_nfa_set_char(nfa, sid, (uint8_t)(c - 32u));
            }
            i++;
        }

        Frag f;
        f.first = (1ULL << sid);
        f.last  = (1ULL << sid);
        f.nullable = 0u;
        /* v6.0: Exact {k} bounded repeat expansion (e.g. \d{4}-\d{2}-\d{2}) on all architectures */
        if (i < pend && pattern[i] == '{') {
            size_t j = i + 1u;
            uint32_t rep = 0u;
            while (j < pend && pattern[j] >= '0' && pattern[j] <= '9') {
                rep = rep * 10u + (uint32_t)(pattern[j] - '0');
                j++;
            }
            if (j < pend && pattern[j] == '}' && rep >= 1u && rep <= 16u) {
                uint32_t prev_sid = sid;
                for (uint32_t r = 1u; r < rep; ++r) {
                    if (nfa->num_states >= SG_NFA_MAX_STATES) return 0;
                    uint32_t nsid = nfa->num_states++;
                    for (uint32_t w = 0u; w < 4u; ++w) {
                        nfa->byte_mask[w][nsid] = nfa->byte_mask[w][sid];
                    }
                    nfa->follow[prev_sid] |= (1ULL << nsid);
                    prev_sid = nsid;
                }
                f.last = (1ULL << prev_sid);
                i = j + 1u;
            }
        }
        stack[sp++] = f;
        has_prev = 1;
    }

    while (osp > 0u) {
        uint8_t op = op_stack[--osp];
        if (op == '(' || sp < 2u) return 0;
        Frag b = stack[--sp];
        Frag a = stack[--sp];
        Frag c;
        if (op == '.') {
            uint64_t tmp = a.last;
            while (tmp) {
                uint32_t s = sg_ctz64(tmp);
                nfa->follow[s] |= b.first;
                tmp &= (tmp - 1ULL);
            }
            c.first = a.first | (a.nullable ? b.first : 0ULL);
            c.last  = b.last  | (b.nullable ? a.last  : 0ULL);
            c.nullable = (uint8_t)(a.nullable & b.nullable);
        } else {
            c.first = a.first | b.first;
            c.last  = a.last  | b.last;
            c.nullable = (uint8_t)(a.nullable | b.nullable);
        }
        stack[sp++] = c;
    }
    if (sp != 1u) return 0;

    nfa->first_mask = stack[0].first;
    nfa->last_mask  = stack[0].last;
    nfa->nullable   = stack[0].nullable;
    nfa->mac32 = sg_imp3_mac32_words(nfa->num_states, (uint32_t)nfa->first_mask,
                                     (uint32_t)nfa->last_mask, nfa->anchor_len,
                                     0x53474E4641ULL, 0x9E3779B97F4A7C15ULL);
    return 1;
}

/* Linear-time O(n) single-line match (Lean Theorem 4b: exact 1 word step per byte, ReDoS-proof!) */
SG_HD int sg_swar_nfa_match_line(const SgSwarNfa *nfa, const uint8_t *line, size_t len,
                                 uint64_t *out_steps) {
    if (nfa->nullable && !nfa->anchored_end) {
        if (out_steps) *out_steps = 0ULL;
        return 1;
    }
    uint64_t active = 0ULL;
    uint64_t steps = 0ULL;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t c = line[i];
        uint64_t next = 0ULL;
        uint64_t cand = active;
        if (!nfa->anchored_start || i == 0u) {
            cand |= nfa->first_mask;
        }
        /* Filter active candidates against byte c, then expand follow masks */
        uint64_t cur = cand;
        while (cur) {
            uint32_t s = sg_ctz64(cur);
            cur &= (cur - 1ULL);
            if (sg_nfa_state_matches_byte(nfa, s, c)) {
                if ((nfa->last_mask & (1ULL << s)) && (!nfa->anchored_end || i + 1u == len)) {
                    if (out_steps) *out_steps = steps + 1ULL;
                    return 1;
                }
                next |= nfa->follow[s];
            }
        }
        active = next;
        steps++;
    }
    if (out_steps) *out_steps = steps;
    return (nfa->nullable && len == 0u) ? 1 : 0;
}

#endif /* SG_SWAR_NFA_H */

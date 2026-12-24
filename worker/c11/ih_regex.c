#include "ih_regex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Postfix-free recursive descent compiler -> NFA states. */
#define MAX_STATES 2048
#define MAX_CLASSES 128

typedef enum op_kind {
    OP_CHAR = 1,
    OP_ANY,
    OP_CLASS,
    OP_BOL,
    OP_EOL,
    OP_SPLIT,
    OP_MATCH
} op_kind_t;

typedef struct char_class {
    unsigned char bits[32]; /* 256-bit bitmap */
    int negated;
} char_class_t;

typedef struct nfa_state {
    op_kind_t op;
    unsigned char ch;
    int cls_idx;
    int out;
    int out1;
} nfa_state_t;

struct ih_regex {
    nfa_state_t *states;
    int nstates;
    char_class_t *classes;
    int nclasses;
    int start;
    int ci;
    int anchored_start;
};

static unsigned char lower_ascii(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c | 0x20u) : c;
}

static void cls_set(char_class_t *cc, unsigned char c, int ci)
{
    if (ci) {
        if (c >= 'A' && c <= 'Z') {
            cc->bits[c >> 3] |= (unsigned char)(1u << (c & 7));
            c = (unsigned char)(c | 0x20u);
        } else if (c >= 'a' && c <= 'z') {
            cc->bits[c >> 3] |= (unsigned char)(1u << (c & 7));
            c = (unsigned char)(c & ~0x20u);
        }
    }
    cc->bits[c >> 3] |= (unsigned char)(1u << (c & 7));
}

static int cls_test(const char_class_t *cc, unsigned char c)
{
    int hit = (cc->bits[c >> 3] >> (c & 7)) & 1;
    return cc->negated ? !hit : hit;
}

static void cls_add_builtin(char_class_t *cc, char esc)
{
    int neg = 0;
    if (esc == 'D' || esc == 'W' || esc == 'S') {
        neg = 1;
        esc = (char)(esc | 0x20);
    }
    char_class_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (esc == 'd') {
        for (int c = '0'; c <= '9'; c++) cls_set(&tmp, (unsigned char)c, 0);
    } else if (esc == 'w') {
        for (int c = '0'; c <= '9'; c++) cls_set(&tmp, (unsigned char)c, 0);
        for (int c = 'A'; c <= 'Z'; c++) cls_set(&tmp, (unsigned char)c, 0);
        for (int c = 'a'; c <= 'z'; c++) cls_set(&tmp, (unsigned char)c, 0);
        cls_set(&tmp, '_', 0);
    } else if (esc == 's') {
        cls_set(&tmp, ' ', 0);
        cls_set(&tmp, '\t', 0);
        cls_set(&tmp, '\r', 0);
        cls_set(&tmp, '\n', 0);
        cls_set(&tmp, '\f', 0);
        cls_set(&tmp, '\v', 0);
    }
    for (int b = 0; b < 32; b++) {
        cc->bits[b] |= neg ? (unsigned char)(~tmp.bits[b]) : tmp.bits[b];
    }
}

typedef struct compiler {
    ih_arena_t *arena;
    const char *p;
    nfa_state_t states[MAX_STATES];
    int nstates;
    char_class_t classes[MAX_CLASSES];
    int nclasses;
    int ci;
    char *err;
    size_t err_cap;
    int failed;
} compiler_t;

typedef struct frag {
    int start;
    int *outs;
    int nouts;
    int cap_outs;
} frag_t;

static void comp_err(compiler_t *c, const char *msg)
{
    if (!c->failed) {
        c->failed = 1;
        if (c->err && c->err_cap > 0) {
            snprintf(c->err, c->err_cap, "%s", msg);
        }
    }
}

static int new_state(compiler_t *c, op_kind_t op)
{
    if (c->nstates >= MAX_STATES) {
        comp_err(c, "regex too complex (state limit)");
        return 0;
    }
    int idx = c->nstates++;
    c->states[idx].op = op;
    c->states[idx].ch = 0;
    c->states[idx].cls_idx = -1;
    c->states[idx].out = -1;
    c->states[idx].out1 = -1;
    return idx;
}

static frag_t frag_single(compiler_t *c, int s, int is_split)
{
    frag_t f;
    f.start = s;
    f.cap_outs = 4;
    f.outs = (int *)ih_arena_alloc(c->arena, (size_t)f.cap_outs * sizeof(int));
    f.nouts = 0;
    if (!f.outs) {
        comp_err(c, "out of memory");
        return f;
    }
    /* Encode patch site: (state_idx << 1) | (0=out, 1=out1) */
    f.outs[f.nouts++] = (s << 1) | 0;
    if (is_split) {
        f.outs[f.nouts++] = (s << 1) | 1;
    }
    return f;
}

static void frag_patch(compiler_t *c, const frag_t *f, int target)
{
    for (int i = 0; i < f->nouts; i++) {
        int code = f->outs[i];
        int st = code >> 1;
        if (code & 1) c->states[st].out1 = target;
        else          c->states[st].out = target;
    }
}

static frag_t frag_append_outs(compiler_t *c, frag_t a, const frag_t *b)
{
    int need = a.nouts + b->nouts;
    if (need > a.cap_outs) {
        int ncap = a.cap_outs ? a.cap_outs * 2 : 8;
        while (ncap < need) ncap *= 2;
        int *no = (int *)ih_arena_alloc(c->arena, (size_t)ncap * sizeof(int));
        if (!no) {
            comp_err(c, "out of memory");
            return a;
        }
        if (a.nouts > 0) memcpy(no, a.outs, (size_t)a.nouts * sizeof(int));
        a.outs = no;
        a.cap_outs = ncap;
    }
    if (b->nouts > 0) memcpy(a.outs + a.nouts, b->outs, (size_t)b->nouts * sizeof(int));
    a.nouts += b->nouts;
    return a;
}

static frag_t parse_alt(compiler_t *c);

static int parse_class(compiler_t *c)
{
    if (c->nclasses >= MAX_CLASSES) {
        comp_err(c, "too many character classes");
        return 0;
    }
    int idx = c->nclasses++;
    char_class_t *cc = &c->classes[idx];
    memset(cc, 0, sizeof(*cc));

    if (*c->p == '^') {
        cc->negated = 1;
        c->p++;
    }
    int first = 1;
    while (*c->p && (*c->p != ']' || first)) {
        first = 0;
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '\\') {
            if (!*c->p) {
                comp_err(c, "unterminated escape in [...]");
                return idx;
            }
            char e = *c->p++;
            if (e == 'd' || e == 'w' || e == 's' || e == 'D' || e == 'W' || e == 'S') {
                cls_add_builtin(cc, e);
                continue;
            }
            if (e == 'n') ch = '\n';
            else if (e == 'r') ch = '\r';
            else if (e == 't') ch = '\t';
            else ch = (unsigned char)e;
        }
        if (c->p[0] == '-' && c->p[1] && c->p[1] != ']') {
            c->p++; /* '-' */
            unsigned char endc = (unsigned char)*c->p++;
            if (endc == '\\' && *c->p) {
                char e = *c->p++;
                if (e == 'n') endc = '\n';
                else if (e == 'r') endc = '\r';
                else if (e == 't') endc = '\t';
                else endc = (unsigned char)e;
            }
            if (endc < ch) {
                comp_err(c, "invalid character range");
                return idx;
            }
            for (unsigned int k = ch; k <= endc; k++) {
                cls_set(cc, (unsigned char)k, c->ci);
            }
        } else {
            cls_set(cc, ch, c->ci);
        }
    }
    if (*c->p != ']') {
        comp_err(c, "unterminated character class");
        return idx;
    }
    c->p++;
    return idx;
}

static frag_t parse_atom(compiler_t *c, int *ok)
{
    frag_t empty;
    memset(&empty, 0, sizeof(empty));
    empty.start = -1;
    *ok = 0;

    char ch = *c->p;
    if (!ch || ch == '|' || ch == ')') {
        return empty;
    }
    if (ch == '*' || ch == '+' || ch == '?') {
        comp_err(c, "unexpected quantifier");
        return empty;
    }
    if (ch == '(') {
        c->p++;
        frag_t inner = parse_alt(c);
        if (c->failed) return empty;
        if (*c->p != ')') {
            comp_err(c, "unmatched '('");
            return empty;
        }
        c->p++;
        *ok = 1;
        return inner;
    }
    if (ch == '.') {
        c->p++;
        int s = new_state(c, OP_ANY);
        *ok = 1;
        return frag_single(c, s, 0);
    }
    if (ch == '^') {
        c->p++;
        int s = new_state(c, OP_BOL);
        *ok = 1;
        return frag_single(c, s, 0);
    }
    if (ch == '$') {
        c->p++;
        int s = new_state(c, OP_EOL);
        *ok = 1;
        return frag_single(c, s, 0);
    }
    if (ch == '[') {
        c->p++;
        int ci_idx = parse_class(c);
        int s = new_state(c, OP_CLASS);
        c->states[s].cls_idx = ci_idx;
        *ok = 1;
        return frag_single(c, s, 0);
    }
    if (ch == '\\') {
        c->p++;
        if (!*c->p) {
            comp_err(c, "trailing backslash");
            return empty;
        }
        char e = *c->p++;
        if (e == 'd' || e == 'w' || e == 's' || e == 'D' || e == 'W' || e == 'S') {
            if (c->nclasses >= MAX_CLASSES) {
                comp_err(c, "too many character classes");
                return empty;
            }
            int idx = c->nclasses++;
            memset(&c->classes[idx], 0, sizeof(char_class_t));
            cls_add_builtin(&c->classes[idx], e);
            int s = new_state(c, OP_CLASS);
            c->states[s].cls_idx = idx;
            *ok = 1;
            return frag_single(c, s, 0);
        }
        unsigned char lit = (unsigned char)e;
        if (e == 'n') lit = '\n';
        else if (e == 'r') lit = '\r';
        else if (e == 't') lit = '\t';
        int s = new_state(c, OP_CHAR);
        c->states[s].ch = c->ci ? lower_ascii(lit) : lit;
        *ok = 1;
        return frag_single(c, s, 0);
    }
    c->p++;
    int s = new_state(c, OP_CHAR);
    c->states[s].ch = c->ci ? lower_ascii((unsigned char)ch) : (unsigned char)ch;
    *ok = 1;
    return frag_single(c, s, 0);
}

static frag_t parse_repeat(compiler_t *c, int *ok)
{
    frag_t f = parse_atom(c, ok);
    if (!*ok || c->failed) return f;

    while (*c->p == '*' || *c->p == '+' || *c->p == '?') {
        char q = *c->p++;
        if (q == '*') {
            int s = new_state(c, OP_SPLIT);
            c->states[s].out = f.start;
            frag_patch(c, &f, s);
            frag_t nf;
            nf.start = s;
            nf.cap_outs = 2;
            nf.outs = (int *)ih_arena_alloc(c->arena, 2 * sizeof(int));
            nf.nouts = 0;
            if (nf.outs) nf.outs[nf.nouts++] = (s << 1) | 1;
            f = nf;
        } else if (q == '+') {
            int s = new_state(c, OP_SPLIT);
            c->states[s].out = f.start;
            frag_patch(c, &f, s);
            frag_t nf;
            nf.start = f.start;
            nf.cap_outs = 2;
            nf.outs = (int *)ih_arena_alloc(c->arena, 2 * sizeof(int));
            nf.nouts = 0;
            if (nf.outs) nf.outs[nf.nouts++] = (s << 1) | 1;
            f = nf;
        } else { /* '?' */
            int s = new_state(c, OP_SPLIT);
            c->states[s].out = f.start;
            frag_t right = frag_single(c, s, 0);
            right.outs[0] = (s << 1) | 1;
            f = frag_append_outs(c, f, &right);
            f.start = s;
        }
        /* Accept lazy suffix '?' without breaking NFA semantics (search is boolean). */
        if (*c->p == '?') c->p++;
    }
    return f;
}

static frag_t parse_concat(compiler_t *c)
{
    int have = 0;
    frag_t acc;
    memset(&acc, 0, sizeof(acc));
    acc.start = -1;

    for (;;) {
        int ok = 0;
        frag_t f = parse_repeat(c, &ok);
        if (c->failed) return acc;
        if (!ok) break;
        if (!have) {
            acc = f;
            have = 1;
        } else {
            frag_patch(c, &acc, f.start);
            acc.outs = f.outs;
            acc.nouts = f.nouts;
            acc.cap_outs = f.cap_outs;
        }
    }

    if (!have) {
        int s = new_state(c, OP_SPLIT);
        acc = frag_single(c, s, 1);
    }
    return acc;
}

static frag_t parse_alt(compiler_t *c)
{
    frag_t left = parse_concat(c);
    if (c->failed) return left;
    while (*c->p == '|') {
        c->p++;
        frag_t right = parse_concat(c);
        if (c->failed) return left;
        int s = new_state(c, OP_SPLIT);
        c->states[s].out = left.start;
        c->states[s].out1 = right.start;
        left = frag_append_outs(c, left, &right);
        left.start = s;
    }
    return left;
}

int ih_regex_compile(
    ih_arena_t *arena,
    const char *pattern,
    int case_insensitive,
    ih_regex_t **out,
    char *err,
    size_t err_cap)
{
    if (!pattern) {
        if (err && err_cap > 0) snprintf(err, err_cap, "null pattern");
        return -1;
    }
    compiler_t *c = (compiler_t *)calloc(1, sizeof(compiler_t));
    if (!c) return -1;
    c->arena = arena;
    c->p = pattern;
    c->ci = case_insensitive;
    c->err = err;
    c->err_cap = err_cap;

    frag_t body = parse_alt(c);
    if (!c->failed && *c->p != '\0') {
        comp_err(c, "unmatched ')'");
    }
    if (c->failed) {
        free(c);
        return -1;
    }

    int m = new_state(c, OP_MATCH);
    if (c->failed) {
        free(c);
        return -1;
    }
    frag_patch(c, &body, m);

    ih_regex_t *re = (ih_regex_t *)ih_arena_alloc(arena, sizeof(ih_regex_t));
    if (!re) {
        free(c);
        return -1;
    }
    re->states = (nfa_state_t *)ih_arena_alloc(arena, (size_t)c->nstates * sizeof(nfa_state_t));
    if (!re->states) {
        free(c);
        return -1;
    }
    memcpy(re->states, c->states, (size_t)c->nstates * sizeof(nfa_state_t));
    re->nstates = c->nstates;

    if (c->nclasses > 0) {
        re->classes = (char_class_t *)ih_arena_alloc(arena, (size_t)c->nclasses * sizeof(char_class_t));
        if (!re->classes) {
            free(c);
            return -1;
        }
        memcpy(re->classes, c->classes, (size_t)c->nclasses * sizeof(char_class_t));
    } else {
        re->classes = NULL;
    }
    re->nclasses = c->nclasses;
    re->start = body.start;
    re->ci = case_insensitive;
    re->anchored_start = 0; /* OP_BOL enforces pos==0 per branch, safe for "^a|b" */
    free(c);
    *out = re;
    return 0;
}

typedef struct state_list {
    int *s;
    int n;
    int *gen;
    int cur_gen;
} state_list_t;

static void add_state(
    const ih_regex_t *re,
    state_list_t *list,
    int st,
    size_t pos,
    size_t len)
{
    if (st < 0 || list->gen[st] == list->cur_gen) {
        return;
    }
    list->gen[st] = list->cur_gen;
    const nfa_state_t *ns = &re->states[st];
    if (ns->op == OP_SPLIT) {
        add_state(re, list, ns->out, pos, len);
        add_state(re, list, ns->out1, pos, len);
        return;
    }
    if (ns->op == OP_BOL) {
        if (pos == 0) add_state(re, list, ns->out, pos, len);
        return;
    }
    if (ns->op == OP_EOL) {
        if (pos == len) add_state(re, list, ns->out, pos, len);
        return;
    }
    list->s[list->n++] = st;
}

int ih_regex_search(const ih_regex_t *re, const char *text, size_t len)
{
    if (!re || !text) {
        return 0;
    }
    int stack_c[256], stack_n[256], stack_gc[256], stack_gn[256];
    int *cur_s = stack_c, *nxt_s = stack_n, *cur_g = stack_gc, *nxt_g = stack_gn;
    int heap = 0;
    if (re->nstates > 256) {
        cur_s = (int *)malloc((size_t)re->nstates * sizeof(int) * 4);
        if (!cur_s) return 0;
        nxt_s = cur_s + re->nstates;
        cur_g = nxt_s + re->nstates;
        nxt_g = cur_g + re->nstates;
        heap = 1;
    }
    memset(cur_g, 0, (size_t)re->nstates * sizeof(int));
    memset(nxt_g, 0, (size_t)re->nstates * sizeof(int));

    state_list_t cl = { cur_s, 0, cur_g, 1 };
    state_list_t nl = { nxt_s, 0, nxt_g, 1 };
    int matched = 0;

    add_state(re, &cl, re->start, 0, len);
    for (int i = 0; i < cl.n; i++) {
        if (re->states[cl.s[i]].op == OP_MATCH) {
            matched = 1;
            goto done;
        }
    }

    for (size_t pos = 0; pos < len; pos++) {
        unsigned char c = (unsigned char)text[pos];
        unsigned char clow = re->ci ? lower_ascii(c) : c;
        nl.n = 0;
        nl.cur_gen++;
        for (int i = 0; i < cl.n; i++) {
            const nfa_state_t *ns = &re->states[cl.s[i]];
            int hit = 0;
            if (ns->op == OP_CHAR) hit = (clow == ns->ch);
            else if (ns->op == OP_ANY) hit = (c != '\n');
            else if (ns->op == OP_CLASS) hit = cls_test(&re->classes[ns->cls_idx], c);
            if (hit) {
                add_state(re, &nl, ns->out, pos + 1, len);
            }
        }
        /* Unanchored search: restart NFA at every position. */
        if (!re->anchored_start) {
            add_state(re, &nl, re->start, pos + 1, len);
        }
        state_list_t tmp = cl;
        cl = nl;
        nl = tmp;
        for (int i = 0; i < cl.n; i++) {
            if (re->states[cl.s[i]].op == OP_MATCH) {
                matched = 1;
                goto done;
            }
        }
    }

done:
    if (heap) free(cur_s);
    return matched;
}

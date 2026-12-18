/* arcnames.c - members from an archive's own names (arcnames.h). */
#include "arcnames.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX
#define POOL_MAX (256u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* ---- names as UTF-8 ------------------------------------------------------------------------------------------------ */

static const uint16_t CP1252[32] = {
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
    0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178
};

static size_t utf8_seq(const unsigned char *s, size_t n)
{
    unsigned c = s[0];
    if (c < 0x80) return 1;
    size_t L = c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
    if (!L || L > n) return 0;
    for (size_t i = 1; i < L; ++i) if ((s[i] & 0xC0) != 0x80) return 0;
    if (c == 0xE0 && s[1] < 0xA0) return 0;
    if (c == 0xED && s[1] >= 0xA0) return 0;
    if (c == 0xF0 && s[1] < 0x90) return 0;
    if (c == 0xF4 && s[1] >= 0x90) return 0;
    return L;
}

static int utf8_valid(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) { size_t L = utf8_seq(s + i, n - i); if (!L) return 0; i += L; }
    return 1;
}

static size_t put_hex(char *o, unsigned c)
{
    static const char H[] = "0123456789ABCDEF";
    o[0] = '%'; o[1] = H[c >> 4]; o[2] = H[c & 15];
    return 3;
}

/* raw bytes as UTF-8 (as they are, or from Windows-1252) into tmp (room: 3n); returns its length */
static size_t to_utf8(const unsigned char *raw, size_t n, char *tmp)
{
    if (utf8_valid(raw, n)) { memcpy(tmp, raw, n); return n; }
    size_t t = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = raw[i];
        if (c < 0x80) { tmp[t++] = (char)c; continue; }
        unsigned u = c < 0xA0 ? CP1252[c - 0x80] : c;
        if (!u) { t += put_hex(tmp + t, c); continue; }
        if (u < 0x800) { tmp[t++] = (char)(0xC0 | u >> 6); tmp[t++] = (char)(0x80 | (u & 63)); }
        else { tmp[t++] = (char)(0xE0 | u >> 12); tmp[t++] = (char)(0x80 | ((u >> 6) & 63)); tmp[t++] = (char)(0x80 | (u & 63)); }
    }
    return t;
}

/* one part tmp[i, j) into out at o (room: 3 per byte); returns the new o */
static size_t put_part(const char *tmp, size_t i, size_t j, int flat, char *out, size_t o)
{
    size_t len = j - i;
    if (len == 2 && tmp[i] == '.' && tmp[i + 1] == '.') { memcpy(out + o, "%2E%2E", 6); return o + 6; }
    if (len == 1 && tmp[i] == '.') { memcpy(out + o, "%2E", 3); return o + 3; }
    for (size_t k = i; k < j; ++k) {
        unsigned c = (unsigned char)tmp[k];
        if (c < 0x20 || c == 0x7F || (flat && (c == '/' || c == '\\'))) o += put_hex(out + o, c);
        else out[o++] = (char)c;
    }
    return o;
}

/* a UTF-8 name as a path (out: room 3t) */
static size_t clean_path(const char *tmp, size_t t, int flat, char *out)
{
    if (flat) return t ? put_part(tmp, 0, t, 1, out, 0) : 0;
    size_t o = 0;
    for (size_t i = 0; i < t;) {
        size_t j = i;
        while (j < t && tmp[j] != '/' && tmp[j] != '\\') ++j;
        if (j > i && !(j - i == 1 && tmp[i] == '.')) {
            if (o) out[o++] = '/';
            o = put_part(tmp, i, j, 0, out, o);
        }
        i = j + 1;
    }
    return o;
}

/* ---- a set of strings (open addressing) ---------------------------------------------------------------------------- */

typedef struct hslot { const char *p; uint32_t n, v; uint64_t h; } hslot;
typedef struct htab { hslot *t; size_t cap, count; } htab;

static uint64_t fnv_step(uint64_t h, unsigned char c) { return (h ^ c) * 0x100000001b3ull; }
static uint64_t fnv(const char *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; ++i) h = fnv_step(h, (unsigned char)p[i]);
    return h;
}
static uint64_t mix(uint64_t h) { h ^= h >> 31; h *= 0x9e3779b97f4a7c15ull; h ^= h >> 29; return h; }

static hslot *ht_find(htab *ht, const char *p, uint32_t n, uint64_t h)
{
    size_t i = (size_t)mix(h) & (ht->cap - 1);
    while (ht->t[i].p && !(ht->t[i].h == h && ht->t[i].n == n && memcmp(ht->t[i].p, p, n) == 0)) i = (i + 1) & (ht->cap - 1);
    return &ht->t[i];
}

static int ht_init(htab *ht)
{
    ht->cap = 1024;
    ht->count = 0;
    ht->t = calloc(ht->cap, sizeof *ht->t);
    return ht->t ? 0 : -1;
}

static hslot *ht_add(htab *ht, const char *p, uint32_t n, uint64_t h, uint32_t v, int *added)
{
    if ((ht->count + 1) * 2 > ht->cap) {
        htab g = { calloc(ht->cap * 2, sizeof *ht->t), ht->cap * 2, ht->count };
        if (!g.t) return NULL;
        for (size_t i = 0; i < ht->cap; ++i)
            if (ht->t[i].p) *ht_find(&g, ht->t[i].p, ht->t[i].n, ht->t[i].h) = ht->t[i];
        free(ht->t);
        *ht = g;
    }
    hslot *s = ht_find(ht, p, n, h);
    *added = !s->p;
    if (!s->p) { s->p = p; s->n = n; s->v = v; s->h = h; ht->count++; }
    return s;
}

typedef struct achunk { struct achunk *next; size_t n, cap; char data[]; } achunk;
typedef struct pool { achunk *c; size_t total; } pool;

static char *pool_alloc(pool *P, size_t n)
{
    if (!P->c || P->c->cap - P->c->n < n) {
        size_t cap = n > (1u << 20) ? n : (1u << 20);
        if (P->total + cap > POOL_MAX) return NULL;
        achunk *c = malloc(sizeof *c + cap);
        if (!c) return NULL;
        c->next = P->c;
        c->n = 0;
        c->cap = cap;
        P->c = c;
        P->total += cap;
    }
    char *p = P->c->data + P->c->n;
    P->c->n += n;
    return p;
}

static void pool_free(pool *P) { while (P->c) { achunk *n = P->c->next; free(P->c); P->c = n; } P->total = 0; }

typedef struct item { const char *p; uint32_t n, file; } item;   /* file: NONE for a folder */

static int cmp_item(const void *x, const void *y)
{
    const item *a = x, *b = y;
    uint32_t n = a->n < b->n ? a->n : b->n;
    int c = memcmp(a->p, b->p, n);
    if (c) return c;
    return a->n < b->n ? -1 : a->n > b->n;
}

int vgarc_emit(const vgarc_entry *e, size_t n, unsigned flags, uint32_t where, const char *who,
               vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const int flat = (flags & VGARC_FLAT) != 0;
    if (n > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: more than %u files", who, VG_MAX_MEMBERS); return VG_ERR; }
    /* every entry a file, a folder or a link with a target: a plugin that left a field as the allocator left it is
       refused here, never followed (12-18: REZ listed resources as links to garbage and crashed the host) */
    for (size_t i = 0; i < n; ++i)
        if (e[i].kind > VG_LINK || (e[i].kind == VG_LINK && !e[i].link)) {
            seterr(err, errlen, "%s: entry %zu is neither a file, a folder nor a link with a target (kind %u)", who, i, (unsigned)e[i].kind);
            return VG_ERR;
        }
    int rc = VG_ERR;
    pool P = { 0 };
    htab taken = { 0 }, dups = { 0 };
    char *tmp = malloc(3u * VG_MAX_PATH + 16), *out = malloc(9u * VG_MAX_PATH + 64), *pbuf = malloc(VG_MAX_PATH + 1);
    char **path = calloc(n ? n : 1, sizeof *path);
    uint32_t *plen = calloc(n ? n : 1, sizeof *plen);
    item *it = NULL;
    uint64_t nfolders = 0;
    if (!tmp || !out || !pbuf || !path || !plen || ht_init(&taken) || ht_init(&dups)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    for (size_t i = 0; i < n; ++i) {
        if (e[i].name_n > VG_MAX_PATH) { seterr(err, errlen, "%s: file %zu's name is longer than %u bytes", who, i, VG_MAX_PATH); goto done; }
        size_t t = to_utf8(e[i].name, e[i].name_n, tmp);
        size_t k = clean_path(tmp, t, flat, out);
        if (k == 0 && e[i].kind == VG_DIR) { path[i] = NULL; plen[i] = 0; continue; }   /* the root */
        if (k == 0) { memcpy(out, "%2E", 3); k = 3; }
        if (k > VG_MAX_PATH) { seterr(err, errlen, "%s: file %zu's path is longer than %u bytes", who, i, VG_MAX_PATH); goto done; }
        path[i] = pool_alloc(&P, k + 1);
        if (!path[i]) { seterr(err, errlen, "%s: the paths take too much memory", who); goto done; }
        memcpy(path[i], out, k);
        path[i][k] = 0;
        plen[i] = (uint32_t)k;
    }
    /* the folders: every path's parents (its longest first: once one is there, so are its own) */
    if (!flat)
        for (size_t i = 0; i < n; ++i) {
            if (!path[i]) continue;
            uint32_t cut[VG_MAX_PATH / 2 + 2];
            uint64_t ch[VG_MAX_PATH / 2 + 2];
            int np = 0;
            uint64_t h = 0xcbf29ce484222325ull;
            for (uint32_t k = 0; k < plen[i]; ++k) {
                if (path[i][k] == '/') { ch[np] = h; cut[np++] = k; }
                h = fnv_step(h, (unsigned char)path[i][k]);
            }
            if (e[i].kind == VG_DIR) { ch[np] = h; cut[np++] = plen[i]; }   /* the folder itself, then its parents */
            while (np-- > 0) {
                int added;
                if (!ht_add(&taken, path[i], cut[np], ch[np], 1, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
                if (!added) break;
                if (++nfolders > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: more than %u folders", who, VG_MAX_MEMBERS); goto done; }
            }
        }
    /* the files, in directory order: a taken path gets ~2, ~3, … */
    uint64_t nfiles = 0;
    for (size_t i = 0; i < n; ++i) {
        if (e[i].kind == VG_DIR) continue;
        ++nfiles;
        int added;
        uint64_t h = fnv(path[i], plen[i]);
        if (!ht_add(&taken, path[i], plen[i], h, 2, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        if (added) continue;
        hslot *d = ht_add(&dups, path[i], plen[i], h, 2, &added);
        if (!d) { seterr(err, errlen, "%s: out of memory", who); goto done; }
        for (;;) {
            char suffix[16];
            int sl = snprintf(suffix, sizeof suffix, "~%u", d->v++);
            if (plen[i] + (size_t)sl > VG_MAX_PATH) { seterr(err, errlen, "%s: a renamed duplicate's path is too long", who); goto done; }
            char *p = pool_alloc(&P, plen[i] + (size_t)sl + 1);
            if (!p) { seterr(err, errlen, "%s: the paths take too much memory", who); goto done; }
            memcpy(p, path[i], plen[i]);
            memcpy(p + plen[i], suffix, (size_t)sl + 1);
            uint32_t pn = plen[i] + (uint32_t)sl;
            if (!ht_add(&taken, p, pn, fnv(p, pn), 2, &added)) { seterr(err, errlen, "%s: out of memory", who); goto done; }
            if (added) { path[i] = p; plen[i] = pn; break; }
        }
    }
    if (nfolders + nfiles > VG_MAX_MEMBERS) { seterr(err, errlen, "%s: more than %u members", who, VG_MAX_MEMBERS); goto done; }
    uint64_t ni = 0;
    it = calloc((size_t)(nfolders + nfiles) + 1, sizeof *it);
    if (!it) { seterr(err, errlen, "%s: out of memory", who); goto done; }
    for (size_t i = 0; i < taken.cap; ++i)
        if (taken.t[i].p && taken.t[i].v == 1) { it[ni].p = taken.t[i].p; it[ni].n = taken.t[i].n; it[ni++].file = NONE; }
    for (size_t i = 0; i < n; ++i) if (e[i].kind != VG_DIR) { it[ni].p = path[i]; it[ni].n = plen[i]; it[ni++].file = (uint32_t)i; }
    qsort(it, (size_t)ni, sizeof *it, cmp_item);
    for (uint64_t i = 0; i < ni; ++i) {
        vg_member m;
        vg_extent x;
        memset(&m, 0, sizeof m);
        memcpy(pbuf, it[i].p, it[i].n);
        pbuf[it[i].n] = 0;
        m.path = pbuf;
        if (it[i].file == NONE) m.kind = VG_DIR;
        else {
            const vgarc_entry *f = &e[it[i].file];
            m.kind = VG_FILE;
            m.where = where;
            if (f->kind == VG_LINK) { m.kind = VG_LINK; m.link = f->link; }
            else if (f->n) {
                x.at = f->at;
                x.n = f->n;
                m.size = f->n;
                m.nextents = 1;
                m.extents = &x;
            }
        }
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "%s: listing stopped by its caller", who); goto done; }
    }
    rc = VG_OK;
done:
    free(tmp);
    free(out);
    free(pbuf);
    free(path);
    free(plen);
    free(it);
    free(taken.t);
    free(dups.t);
    pool_free(&P);
    return rc;
}

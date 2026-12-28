/* test_unreal.c - the Unreal plugins: UPKG and UECHUNK versions 1, 2 and 3 (3: LZO blocks by the LZ model), UECHUNK 4
 * (UE4's wide chunk headers), AKPK version 1.
 *
 * UPKG: packages made here in each variant the plugin reads - Unreal Engine 1 (version 61: NUL-terminated names; 68),
 * OldUnreal 227 (an export flagged 0x100 with 4 more bytes), Unreal Engine 2 (128/29, a UTF-16 name), Vengeance (141/56
 * and 143/59, compressed into zlib chunks, and 141/57 not compressed), Unreal Engine 3 (Dishonored's 801/30 and
 * BioShock Infinite's 727/75, not compressed, zlib-compressed and LZO-compressed) - round-trip bit for bit; every export
 * is its bytes in the content under its path ("Outer/Name.Class"), exports that overlap share a piece, an export of no
 * bytes is an empty member, a path met twice gets "~2"; zlib blocks made by zlib cost the record a family unit, a zlib
 * block zlib does not make (stored blocks cut by hand) is a token unit, an LZO block is kept RAW and decoded by the
 * plugin's own LZO1X decoder (streams made here by a small LZO1X encoder that uses every instruction). UECHUNK: a
 * texture file cache of zlib and LZO chunks; AKPK: a Wwise pack with banks, streams and padding. Hostile containers and
 * records (cut, bytes flipped) are refused without a crash.
 *
 * Version 2 (UPKG 2, UECHUNK 2): every case above again, each LZO block now an LZOT segment (its ops in the record, its
 * literals from the content); an LZO package whose blocks hold every LZO1X instruction kind (counted as they are made)
 * rebuilt from its ops; a block with a byte after its stream's end is kept whole (RAW) in version 2 and refused by
 * version 1; a version 1 record still rebuilds through version 1 and is refused by version 2, and the other way round.
 * UNREAL_VERSION (1, 2 or 3, default 2) picks the version real files are run with.
 *
 * Version 4 (UECHUNK 4): UE4's compressed bulk data (64-bit chunk headers, as Little Nightmares' font assets keep their
 * font files): two wide chunks (zlib blocks, one stored by hand: a token unit; LZO blocks: the LZ model) round-trip
 * with their members; versions 1 to 3 do not recognise them; a narrow texture cache reads as version 3 reads it (the
 * same content and record but its magic); a wide chunk that does not add up, a field past 32 bits, a narrow chunk after
 * a wide one and a file cut short are refused; each version's encoder refuses the other's record.
 *
 * Extra arguments are real files (read only) to round-trip with whichever plugin recognises them, reported: members,
 * units (zlib family / tokens), RAW bytes, record size, decode and rebuild speed. Run it under ASan (VGFS_SANITIZE=ON)
 * for the fuzz loops to mean something.
 */
#define _GNU_SOURCE   /* (memmem) */
#include "ptest.h"
#include "lzopro.h"

#include <zlib.h>

#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const vg_plugin *UP, *EC, *AK, *P, *UP1, *EC1, *UP2, *EC2, *UP3, *EC3, *EC4, *UP4, *EC5, *UP5;
static int VER = 1;   /* the version UP and EC are */

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

/* ---- the plugin's calls over memory ------------------------------------------------------------------------------- */

typedef struct lmember { char *path; uint64_t size; uint32_t kind, where; uint64_t at; size_t nx; } lmember;
typedef struct listing { lmember *m; size_t n, cap; int order_ok, parents_ok; } listing;

static int collect(void *user, const vg_member *m)
{
    listing *l = user;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->m = realloc(l->m, l->cap * sizeof *l->m); }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->order_ok = 0;
    const char *slash = strrchr(m->path, '/');
    if (slash) {
        size_t pn = (size_t)(slash - m->path);
        int found = 0;
        for (size_t i = l->n; i-- > 0;)
            if (strlen(l->m[i].path) == pn && memcmp(l->m[i].path, m->path, pn) == 0 && l->m[i].kind == VG_DIR) { found = 1; break; }
        if (!found) l->parents_ok = 0;
    }
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) sum += m->extents[i].n;
    if (sum != m->size) l->order_ok = 0;
    lmember x = { strdup(m->path), m->size, m->kind, m->where, m->nextents ? m->extents[0].at : 0, m->nextents };
    l->m[l->n++] = x;
    return VG_OK;
}

static void free_listing(listing *l)
{
    for (size_t i = 0; i < l->n; ++i) free(l->m[i].path);
    free(l->m);
    memset(l, 0, sizeof *l);
}

static int do_list(const unsigned char *a, size_t n, listing *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return P->list(&r, collect, l, err, 256);
}

static const lmember *find_member(const listing *l, const char *path)
{
    for (size_t i = 0; i < l->n; ++i) if (strcmp(l->m[i].path, path) == 0) return &l->m[i];
    return NULL;
}

static int do_decode(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(content, 0, sizeof *content);
    memset(record, 0, sizeof *record);
    vg_writer cw = ptest_writer(content), rw = ptest_writer(record);
    return P->decode(&r, &cw, &rw, err, 256);
}

/* the container again from content + record, read in pieces of odd sizes in a scrambled order */
static int rebuild(const ptest_buf *content, const ptest_buf *record, unsigned char **out, uint64_t *outn, char *err)
{
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, content->p, content->n), r = ptest_reader(&rm, record->p, record->n);
    uint64_t n = P->encoded_size(&c, &r, err, 256);
    if (n == UINT64_MAX) return VG_ERR;
    void *e = P->encoder_open(&c, &r, err, 256);
    if (!e) return VG_ERR;
    unsigned char *b = malloc(n ? (size_t)n : 1);
    int rc = VG_OK;
    uint64_t step = 1 + rnd() % 70000;
    if (step < n / 20000) step = n / 20000 + 1;
    uint64_t nsteps = (n + step - 1) / step;
    uint64_t mul = 1;   /* a stride coprime with the steps' count: every step once, in a scrambled order */
    static const uint64_t PR[] = { 7, 11, 13, 17, 19, 23, 29, 31 };
    for (int t = 0; t < 8 && nsteps > 1; ++t) if (nsteps % PR[t]) { mul = PR[t]; break; }
    for (uint64_t k = 0; k < nsteps && rc == VG_OK; ++k) {
        uint64_t idx = (k * mul) % nsteps;
        uint64_t at = idx * step, m = n - at < step ? n - at : step;
        rc = P->encode(e, at, b + at, (size_t)m, err, 256);
    }
    P->encoder_close(e);
    if (rc != VG_OK) { free(b); return VG_ERR; }
    *out = b;
    *outn = n;
    return VG_OK;
}

static int round_trip(const unsigned char *a, size_t n, ptest_buf *content, ptest_buf *record, char *err)
{
    if (do_decode(a, n, content, record, err) != VG_OK) return 0;
    unsigned char *b;
    uint64_t bn;
    if (rebuild(content, record, &b, &bn, err) != VG_OK) return 0;
    int ok = bn == n && memcmp(a, b, n) == 0;
    if (!ok) snprintf(err, 256, "rebuilt %llu bytes, not the container's %zu bytes", (unsigned long long)bn, n);
    free(b);
    return ok;
}

/* ---- what a record holds (its documented layout) ------------------------------------------------------------------ */

static uint64_t le(const unsigned char *p, int n) { uint64_t v = 0; for (int i = n - 1; i >= 0; --i) v = v << 8 | p[i]; return v; }
static int getv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned b = p[(*i)++]; *v |= (uint64_t)(b & 0x7f) << s; if (!(b & 0x80)) return 0; }
    return -1;
}
typedef struct rstats { uint64_t raw, gapz, pieces, segs, fam, tok, vcopy, lzot, lzot_ops, lzot_n, rawseg, lzom, lzom_body, lzop; } rstats;
static void record_stats(const ptest_buf *r, rstats *s)
{
    memset(s, 0, sizeof *s);
    if (r->n < 64) return;
    const unsigned char *t = r->p + r->n - 64;
    s->raw = le(t + 24, 8);
    s->gapz = le(t + 32, 8);
    uint64_t ix = le(t + 40, 8), ixn = le(t + 48, 8);
    if (ix > r->n - 64 || ixn > r->n - 64 - ix) { memset(s, 0, sizeof *s); return; }   /* not a record (a failed decode's bytes) */
    const unsigned char *p = r->p + ix;
    size_t i = 0;
    uint64_t seg, np, v;
    if (getv(p, ixn, &i, &seg) || getv(p, ixn, &i, &np)) return;
    s->pieces = np;
    for (uint64_t k = 0; k < 2 * np; ++k) getv(p, ixn, &i, &v);
    if (!seg) return;
    getv(p, ixn, &i, &s->segs);
    uint64_t rat = 0;
    for (uint64_t k = 0; k < s->segs; ++k) {
        uint64_t kind, n, x, vn, rn, used;
        getv(p, ixn, &i, &kind);
        getv(p, ixn, &i, &n);
        if (kind == 0) { getv(p, ixn, &i, &x); s->vcopy++; }
        else if (kind == 1) { rat += n; s->rawseg += n; }
        else if (rat >= r->n) break;
        else if (kind == 3) { getv(p, ixn, &i, &x); getv(p, ixn, &i, &vn); getv(p, ixn, &i, &rn); s->lzot++; s->lzot_ops += rn; s->lzot_n += n; rat += rn; }
        else if (kind == 4) { getv(p, ixn, &i, &x); getv(p, ixn, &i, &vn); getv(p, ixn, &i, &rn); s->lzom++; s->lzom_body += rn; s->lzot_n += n; rat += rn; }
        else if (kind == 5) { getv(p, ixn, &i, &x); getv(p, ixn, &i, &vn); getv(p, ixn, &i, &rn); s->lzop++; rat += rn; }
        else {
            getv(p, ixn, &i, &x); getv(p, ixn, &i, &vn); getv(p, ixn, &i, &rn); getv(p, ixn, &i, &used);
            if (r->p[rat] == 2) s->fam++; else s->tok++;
            rat += rn;
        }
    }
}

/* ---- builders ------------------------------------------------------------------------------------------------------ */

typedef struct bb { unsigned char *p; size_t n, cap; } bb;
static void put(bb *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) { size_t c = b->cap ? b->cap * 2 : 4096; while (c < b->n + n) c *= 2; b->p = realloc(b->p, c); b->cap = c; }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void u8(bb *b, unsigned v) { unsigned char c = (unsigned char)v; put(b, &c, 1); }
static void u16(bb *b, unsigned v) { u8(b, v & 0xFF); u8(b, (v >> 8) & 0xFF); }
static void u32(bb *b, uint32_t v) { for (int i = 0; i < 4; ++i) u8(b, (v >> (8 * i)) & 0xFF); }
static void u64(bb *b, uint64_t v) { u32(b, (uint32_t)v); u32(b, (uint32_t)(v >> 32)); }
static void set32(bb *b, size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) b->p[at + i] = (unsigned char)(v >> (8 * i)); }
/* a compact index */
static void ci(bb *b, int32_t v)
{
    uint32_t a = v < 0 ? (uint32_t)-(int64_t)v : (uint32_t)v;
    unsigned c = (v < 0 ? 0x80 : 0) | (a & 0x3F);
    a >>= 6;
    if (a) c |= 0x40;
    u8(b, c);
    while (a) { c = a & 0x7F; a >>= 7; if (a) c |= 0x80; u8(b, c); }
}

/* ---- a small LZO1X encoder (for the tests: every instruction kind, not any real compressor's choices) ------------ */

static size_t lzo_ext(unsigned char *o, size_t len)   /* the zero bytes and the last byte of a long length */
{
    size_t k = 0;
    while (len > 255) { o[k++] = 0; len -= 255; }
    o[k++] = (unsigned char)len;
    return k;
}
/* the instruction kinds lzo_encode made (a bit each), and the LZO blocks made, since the counters were last cleared */
enum { K_FIRST = 1, K_FIRST_LONG = 2, K_RUN = 4, K_RUN_LONG = 8, K_M1A = 16, K_M1B = 32, K_M2 = 64, K_M3 = 128, K_M3_LONG = 256,
       K_M4 = 512, K_M4_LONG = 1024, K_S = 2048, K_ALL = 4095 };
static unsigned lzo_kinds;
static size_t lzo_blocks, lzo_pad;
static int lzo_pro = -1;   /* >= 0: LZO blocks by LZO Professional's compressor (lzopro.h), buffer offset lzo_pro + 16 x (block % 3) */   /* lzo_pad: a byte after the end marker of every lzo_pad-th block made (0: none) */
/* Encodes src: literal runs and matches found by a simple search (distances up to 49151), so that M1 (both kinds),
 * M2, M3 and M4 all occur in varied data. */
static size_t lzo_encode(const unsigned char *src, size_t n, unsigned char *o)
{
    size_t ip = 0, op = 0, lit = 0;   /* lit: literals pending from lit_at */
    size_t lit_at = 0;
    int state = -1;                   /* -1: nothing yet (the first byte rule) */
    size_t last_s_at = 0;             /* where the S bits of the instruction before are */
    while (ip <= n) {
        size_t best = 0, bdist = 0;
        if (ip + 3 <= n) {
            size_t lo = ip > 49151 ? ip - 49151 : 0;
            for (size_t cand = ip; cand-- > lo && ip - cand <= 49151;) {
                size_t L = 0;
                while (ip + L < n && src[cand + L] == src[ip + L] && L < 300) ++L;
                if (L > best) { best = L; bdist = ip - cand; }
                if (ip - cand > 4096 && best >= 3) break;
            }
        }
        int at_end = ip == n;
        if (!at_end && best < 3) { if (!lit) lit_at = ip; ++lit; ++ip; continue; }
        /* flush the literals */
        if (lit) {
            if (state == -1) {
                if (lit <= 238) { o[op++] = (unsigned char)(17 + lit); lzo_kinds |= K_FIRST; }
                else { o[op++] = 0; op += lzo_ext(o + op, lit - 18); lzo_kinds |= K_FIRST_LONG; }
                memcpy(o + op, src + lit_at, lit); op += lit;
                state = lit < 4 ? (int)lit : 4;
            } else if (lit <= 3 && state != 4 && state >= 0 && last_s_at) {
                o[last_s_at] |= (unsigned char)lit;
                lzo_kinds |= K_S;
                memcpy(o + op, src + lit_at, lit); op += lit;
                state = (int)lit;
            } else if (lit <= 3 && state == 0 && last_s_at) {
                o[last_s_at] |= (unsigned char)lit;
                memcpy(o + op, src + lit_at, lit); op += lit;
                state = (int)lit;
            } else {
                if (lit < 4) {   /* a short run where S bits are not free: give the literals as a 4+ run? pad with a match is not possible: use a run of >= 4 when available */
                    /* fall back: emit them as M-free literal run requires state 0 and length >= 4; make it 4+ by taking the match bytes as literals */
                    size_t extra = 4 - lit;
                    if (ip + extra > n) extra = n - ip;
                    lit += extra; ip += extra;
                    if (lit < 4) { /* at the very end: nothing better */ }
                    best = 0;
                }
                if (lit - 3 <= 15) { o[op++] = (unsigned char)(lit - 3); lzo_kinds |= K_RUN; }
                else { o[op++] = 0; op += lzo_ext(o + op, lit - 18); lzo_kinds |= K_RUN_LONG; }
                memcpy(o + op, src + lit_at, lit); op += lit;
                state = 4;
                last_s_at = 0;
                if (best < 3) { lit = 0; continue; }
                /* re-search the match from the new place */
                lit = 0;
                continue;
            }
            lit = 0;
        }
        if (at_end) break;
        size_t len = best, dist = bdist;
        /* choose the instruction */
        if (state == 4 && len == 3 && dist >= 2049 && dist <= 3072) {
            size_t d = dist - 2049;
            o[op++] = (unsigned char)((d & 3) << 2); o[op++] = (unsigned char)(d >> 2); last_s_at = op - 2;
            lzo_kinds |= K_M1B;
        } else if (state >= 1 && state <= 3 && len == 2 && dist <= 1024) {
            size_t d = dist - 1;
            o[op++] = (unsigned char)((d & 3) << 2); o[op++] = (unsigned char)(d >> 2); last_s_at = op - 2;
            lzo_kinds |= K_M1A;
        } else if (len >= 3 && len <= 8 && dist <= 2048) {
            size_t d = dist - 1;
            o[op++] = (unsigned char)(((len - 1) << 5) | ((d & 7) << 2)); o[op++] = (unsigned char)(d >> 3); last_s_at = op - 2;
            lzo_kinds |= K_M2;
        } else if (dist <= 16384) {
            size_t d = dist - 1;
            if (len - 2 <= 31) { o[op++] = (unsigned char)(32 | (len - 2)); lzo_kinds |= K_M3; }
            else { o[op++] = 32; op += lzo_ext(o + op, len - 2 - 31); lzo_kinds |= K_M3_LONG; }
            o[op++] = (unsigned char)((d & 63) << 2); o[op++] = (unsigned char)(d >> 6); last_s_at = op - 2;
        } else {
            size_t d = dist - 16384;
            unsigned hbit = (unsigned)((d >> 14) & 1);
            d &= 16383;
            if (len - 2 <= 7) { o[op++] = (unsigned char)(16 | (hbit << 3) | (len - 2)); lzo_kinds |= K_M4; }
            else { o[op++] = (unsigned char)(16 | (hbit << 3)); op += lzo_ext(o + op, len - 2 - 7); lzo_kinds |= K_M4_LONG; }
            o[op++] = (unsigned char)((d & 63) << 2); o[op++] = (unsigned char)(d >> 6); last_s_at = op - 2;
        }
        ip += len;
        state = 0;
    }
    o[op++] = 0x11; o[op++] = 0; o[op++] = 0;
    if (lzo_pad && ++lzo_blocks % lzo_pad == 0) o[op++] = 0x5A;   /* a byte after the stream's end */
    else if (!lzo_pad) ++lzo_blocks;
    return op;
}

/* ---- packages made here ---------------------------------------------------------------------------------------- */

/* the exports every made package holds: name, number (UE3/Vengeance), class (an import), outer (an export, 1-based),
 * data (NULL: no bytes), and whether its bytes are inside the export before it (1) or begin inside it (2: overlap) */
typedef struct xdef { const char *name; uint32_t num; int32_t cls, outer; size_t n; int inside; } xdef;
enum { V_UE1_61, V_UE1_68, V_227, V_UE2, V_VENG56, V_VENG59, V_VENG57, V_UE3_30, V_UE3_75 };

static const char *const NAMES[] = { "None", "Core", "Engine", "Class", "Package", "Texture", "Skins", "JBunny", "Other",
                                     "Sub", "Sound", "Walk", "Tail" };
enum { N_NONE, N_CORE, N_ENGINE, N_CLASS, N_PACKAGE, N_TEXTURE, N_SKINS, N_JBUNNY, N_OTHER, N_SUB, N_SOUND, N_WALK, N_TAIL, N_COUNT };
/* imports: 1 Engine (a package), 2 Texture (a class in Engine), 3 Package (a class), 4 Sound (a class) */
static const xdef XS[] = {
    { "Skins", 0, -3, 0, 0, 0 },        /* Skins.Package, no bytes */
    { "JBunny", 0, -2, 1, 30000, 0 },   /* Skins/JBunny.Texture */
    { "Other", 0, -2, 0, 5000, 0 },
    { "Other", 0, -2, 0, 777, 0 },      /* the same path: ~2 */
    { "Sub", 0, -2, 0, 100, 1 },        /* inside Other~2's bytes */
    { "Walk", 3, -4, 1, 12345, 0 },     /* Skins/Walk_2.Sound (UE3/Vengeance numbers) */
    { "Tail", 0, -2, 0, 3000, 2 },      /* its first 500 bytes are Walk's last: the piece grows */
    { "None", 0, 0, 0, 0, 0 },          /* a removed slot: not a member */
};
#define NX (sizeof XS / sizeof XS[0])

static int name_of(const char *s) { for (int i = 0; i < N_COUNT; ++i) if (strcmp(NAMES[i], s) == 0) return i; return -1; }

/* every export's bytes (made once) */
static unsigned char *XDATA[NX];
static void make_xdata(void)
{
    for (size_t i = 0; i < NX; ++i) {
        XDATA[i] = malloc(XS[i].n + 1);
        for (size_t k = 0; k < XS[i].n; ++k)   /* compressible, but not too much: text with noise */
            XDATA[i][k] = (unsigned char)(k % 7 ? (uint64_t)(unsigned char)"unreal tournament bunny "[(k * (i + 3)) % 24] : rnd() & 0xFF);
    }
}

/* the body of a package (names, imports, exports, data) laid out from view byte `at`; offsets in the view */
typedef struct madepkg { bb b; uint64_t xat[NX]; } madepkg;

static void name_entry(bb *b, int v, int i)
{
    const char *s = NAMES[i];
    size_t L = strlen(s) + 1;
    if (v == V_UE1_61) { put(b, s, L); u32(b, 0x70010); return; }
    if (v == V_VENG56 || v == V_VENG59 || v == V_VENG57) {   /* UTF-16, a positive length, 64-bit flags */
        ci(b, (int32_t)L);
        for (size_t k = 0; k < L; ++k) u16(b, (unsigned char)s[k]);
        u64(b, 0x0007041000000000ull);
        return;
    }
    if (v == V_UE3_30 || v == V_UE3_75) {
        if (i == N_WALK) { u32(b, (uint32_t)-(int32_t)L); for (size_t k = 0; k < L; ++k) u16(b, (unsigned char)s[k]); }
        else { u32(b, (uint32_t)L); put(b, s, L); }
        u64(b, 0x0007001000000000ull);
        return;
    }
    if (v == V_UE2 && i == N_WALK) { ci(b, -(int32_t)L); for (size_t k = 0; k < L; ++k) u16(b, (unsigned char)s[k]); u32(b, 0x70010); return; }
    ci(b, (int32_t)L);
    put(b, s, L);
    u32(b, 0x70010);
}
static void fname(bb *b, int v, int idx, uint32_t num)
{
    if (v == V_UE3_30 || v == V_UE3_75) { u32(b, (uint32_t)idx); u32(b, num); }
    else if (v >= V_VENG56 && v <= V_VENG57) { ci(b, idx); u32(b, num); }
    else ci(b, idx);
}
static void import_table(bb *b, int v)
{
    static const int IM[4][4] = { { N_CORE, N_PACKAGE, 0, N_ENGINE }, { N_CORE, N_CLASS, -1, N_TEXTURE }, { N_CORE, N_CLASS, 0, N_PACKAGE }, { N_CORE, N_CLASS, -1, N_SOUND } };
    for (int i = 0; i < 4; ++i) {
        if (v == V_UE3_30 || v == V_UE3_75) { fname(b, v, IM[i][0], 0); fname(b, v, IM[i][1], 0); u32(b, (uint32_t)IM[i][2]); fname(b, v, IM[i][3], 0); }
        else { fname(b, v, IM[i][0], 0); fname(b, v, IM[i][1], 0); u32(b, (uint32_t)IM[i][2]); fname(b, v, IM[i][3], 0); }
    }
}
static void export_entry(bb *b, int v, size_t i, uint64_t at)
{
    const xdef *x = &XS[i];
    int nm = name_of(x->name);
    uint32_t num = (v == V_UE3_30 || v == V_UE3_75 || (v >= V_VENG56 && v <= V_VENG57)) ? x->num : 0;
    if (v == V_UE3_30 || v == V_UE3_75) {
        u32(b, (uint32_t)x->cls); u32(b, 0); u32(b, (uint32_t)x->outer); u32(b, (uint32_t)nm); u32(b, num); u32(b, 0);
        u64(b, 0x0004000000070004ull); u32(b, (uint32_t)x->n); u32(b, x->n ? (uint32_t)at : 0); u32(b, i == 1);
        if (v == V_UE3_75) {
            if (i == 1) {   /* entries of 1, 0 and 2 numbers */
                u32(b, 3);
                for (uint32_t m = 1, e = 0; e < 3; ++e, m = e == 1 ? 0 : 2) { u32(b, m); for (uint32_t k = 0; k < m; ++k) u32(b, 7 + k); for (int k = 0; k < 16; ++k) u8(b, (unsigned)k); u32(b, 9); }
            }
            else u32(b, 0);
        } else { u32(b, i == 1 ? 2 : 0); if (i == 1) { u32(b, 5); u32(b, 6); } for (int k = 0; k < 16; ++k) u8(b, 0); u32(b, 0); }
        return;
    }
    ci(b, x->cls); ci(b, 0); u32(b, (uint32_t)x->outer);
    if (v >= V_VENG56 && v <= V_VENG57) { u32(b, 0); fname(b, v, nm, num); u64(b, 0x70004); ci(b, (int32_t)x->n); if (x->n) ci(b, (int32_t)at); u32(b, i & 1); return; }
    fname(b, v, nm, 0);
    uint32_t fl = (v == V_227 && i == 2) ? 0x70104 : 0x70004;
    u32(b, fl);
    ci(b, (int32_t)x->n);
    if (v == V_227 && (fl & 0x100)) u32(b, 0x02000033);
    if (x->n) ci(b, (int32_t)at);
}

/* the package as a view (uncompressed), its summary first; *sum_n: the summary's size; tables' places written into it */
static bb make_view(int v, uint64_t *sum_n)
{
    bb b = { 0 };
    uint32_t ver = v == V_UE1_61 ? 61 : v == V_UE1_68 ? 68 : v == V_227 ? 69 : v == V_UE2 ? 128 : v == V_VENG56 ? 141 : v == V_VENG57 ? 141 : v == V_VENG59 ? 143 : v == V_UE3_30 ? 801 : 727;
    uint32_t lic = v == V_227 ? 227 : v == V_UE2 ? 29 : v == V_VENG56 ? 56 : v == V_VENG57 ? 57 : v == V_VENG59 ? 59 : v == V_UE3_30 ? 30 : v == V_UE3_75 ? 75 : 0;
    int ue3 = v == V_UE3_30 || v == V_UE3_75;
    u32(&b, 0x9E2A83C1u); u16(&b, ver); u16(&b, lic);
    size_t f_at;
    if (ue3) {
        u32(&b, 0); if (v == V_UE3_75) u32(&b, 0);
        u32(&b, 5); put(&b, "None", 5);
    }
    u32(&b, 0x00000001);
    f_at = b.n;
    for (int k = 0; k < (ue3 ? 7 : 6); ++k) u32(&b, 0);
    if (ue3) { for (int k = 0; k < (v == V_UE3_30 ? 4 : 1); ++k) u32(&b, 0); }
    if (ver < 68) u64(&b, 0);
    else {
        for (int k = 0; k < 16; ++k) u8(&b, (unsigned)(k * 17));
        u32(&b, 1); u32(&b, (uint32_t)NX); u32(&b, N_COUNT); if (ue3) u32(&b, 0);
    }
    if (ue3) { u32(&b, 6829); u32(&b, 133); u32(&b, 0); u32(&b, 0); u32(&b, 0x12345678); u32(&b, 0); }
    *sum_n = b.n;
    bb names = { 0 }, imps = { 0 }, exps = { 0 };
    for (int i = 0; i < N_COUNT; ++i) name_entry(&names, v, i);
    import_table(&imps, v);
    uint64_t no, io, eo, dep = 0, xat[NX];
    if (ue3) {
        /* summary, names, imports, exports, depends, data (fixed-size export entries: their size is known first) */
        for (size_t i = 0; i < NX; ++i) export_entry(&exps, v, i, 0);
        no = b.n; io = no + names.n; eo = io + imps.n; dep = eo + exps.n;
        uint64_t d = dep + 4 * NX;
        exps.n = 0;
        for (size_t i = 0; i < NX; ++i) {
            if (XS[i].inside == 1) xat[i] = xat[i - 1] + 10;
            else if (XS[i].inside == 2) { xat[i] = xat[i - 1] + XS[i - 1].n - 500; d += XS[i].n - 500; }
            else { xat[i] = d; d += XS[i].n; }
            export_entry(&exps, v, i, xat[i]);
        }
        put(&b, names.p, names.n); put(&b, imps.p, imps.n); put(&b, exps.p, exps.n);
        for (size_t i = 0; i < NX; ++i) u32(&b, 0);
        for (size_t i = 0; i < NX; ++i) {
            if (!XS[i].inside) put(&b, XDATA[i], XS[i].n);
            else if (XS[i].inside == 2) put(&b, XDATA[i] + 500, XS[i].n - 500);
        }
    } else {
        /* summary, names, data, imports, exports (as Unreal Engine 1 and 2 lay them out) */
        no = b.n;
        put(&b, names.p, names.n);
        u8(&b, 0xAB);   /* a byte between the tables and the data */
        for (size_t i = 0; i < NX; ++i) {
            if (XS[i].inside == 1) { xat[i] = xat[i - 1] + 10; continue; }
            if (XS[i].inside == 2) { xat[i] = xat[i - 1] + XS[i - 1].n - 500; put(&b, XDATA[i] + 500, XS[i].n - 500); continue; }
            xat[i] = b.n;
            put(&b, XDATA[i], XS[i].n);
        }
        io = b.n;
        put(&b, imps.p, imps.n);
        eo = b.n;
        for (size_t i = 0; i < NX; ++i) export_entry(&b, v, i, xat[i]);
    }
    /* the inside export's bytes are its host's: make its data match */
    for (size_t i = 0; i < NX; ++i) if (XS[i].inside == 1) memcpy(XDATA[i], b.p + xat[i], XS[i].n);
        else if (XS[i].inside == 2) memcpy(XDATA[i], b.p + xat[i], 500);
    set32(&b, f_at, N_COUNT); set32(&b, f_at + 4, (uint32_t)no); set32(&b, f_at + 8, (uint32_t)NX); set32(&b, f_at + 12, (uint32_t)eo);
    set32(&b, f_at + 16, 4); set32(&b, f_at + 20, (uint32_t)io);
    if (ue3) set32(&b, f_at + 24, (uint32_t)dep);
    free(names.p); free(imps.p); free(exps.p);
    return b;
}

/* a zlib stream zlib's deflate does not make: stored blocks of 1000 bytes */
static size_t zlib_stored(const unsigned char *s, size_t n, unsigned char *o)
{
    size_t k = 0;
    o[k++] = 0x78; o[k++] = 0x01;
    for (size_t at = 0; at < n || at == 0;) {
        size_t m = n - at < 1000 ? n - at : 1000;
        int last = at + m == n;
        o[k++] = (unsigned char)last;
        o[k++] = (unsigned char)m; o[k++] = (unsigned char)(m >> 8); o[k++] = (unsigned char)~m; o[k++] = (unsigned char)(~m >> 8);
        memcpy(o + k, s + at, m); k += m; at += m;
        if (last) break;
    }
    uint32_t a = (uint32_t)adler32(1, s, (uInt)n);
    o[k++] = (unsigned char)(a >> 24); o[k++] = (unsigned char)(a >> 16); o[k++] = (unsigned char)(a >> 8); o[k++] = (unsigned char)a;
    return k;
}

/* a UE3 chunk of src (block size bs): block kinds by method (1 zlib, 2 LZO, 3 zlib with the third block stored by hand) */
static void ue3_chunk_make(bb *o, const unsigned char *src, size_t n, uint32_t bs, int method)
{
    size_t nb = (n + bs - 1) / bs;
    bb data = { 0 };
    size_t hat = o->n;
    u32(o, 0x9E2A83C1u); u32(o, bs); u32(o, 0); u32(o, (uint32_t)n);
    size_t tat = o->n;
    for (size_t i = 0; i < nb; ++i) { u32(o, 0); u32(o, 0); }
    unsigned char *z = malloc(2 * bs + 1024);
    for (size_t i = 0; i < nb; ++i) {
        size_t m = n - i * bs < bs ? n - i * bs : bs, zn;
        if ((method == 2 || (method == 4 && i % 2)) && lzo_pro >= 0) { zn = lzopro_compress(src + i * bs, m, (uint32_t)lzo_pro + 16u * (uint32_t)(i % 3), z, 2 * bs + 1024); lzo_blocks++; }
        else if (method == 2 || (method == 4 && i % 2)) zn = lzo_encode(src + i * bs, m, z);
        else if (method == 3 && i == 2) zn = zlib_stored(src + i * bs, m, z);
        else { uLongf q = 2 * bs + 1024; compress2(z, &q, src + i * bs, (uLong)m, 6); zn = q; }
        put(&data, z, zn);
        set32(o, tat + 8 * i, (uint32_t)zn); set32(o, tat + 8 * i + 4, (uint32_t)m);
    }
    set32(o, hat + 8, (uint32_t)data.n);
    put(o, data.p, data.n);
    free(data.p);
    free(z);
}

/* a UE4 (wide) chunk of src: every field 64-bit, block kinds by method as ue3_chunk_make's */
static void ue4_chunk_make(bb *o, const unsigned char *src, size_t n, uint32_t bs, int method)
{
    size_t nb = (n + bs - 1) / bs;
    bb data = { 0 };
    size_t hat = o->n;
    u64(o, 0x9E2A83C1u); u64(o, bs); u64(o, 0); u64(o, (uint64_t)n);
    size_t tat = o->n;
    for (size_t i = 0; i < nb; ++i) { u64(o, 0); u64(o, 0); }
    unsigned char *z = malloc(2 * bs + 1024);
    for (size_t i = 0; i < nb; ++i) {
        size_t m = n - i * bs < bs ? n - i * bs : bs, zn;
        if (method == 2 && lzo_pro >= 0) { zn = lzopro_compress(src + i * bs, m, (uint32_t)lzo_pro + 16u * (uint32_t)(i % 3), z, 2 * bs + 1024); lzo_blocks++; }
        else if (method == 2) zn = lzo_encode(src + i * bs, m, z);
        else if (method == 3 && i == 2) zn = zlib_stored(src + i * bs, m, z);
        else { uLongf q = 2 * bs + 1024; compress2(z, &q, src + i * bs, (uLong)m, 9); zn = q; }
        put(&data, z, zn);
        set32(o, tat + 16 * i, (uint32_t)zn); set32(o, tat + 16 * i + 8, (uint32_t)m);
    }
    set32(o, hat + 16, (uint32_t)data.n);
    put(o, data.p, data.n);
    free(data.p);
    free(z);
}

/* the package as a file: the view itself, or compressed as its family does */
static bb make_package(int v, int method)
{
    uint64_t sn;
    bb V = make_view(v, &sn);
    if (!method) return V;
    bb f = { 0 };
    if (v >= V_VENG56 && v <= V_VENG57) {
        /* the summary (with the compressed flag), the chunk table, chunks of 4096 view bytes */
        size_t nc = (V.n - sn + 4095) / 4096;
        put(&f, V.p, sn);
        f.p[8] |= 0x00; f.p[10] |= 0x02;   /* flags 0x20000 */
        u32(&f, (uint32_t)nc);
        size_t tat = f.n;
        for (size_t i = 0; i < nc; ++i) u32(&f, 0);
        unsigned char *z = malloc(16384);
        for (size_t i = 0; i < nc; ++i) {
            set32(&f, tat + 4 * i, (uint32_t)f.n);
            size_t at = sn + 4096 * i, m = V.n - at < 4096 ? V.n - at : 4096, zn;
            if (i == 1) zn = zlib_stored(V.p + at, m, z);
            else { uLongf q = 16384; compress2(z, &q, V.p + at, (uLong)m, 9); zn = q; }
            u32(&f, (uint32_t)zn);
            if (v != V_VENG56) u32(&f, (uint32_t)m);
            put(&f, z, zn);
        }
        free(z);
    } else {
        /* the summary with its chunk table (two chunks), then the chunks */
        uint32_t cf = method == 2 || method == 4 ? 2 : 1;
        size_t half = sn + (V.n - sn) / 2;
        bb s = { 0 };
        put(&s, V.p, sn - 8);                       /* up to the compression flags and chunk count */
        set32(&s, 8, 0);
        s.n -= 8;
        u32(&s, cf); u32(&s, 2);
        size_t ct = s.n;
        for (int i = 0; i < 8; ++i) u32(&s, 0);
        u32(&s, 0x12345678); u32(&s, 0);            /* the rest of the summary */
        put(&f, s.p, s.n);
        size_t c0 = f.n;
        ue3_chunk_make(&f, V.p + sn, half - sn, 2048, method);
        size_t c1 = f.n;
        ue3_chunk_make(&f, V.p + half, V.n - half, 2048, method);
        uint32_t cv[8] = { (uint32_t)sn, (uint32_t)(half - sn), (uint32_t)c0, (uint32_t)(c1 - c0), (uint32_t)half, (uint32_t)(V.n - half), (uint32_t)c1, (uint32_t)(f.n - c1) };
        for (int i = 0; i < 8; ++i) set32(&f, ct + 4 * i, cv[i]);
        f.p[0x15 + (v == V_UE3_75 ? 4 : 0) + 3] |= 0x02;   /* flags: stored compressed (0x02000000) */
        free(s.p);
    }
    free(V.p);
    return f;
}

static const char *const VNAME[] = { "UE1 61", "UE1 68", "227", "UE2 128/29", "BioShock 141/56", "BioShock 2 143/59", "BioShock 2 141/57", "Dishonored 801/30", "BioShock Infinite 727/75" };

/* the members of a made package, each its bytes in the content */
static void check_members(int v, const unsigned char *a, size_t n, const ptest_buf *content)
{
    listing l;
    char err[256] = "";
    CHECK(do_list(a, n, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok);
    int ue3n = v >= V_VENG56;
    const char *paths[NX] = { "Skins.Package", "Skins/JBunny.Texture", "Other.Texture", "Other.Texture~2", "Sub.Texture",
                              ue3n ? "Skins/Walk_2.Sound" : "Skins/Walk.Sound", "Tail.Texture", NULL };
    size_t files = 0;
    for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
    CHECK(files == NX - 1);
    for (size_t i = 0; i + 1 < NX; ++i) {
        const lmember *m = find_member(&l, paths[i]);
        CHECK(m != NULL);
        if (!m) { fprintf(stderr, "  %s: no %s\n", VNAME[v], paths[i]); continue; }
        CHECK(m->size == XS[i].n && m->where == VG_IN_CONTENT);
        if (m->size && m->at + m->size <= content->n) CHECK(memcmp(content->p + m->at, XDATA[i], XS[i].n) == 0);
    }
    CHECK(find_member(&l, "Skins") && find_member(&l, "Skins")->kind == VG_DIR);
    free_listing(&l);
}

/* damaged copies of a container are refused or decode to themselves; damaged records never crash the encoder */
static void fuzz(const unsigned char *a, size_t n, const ptest_buf *record, const ptest_buf *content, int rounds)
{
    char err[256];
    unsigned char *m = malloc(n + 1);
    for (int r = 0; r < rounds; ++r) {
        memcpy(m, a, n);
        size_t mn = n;
        int k = (int)(rnd() % 4);
        if (k == 0) mn = (size_t)(rnd() % (n + 1));
        else for (int j = 0; j < 1 + (int)(rnd() % 8); ++j) {
            size_t at = k == 1 ? rnd() % (n < 512 ? n : 512) : rnd() % n;   /* the header and tables are where damage tells */
            m[at] = k == 3 ? (unsigned char)(m[at] ^ (1u << (rnd() % 8))) : (unsigned char)rnd();
        }
        listing l;
        if (do_list(m, mn, &l, err) == VG_OK) free_listing(&l);
        ptest_buf c, rec;
        if (do_decode(m, mn, &c, &rec, err) == VG_OK) {
            unsigned char *b;
            uint64_t bn;
            int ok = rebuild(&c, &rec, &b, &bn, err) == VG_OK && bn == mn && memcmp(b, m, mn) == 0;
            CHECK(ok);
            if (ok) free(b);
        }
        free(c.p);
        free(rec.p);
    }
    free(m);
    /* records */
    unsigned char *rm = malloc(record->n + 1);
    for (int r = 0; r < rounds; ++r) {
        memcpy(rm, record->p, record->n);
        size_t rn = record->n;
        if (rnd() % 3 == 0) rn = (size_t)(rnd() % (rn + 1));
        else for (int j = 0; j < 1 + (int)(rnd() % 4); ++j) {
            size_t at = rnd() % 2 ? rn - 1 - rnd() % (rn < 200 ? rn : 200) : rnd() % rn;   /* the index and trailer, or anywhere */
            rm[at] ^= (unsigned char)(1u << (rnd() % 8));
        }
        ptest_mem cm, mm;
        vg_reader c = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&mm, rm, rn);
        uint64_t sz = P->encoded_size(&c, &rr, err, 256);
        void *e = P->encoder_open(&c, &rr, err, 256);
        if (e) {
            if (sz != UINT64_MAX && sz < (1u << 28)) {
                unsigned char *b = malloc(sz ? (size_t)sz : 1);
                for (uint64_t at = 0; at < sz; at += 4093) P->encode(e, at, b + at, (size_t)(sz - at < 4093 ? sz - at : 4093), err, 256);
                free(b);
            }
            P->encoder_close(e);
        }
    }
    free(rm);
}

static void test_packages(int rounds)
{
    char err[256] = "";
    P = UP;
    if (!XDATA[0]) make_xdata();
    static const struct { int v, method; } CASES[] = {
        { V_UE1_61, 0 }, { V_UE1_68, 0 }, { V_227, 0 }, { V_UE2, 0 }, { V_VENG57, 0 }, { V_VENG56, 1 }, { V_VENG59, 1 },
        { V_UE3_30, 0 }, { V_UE3_30, 1 }, { V_UE3_30, 2 }, { V_UE3_30, 3 }, { V_UE3_75, 0 }, { V_UE3_75, 2 }, { V_UE3_75, 3 },
    };
    for (size_t t = 0; t < sizeof CASES / sizeof CASES[0]; ++t) {
        int v = CASES[t].v, method = CASES[t].method;
        lzo_blocks = 0;
        bb a = make_package(v, method);
        size_t nlzo = lzo_blocks;
        ptest_mem mm;
        vg_reader r = ptest_reader(&mm, a.p, a.n);
        CHECK(UP->recognise(&r) == 1 && EC->recognise(&r) == 0 && AK->recognise(&r) == 0);
        ptest_buf content, record;
        int ok = round_trip(a.p, a.n, &content, &record, err);
        CHECK(ok);
        if (!ok) { fprintf(stderr, "  %s (method %d): %s\n", VNAME[v], method, err); free(a.p); continue; }
        check_members(v, a.p, a.n, &content);
        /* the content is the exports' bytes: every one once (the inside one in its host's) */
        size_t want = 0;
        for (size_t i = 0; i < NX; ++i) want += XS[i].inside == 1 ? 0 : XS[i].inside == 2 ? XS[i].n - 500 : XS[i].n;
        CHECK(content.n == want);
        rstats s;
        record_stats(&record, &s);
        if (method == 0) CHECK(s.segs == 0 && s.raw == 0 && record.n < 1200);
        if (method == 1) CHECK(s.fam > 0 && s.tok == (v == V_VENG56 || v == V_VENG59 ? 1u : 0u));
        if (method == 3) CHECK(s.fam > 0 && s.tok == 2);   /* the third block of each of the two chunks */
        if (method == 2 && VER == 1) CHECK(s.fam == 0 && s.tok == 0 && s.lzot == 0 && s.raw > a.n / 2);   /* LZO blocks are RAW */
        if (method == 2 && VER == 2) {   /* LZO blocks are their ops: RAW only the summary and the chunk headers */
            CHECK(s.fam == 0 && s.tok == 0 && nlzo > 4 && s.lzot == nlzo && s.lzot_n > a.n / 2 && s.rawseg < 600);
            CHECK(s.lzot_ops < s.lzot_n * 3 / 4 && s.raw == s.rawseg + s.lzot_ops && record.n < a.n * 3 / 4);   /* this encoder: few literals */
        }
        if (method != 2) CHECK(s.lzot == 0);
        if (v == V_VENG56 || v == V_VENG59) CHECK(s.vcopy == 1);
        {   /* record_kept (arc-reckept): nothing kept when every block is a family unit or the package is not compressed;
               token units, version 1's RAW LZO blocks (at most the RAW bytes) and later versions' ops are kept */
            ptest_mem rk;
            vg_reader rr = ptest_reader(&rk, record.p, record.n);
            const uint64_t k = P->record_kept ? P->record_kept(&rr) : UINT64_MAX;
            if (method == 0 || (method == 1 && s.tok == 0)) CHECK(k == 0);
            else if (method == 2 && VER == 1) CHECK(k > 0 && k <= s.rawseg);
            else if (method == 2) CHECK(k == s.lzot_ops + s.lzom_body);
            else CHECK(k > 0 && k != UINT64_MAX);
        }
        fprintf(stderr, "  v%d %-26s method %d: %6zu bytes, content %6zu, record %6zu (units %llu family, %llu tokens; LZOT %llu, ops %llu; RAW %llu)\n",
                VER, VNAME[v], method, a.n, content.n, record.n, (unsigned long long)s.fam, (unsigned long long)s.tok,
                (unsigned long long)s.lzot, (unsigned long long)s.lzot_ops, (unsigned long long)s.rawseg);
        fuzz(a.p, a.n, &record, &content, rounds);
        free(content.p);
        free(record.p);
        free(a.p);
    }
    /* a version none of the variants is, and a LZX-compressed package: refused */
    bb a = make_package(V_UE3_30, 1);
    a.p[4] = 0x22;   /* version 802 */
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR);
    free(a.p);
    a = make_package(V_UE3_30, 1);
    for (size_t i = 0; i + 8 < a.n; ++i) if (le(a.p + i, 4) == 1 && le(a.p + i + 4, 4) == 2) { a.p[i] = 4; break; }   /* compression flags 4 */
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR && strstr(err, "LZX") != NULL);
    free(a.p);
    /* an export table that does not end where the depends table begins: misread, refused */
    uint64_t sn;
    a = make_view(V_UE3_30, &sn);
    for (size_t i = 0; i + 4 < sn; ++i) if (le(a.p + i, 4) == 0x00000001 && i == 0x15) { set32(&a, i + 4 + 24, (uint32_t)le(a.p + i + 4 + 24, 4) + 4); break; }
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR && strstr(err, "depends") != NULL);
    free(a.p);
}

/* ---- UECHUNK: a texture file cache ---------------------------------------------------------------------------------- */

static void test_chunks(int rounds)
{
    char err[256] = "";
    P = EC;
    bb f = { 0 };
    size_t sizes[4] = { 65536, 5000, 131072, 1 };
    int methods[4] = { 1, 2, 4, 2 };
    unsigned char *src = malloc(131072);
    size_t total = 0;
    lzo_blocks = 0;
    for (int i = 0; i < 4; ++i) {
        for (size_t k = 0; k < sizes[i]; ++k) src[k] = (unsigned char)(k % 5 ? (uint64_t)(unsigned char)"dxt1 mip data "[(k + (size_t)i) % 14] : rnd());
        ue3_chunk_make(&f, src, sizes[i], 16384, methods[i]);
        total += sizes[i];
    }
    ptest_mem mm;
    vg_reader r = ptest_reader(&mm, f.p, f.n);
    CHECK(EC->recognise(&r) == 1 && UP->recognise(&r) == 0);
    ptest_buf content, record;
    int ok = round_trip(f.p, f.n, &content, &record, err);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  tfc: %s\n", err);
    else {
        CHECK(content.n == total);
        listing l;
        CHECK(do_list(f.p, f.n, &l, err) == VG_OK);
        CHECK(l.n == 4 && strcmp(l.m[0].path, "chunk_000000000000") == 0 && l.m[3].size == 1);
        free_listing(&l);
        rstats s;
        record_stats(&record, &s);
        CHECK(s.fam > 0);
        CHECK(VER == 1 ? s.lzot == 0 : s.lzot == lzo_blocks && lzo_blocks >= 6);   /* chunks 2 and 4 all LZO, chunk 3 every other block */
        {   /* record_kept (arc-reckept): version 1 keeps the LZO blocks RAW, their view bytes covered by no segment, so its
               RAW bytes after the header count as kept (an upper bound); later versions keep them as LZOT ops or LZOM
               bodies, counted exactly, and the zlib blocks are family units */
            ptest_mem rk;
            vg_reader rr = ptest_reader(&rk, record.p, record.n);
            const uint64_t k = P->record_kept ? P->record_kept(&rr) : UINT64_MAX;
            if (VER == 1) CHECK(k > 0 && k <= s.rawseg);
            else if (s.tok == 0) CHECK(k == s.lzot_ops + s.lzom_body);
            else CHECK(k > s.lzot_ops + s.lzom_body && k != UINT64_MAX);
        }
        fprintf(stderr, "  v%d %-26s           %6zu bytes, content %6zu, record %6zu (units %llu family; LZOT %llu; RAW %llu)\n", VER, "texture file cache", f.n, content.n, record.n,
                (unsigned long long)s.fam, (unsigned long long)s.lzot, (unsigned long long)s.rawseg);
        fuzz(f.p, f.n, &record, &content, rounds);
        free(content.p);
        free(record.p);
    }
    /* a chunk cut short is refused */
    CHECK(do_decode(f.p, f.n - 3, &content, &record, err) == VG_ERR);
    free(content.p);
    free(record.p);
    free(src);
    free(f.p);
}

/* ---- UECHUNK 4: UE4's compressed bulk data (wide chunk headers) ---------------------------------------------------- */

static int foreign_refused(const vg_plugin *Q, const ptest_buf *content, const ptest_buf *record);

static int narrow_recognised(const unsigned char *a, size_t n)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    return EC1->recognise(&r) || EC2->recognise(&r) || EC3->recognise(&r);
}

static void test_wide(int rounds)
{
    char err[256] = "";
    const vg_plugin *was = P;
    P = EC4;
    size_t na = 300000, nb = 5000;
    unsigned char *src = malloc(na + nb);
    for (size_t k = 0; k < na + nb; ++k) src[k] = k % 7 ? (unsigned char)"glyf loca cmap hmtx "[(k / 3) % 20] : (unsigned char)rnd();
    bb f = { 0 };
    ue4_chunk_make(&f, src, na, 131072, 3);   /* three blocks: zlib, zlib, stored by hand */
    size_t at_b = f.n;
    ue4_chunk_make(&f, src + na, nb, 131072, 2);   /* one LZO block */
    ptest_mem mm;
    vg_reader r = ptest_reader(&mm, f.p, f.n);
    CHECK(EC4->recognise(&r) == 1);
    CHECK(!narrow_recognised(f.p, f.n));
    {   /* versions 1 to 3 refuse it outright */
        listing l;
        const vg_plugin *Q[3] = { EC1, EC2, EC3 };
        for (int q = 0; q < 3; ++q) {
            P = Q[q];
            CHECK(do_list(f.p, f.n, &l, err) == VG_ERR);
            ptest_buf c0, r0;
            CHECK(do_decode(f.p, f.n, &c0, &r0, err) == VG_ERR);   /* (nor decode it) */
            free(c0.p); free(r0.p);
        }
        P = EC4;
    }
    ptest_buf content, record;
    int ok = round_trip(f.p, f.n, &content, &record, err);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  wide chunks: %s\n", err);
    else {
        CHECK(content.n == na + nb && memcmp(content.p, src, na + nb) == 0);
        CHECK(record.n >= 64 && memcmp(record.p + record.n - 64, "VGUECH04", 8) == 0);
        listing l;
        CHECK(do_list(f.p, f.n, &l, err) == VG_OK);
        char nm[32];
        snprintf(nm, sizeof nm, "chunk_%012llx", (unsigned long long)at_b);
        CHECK(l.n == 2 && strcmp(l.m[0].path, "chunk_000000000000") == 0 && l.m[0].size == na && strcmp(l.m[1].path, nm) == 0 && l.m[1].size == nb);
        free_listing(&l);
        rstats s;
        record_stats(&record, &s);
        CHECK(s.fam == 2 && s.tok == 1 && s.lzom + s.lzot == 1);   /* zlib's own blocks, the hand-stored one, the LZO one */
        CHECK(s.rawseg >= 2 * (32 + 16));                          /* both wide headers kept as they are */
        CHECK(foreign_refused(EC3, &content, &record));
        fprintf(stderr, "  v4 %-26s           %6zu bytes, content %6zu, record %6zu (units %llu family, %llu tokens; LZ %llu)\n", "UE4 bulk data", f.n, content.n, record.n,
                (unsigned long long)s.fam, (unsigned long long)s.tok, (unsigned long long)(s.lzom + s.lzot));
        fuzz(f.p, f.n, &record, &content, rounds);
        free(content.p);
        free(record.p);
    }
    /* damaged: the compressed sum one off; a block size past 32 bits; a narrow chunk after a wide one; cut short */
    bb d = { 0 };
    put(&d, f.p, f.n);
    d.p[16] ^= 1;
    CHECK(do_decode(d.p, d.n, &content, &record, err) == VG_ERR);
    free(content.p); free(record.p);
    memcpy(d.p, f.p, f.n);
    d.p[12] = 1;   /* the block size's high half */
    { ptest_mem m2; vg_reader r2 = ptest_reader(&m2, d.p, d.n); CHECK(EC4->recognise(&r2) == 0); }
    CHECK(do_decode(d.p, d.n, &content, &record, err) == VG_ERR);
    free(content.p); free(record.p);
    memcpy(d.p, f.p, f.n);
    d.n = at_b;
    ue3_chunk_make(&d, src + na, nb, 16384, 1);
    CHECK(do_decode(d.p, d.n, &content, &record, err) == VG_ERR);
    free(content.p); free(record.p);
    CHECK(do_decode(f.p, f.n - 5, &content, &record, err) == VG_ERR);
    free(content.p); free(record.p);
    free(d.p);
    /* a narrow (UE3) texture cache: version 4 reads it as version 3 does, its record but the magic the same */
    bb t = { 0 };
    ue3_chunk_make(&t, src, 70000, 16384, 4);
    ue3_chunk_make(&t, src + 70000, 9000, 16384, 1);
    ptest_buf c3, r3, c4, r4;
    P = EC3;
    int ok3 = round_trip(t.p, t.n, &c3, &r3, err);
    P = EC4;
    int ok4 = round_trip(t.p, t.n, &c4, &r4, err);
    CHECK(ok3 && ok4);
    if (ok3 && ok4) {
        CHECK(c3.n == c4.n && memcmp(c3.p, c4.p, c3.n) == 0 && r3.n == r4.n);
        CHECK(r3.n == r4.n && memcmp(r3.p, r4.p, r3.n - 64) == 0 && memcmp(r3.p + r3.n - 56, r4.p + r4.n - 56, 56) == 0);
        CHECK(memcmp(r4.p + r4.n - 64, "VGUECH04", 8) == 0 && memcmp(r3.p + r3.n - 64, "VGUECH03", 8) == 0);
        CHECK(foreign_refused(EC3, &c4, &r4) && foreign_refused(EC4, &c3, &r3));
    }
    free(c3.p); free(r3.p); free(c4.p); free(r4.p);
    free(t.p);
    free(f.p);
    free(src);
    P = was;
}

/* ---- the LZO1X decoder, on streams made here ---------------------------------------------------------------------- */

static void test_lzo(void)
{
    /* through UECHUNK: one-block chunks of varied data, each its bytes again (version 2: from its ops too) */
    P = EC;
    char err[256];
    for (int t = 0; t < 40; ++t) {
        size_t n = 1 + rnd() % 60000;
        unsigned char *s = malloc(n);
        int kind = t % 4;
        for (size_t k = 0; k < n; ++k)
            s[k] = kind == 0 ? (unsigned char)rnd() : kind == 1 ? (unsigned char)(k / 300) : kind == 2 ? (unsigned char)"abcabcabd"[k % 9] : (unsigned char)(rnd() % 3 ? s[k ? k - 1 - (rnd() % (k < 40000 ? k : 40000)) % (k ? k : 1) : 0] : rnd());
        bb f = { 0 };
        ue3_chunk_make(&f, s, n, 65536, 2);
        ptest_buf c, r;
        int ok = do_decode(f.p, f.n, &c, &r, err) == VG_OK && c.n == n && memcmp(c.p, s, n) == 0;
        CHECK(ok);
        if (!ok) fprintf(stderr, "  LZO stream %d (%zu bytes): %s\n", t, n, err);
        if (ok && VER == 2) {   /* the stream as its ops, made again from them */
            rstats st;
            record_stats(&r, &st);
            unsigned char *b = NULL;
            uint64_t bn = 0;
            int same = rebuild(&c, &r, &b, &bn, err) == VG_OK && bn == f.n && memcmp(b, f.p, f.n) == 0;
            CHECK(same && st.lzot == 1 && st.rawseg == 24 && st.lzot_ops <= st.lzot_n);
            if (!same) fprintf(stderr, "  LZO stream %d (%zu bytes) from its ops: %s\n", t, n, err);
            free(b);
        }
        free(c.p); free(r.p); free(f.p); free(s);
    }
}

/* ---- version 2: LZO blocks as their ops ----------------------------------------------------------------------------- */

/* a container's record from one plugin, given to another plugin's encoder: refused */
static int foreign_refused(const vg_plugin *Q, const ptest_buf *content, const ptest_buf *record)
{
    char err[256] = "";
    ptest_mem cm, rm;
    vg_reader c = ptest_reader(&cm, content->p, content->n), r = ptest_reader(&rm, record->p, record->n);
    void *e = Q->encoder_open(&c, &r, err, 256);
    if (e) Q->encoder_close(e);
    return !e && Q->encoded_size(&c, &r, err, 256) == UINT64_MAX;
}

/* UPKG 4, UECHUNK 5: LZO blocks LZO Professional's compressor made (lzopro.h; buffer offsets 0, 16, 32 and 48, 64,
 * 80) are LZOP segments of two record bytes each, the same content as version 3; blocks another encoder made (the test's
 * own) are LZOM or LZOT as in version 3; UECHUNK 5 reads UE4's wide headers too; each version refuses the other's records */
static void test_lzop(void)
{
    char err[512];
    for (int pro = 0; pro <= 48; pro += 48) {
        lzo_pro = pro;
        lzo_blocks = 0;
        bb a = make_package(V_UE3_75, 2);
        size_t nblk = lzo_blocks;
        bb f = { 0 }, w = { 0 };
        unsigned char *src = malloc(70000);
        for (size_t k = 0; k < 70000; ++k) src[k] = (unsigned char)(k % 7 ? "texel mip "[k % 10] : rnd());
        size_t f0 = lzo_blocks;
        ue3_chunk_make(&f, src, 70000, 16384, 2);
        size_t fblk = lzo_blocks - f0;
        f0 = lzo_blocks;
        ue4_chunk_make(&w, src, 70000, 16384, 2);
        size_t wblk = lzo_blocks - f0;
        free(src);
        lzo_pro = -1;
        const unsigned char *x[3] = { a.p, f.p, w.p };
        size_t xn[3] = { a.n, f.n, w.n }, xb[3] = { nblk, fblk, wblk };
        for (int which = 0; which < 3; ++which) {
            const vg_plugin *Q4 = which ? EC5 : UP4, *Q3 = which == 2 ? EC4 : which ? EC3 : UP3;
            ptest_buf c3, r3, c4, r4;
            rstats s3, s4;
            P = Q3;
            CHECK(round_trip(x[which], xn[which], &c3, &r3, err));
            P = Q4;
            int ok = round_trip(x[which], xn[which], &c4, &r4, err);
            CHECK(ok);
            if (!ok) fprintf(stderr, "  LZOP %d: %s\n", which, err);
            record_stats(&r3, &s3);
            record_stats(&r4, &s4);
            CHECK(xb[which] > 0 && s4.lzop == xb[which] && s4.lzom == 0 && s4.lzot == 0 && s3.lzop == 0);
            CHECK(c3.n == c4.n && memcmp(c3.p, c4.p, c3.n) == 0 && r4.n < r3.n);
            CHECK(foreign_refused(Q3, &c4, &r4));
            fprintf(stderr, "  LZOP, buffer offsets from %d, %s: %zu LZO blocks, record %zu (version 3: %zu)\n", pro,
                    which == 0 ? "package" : which == 1 ? "texture cache" : "UE4 chunks", xb[which], r4.n, r3.n);
            if (which == 1 && pro == 0) fuzz(x[which], xn[which], &r4, &c4, 60);
            free(c3.p); free(r3.p); free(c4.p); free(r4.p);
        }
        free(a.p); free(f.p); free(w.p);
    }
    {   /* a block only buffer offset 944 makes: zeros (few dictionary entries written), then at 64592 "XYZ1", and 40
         * bytes on "XYZ2" (another hash entry, never written: the empty entry gives the distance (944 + position) mod
         * 65536 = 40): its record's two bytes are B0 03, the high byte read too; and a record under an older magic (UPKG
         * 3, UECHUNK 4) with LZOP segments is refused */
        size_t n = 70000;
        unsigned char *src = calloc(n, 1);
        memcpy(src + 64592, "XYZ1", 4);
        memcpy(src + 64632, "XYZ2", 4);
        for (size_t k = 66000; k < n; ++k) src[k] = (unsigned char)(k % 5 ? 'w' : (k * 7) & 0xff);
        bb f = { 0 };
        lzo_pro = 944;
        ue3_chunk_make(&f, src, n, 131072, 2);
        lzo_pro = -1;
        ptest_buf c5, r5;
        rstats s5;
        P = EC5;
        CHECK(round_trip(f.p, f.n, &c5, &r5, err));
        record_stats(&r5, &s5);
        CHECK(s5.lzop == 1);
        CHECK(memmem(r5.p, r5.n, "\xb0\x03", 2) != NULL);
        /* the same record under UECHUNK 4's magic: refused (LZOP segments are UECHUNK 5's) */
        unsigned char *mg = memmem(r5.p, r5.n, "VGUECH05", 8);
        CHECK(mg != NULL);
        if (mg) {
            mg[7] = '4';
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c5.p, c5.n), rr = ptest_reader(&rm, r5.p, r5.n);
            CHECK(EC4->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        }
        free(c5.p); free(r5.p); free(f.p); free(src);
        lzo_blocks = 0;
        bb a = make_package(V_UE3_75, 2);   /* (the test's own LZO blocks: a package to forge a UPKG 3 magic on) */
        lzo_pro = 0; lzo_blocks = 0;
        bb a2 = make_package(V_UE3_75, 2);
        lzo_pro = -1;
        ptest_buf c4, r4;
        P = UP4;
        CHECK(round_trip(a2.p, a2.n, &c4, &r4, err));
        unsigned char *mp = memmem(r4.p, r4.n, "VGUPKG04", 8);
        CHECK(mp != NULL);
        if (mp) {
            mp[7] = '3';
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c4.p, c4.n), rr = ptest_reader(&rm, r4.p, r4.n);
            CHECK(UP3->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        }
        free(c4.p); free(r4.p); free(a.p); free(a2.p);
    }
    {   /* the test's own LZO encoder: not LZO Professional's, so no LZOP segment */
        lzo_blocks = 0;
        bb a = make_package(V_UE3_75, 2);
        ptest_buf c4, r4;
        rstats s4;
        P = UP4;
        CHECK(round_trip(a.p, a.n, &c4, &r4, err));
        record_stats(&r4, &s4);
        CHECK(s4.lzop == 0 && s4.lzom + s4.lzot == lzo_blocks);
        free(c4.p); free(r4.p); free(a.p);
    }
    /* the compressor itself: deterministic, its output decodes to its input (by version 1's own decoder through UPKG),
     * and lzopro_find gives back an offset that makes the very bytes */
    {
        unsigned char *in = malloc(150000), *o1 = malloc(LZOPRO_BOUND(150000)), *o2 = malloc(LZOPRO_BOUND(150000));
        for (size_t k = 0; k < 150000; ++k) in[k] = (unsigned char)(k % 11 ? "abcdefgh"[(k * 7) % 8] : rnd());
        size_t n1 = lzopro_compress(in, 150000, 32, o1, LZOPRO_BOUND(150000)), n2 = lzopro_compress(in, 150000, 32, o2, LZOPRO_BOUND(150000));
        CHECK(n1 > 0 && n1 == n2 && memcmp(o1, o2, n1) == 0);
        uint32_t A = 9999;
        CHECK(lzopro_find(in, 150000, o1, n1, &A) == 1 && A <= 32);
        size_t n3 = lzopro_compress(in, 150000, A, o2, LZOPRO_BOUND(150000));
        CHECK(n3 == n1 && memcmp(o1, o2, n1) == 0);
        o1[n1 / 2] ^= 1;
        CHECK(lzopro_find(in, 150000, o1, n1, &A) == 0);
        CHECK(lzopro_compress(in, 150000, 0, o2, 100) == 0);   /* no room: nothing */
        free(in); free(o1); free(o2);
    }
}

static void test_lzot(void)
{
    char err[256] = "";
    rstats s;
    ptest_buf content, record, c1, r1;
    /* a UE3 package of LZO blocks and a texture cache of varied LZO chunks: every instruction kind among their blocks */
    lzo_kinds = 0;
    lzo_blocks = 0;
    bb a = make_package(V_UE3_30, 2);
    size_t nblk = lzo_blocks;
    bb f = { 0 };
    size_t total = 0;
    unsigned char *src = malloc(70000);
    for (int i = 0; i < 6; ++i) {   /* long runs, long literals, far matches: the long and far kinds */
        size_t n = 20000 + 10000 * (size_t)i;
        for (size_t k = 0; k < n; ++k)
            src[k] = i % 3 == 0 ? (unsigned char)rnd() : i % 3 == 1 ? (unsigned char)(k < 400 ? rnd() : k / 1000) : (unsigned char)(k >= 20000 && rnd() % 4 ? src[k - 18000 + rnd() % 3] : rnd() % 7);
        ue3_chunk_make(&f, src, n, 65536, 2);
        total += n;
    }
    free(src);
    size_t fblk = lzo_blocks - nblk;
    /* by hand, the kinds lzo_encode never makes: a 2-byte M1 match (after 1 to 3 literals) and an M4 of a long length */
    static const unsigned char HAND[] = {
        21, 'A', 'B', 'C', 'D',              /* the first literal run: 4 bytes (state 4) */
        77, 0, 'E',                          /* M2: 3 bytes from 4 back, then 1 literal (state 1) */
        6, 0, 'F', 'G',                      /* M1 (state 1): 2 bytes from 2 back, then 2 literals */
        32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        77, 0, 0,                            /* M3 of 20000 bytes (78 zero bytes, 77) from 1 back, no literals */
        16, 0, 36, 7, 0, 'X', 'Y', 'Z',      /* M4 of 300 bytes (a zero byte, 36) from 16385 back, then 3 literals */
        0x11, 0, 0 };                        /* the end */
    const size_t HAND_N = 12 + 20000 + 300 + 3;
    {
        size_t hat = f.n;
        u32(&f, 0x9E2A83C1u); u32(&f, 65536); u32(&f, (uint32_t)sizeof HAND); u32(&f, (uint32_t)HAND_N);
        u32(&f, (uint32_t)sizeof HAND); u32(&f, (uint32_t)HAND_N);
        put(&f, HAND, sizeof HAND);
        (void)hat;
        total += HAND_N;
        ++fblk;
        lzo_kinds |= K_FIRST | K_M2 | K_S | K_M1A | K_M3_LONG | K_M4_LONG;
    }
    CHECK(lzo_kinds == K_ALL);
    if (lzo_kinds != K_ALL) fprintf(stderr, "  instruction kinds made: %#x of %#x\n", lzo_kinds, (unsigned)K_ALL);
    P = UP2;
    int ok = round_trip(a.p, a.n, &content, &record, err);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  v2 LZO package: %s\n", err);
    record_stats(&record, &s);
    CHECK(s.lzot == nblk && s.lzot_ops < s.lzot_n * 3 / 4 && s.rawseg < 600);
    /* the version 1 record of it still rebuilds through version 1, and each version refuses the other's record */
    P = UP1;
    CHECK(round_trip(a.p, a.n, &c1, &r1, err));
    CHECK(c1.n == content.n && memcmp(c1.p, content.p, c1.n) == 0 && r1.n > record.n);
    CHECK(foreign_refused(UP2, &c1, &r1) && foreign_refused(UP1, &content, &record));
    free(content.p); free(record.p); free(c1.p); free(r1.p);
    P = EC2;
    ok = round_trip(f.p, f.n, &content, &record, err);
    CHECK(ok && content.n == total);
    if (!ok) fprintf(stderr, "  v2 LZO texture cache: %s\n", err);
    record_stats(&record, &s);
    CHECK(s.lzot == fblk && s.lzot_ops <= s.lzot_n);
    if (ok) {   /* the hand-made block decoded as its instructions say */
        const unsigned char *h = content.p + content.n - HAND_N;
        CHECK(memcmp(h, "ABCDABCECEFGG", 13) == 0 && h[12 + 19999] == 'G' && memcmp(h + HAND_N - 3, "XYZ", 3) == 0);
    }
    fprintf(stderr, "  v2 every LZO1X kind: package %zu bytes, %zu blocks; texture cache %zu bytes, %zu blocks, record %zu (ops %llu of %llu)\n",
            a.n, nblk, f.n, fblk, record.n, (unsigned long long)s.lzot_ops, (unsigned long long)s.lzot_n);
    P = EC1;
    CHECK(round_trip(f.p, f.n, &c1, &r1, err));
    CHECK(foreign_refused(EC2, &c1, &r1) && foreign_refused(EC1, &content, &record));
    free(content.p); free(record.p); free(c1.p); free(r1.p);

    /* version 3 (UPKG 3, UECHUNK 3): the same blocks as the LZ model's bodies (LZOM), each a few percent of its ops; the
     * same content; each of versions 2 and 3 refuses the other's record */
    for (int which = 0; which < 2; ++which) {
        const unsigned char *x = which ? f.p : a.p;
        size_t xn = which ? f.n : a.n;
        rstats s2, s3;
        P = which ? EC2 : UP2;
        CHECK(round_trip(x, xn, &c1, &r1, err));
        record_stats(&r1, &s2);
        P = which ? EC3 : UP3;
        ok = round_trip(x, xn, &content, &record, err);
        CHECK(ok);
        if (!ok) fprintf(stderr, "  v3 %s: %s\n", which ? "texture cache" : "package", err);
        record_stats(&record, &s3);
        CHECK(c1.n == content.n && memcmp(c1.p, content.p, c1.n) == 0);
        CHECK(s3.lzom > 0 && s3.lzom + s3.lzot == s2.lzot && s3.lzom_body * 3 < s2.lzot_ops && record.n < r1.n);
        CHECK(foreign_refused(which ? EC3 : UP3, &c1, &r1) && foreign_refused(which ? EC2 : UP2, &content, &record));
        fprintf(stderr, "  v3 every LZO1X kind, %s: record %zu (LZOM %llu, bodies %llu bytes; version 2: %zu, ops %llu)\n",
                which ? "texture cache" : "package", record.n, (unsigned long long)s3.lzom, (unsigned long long)s3.lzom_body, r1.n,
                (unsigned long long)s2.lzot_ops);
        fuzz(x, xn, &record, &content, 60);
        free(content.p); free(record.p); free(c1.p); free(r1.p);
    }
    free(a.p);
    free(f.p);

    /* a block with a byte after its stream's end (every third block): kept whole in version 2, refused by version 1 */
    lzo_pad = 3;
    lzo_blocks = 0;
    a = make_package(V_UE3_75, 2);
    nblk = lzo_blocks;
    memset(&f, 0, sizeof f);
    src = malloc(50000);
    for (size_t k = 0; k < 50000; ++k) src[k] = (unsigned char)(k % 5 ? "mip "[k % 4] : rnd());
    ue3_chunk_make(&f, src, 50000, 8192, 2);
    free(src);
    fblk = lzo_blocks - nblk;
    lzo_pad = 0;
    size_t npad = nblk / 3, fpad = (nblk + fblk) / 3 - nblk / 3;
    P = UP2;
    ok = round_trip(a.p, a.n, &content, &record, err);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  v2 package with padded LZO blocks: %s\n", err);
    record_stats(&record, &s);
    CHECK(npad > 0 && s.lzot == nblk - npad && s.rawseg > npad * 100);
    free(content.p); free(record.p);
    listing l;   /* version 2 lists what it decodes; version 1 refuses it */
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n > 0);
    free_listing(&l);
    P = UP1;
    CHECK(do_list(a.p, a.n, &l, err) == VG_ERR);
    CHECK(do_decode(a.p, a.n, &content, &record, err) == VG_ERR && strstr(err, "LZO") != NULL);
    free(content.p); free(record.p);
    P = EC2;
    ok = round_trip(f.p, f.n, &content, &record, err);
    CHECK(ok && content.n == 50000);
    if (!ok) fprintf(stderr, "  v2 texture cache with padded LZO blocks: %s\n", err);
    record_stats(&record, &s);
    CHECK(fpad > 0 && s.lzot == fblk - fpad && s.rawseg > fpad * 100);
    free(content.p); free(record.p);
    P = EC1;
    CHECK(do_decode(f.p, f.n, &content, &record, err) == VG_ERR);
    free(content.p); free(record.p);
    free(a.p);
    free(f.p);
}

/* ---- AKPK: a Wwise pack ------------------------------------------------------------------------------------------- */

static void test_akpk(int rounds)
{
    char err[256] = "";
    P = AK;
    bb lm = { 0 }, bk = { 0 }, st = { 0 }, ex = { 0 }, f = { 0 };
    /* languages: 0 sfx, 7 english(us) (UTF-16) */
    u32(&lm, 2); u32(&lm, 20); u32(&lm, 0); u32(&lm, 28); u32(&lm, 7);
    const char *l0 = "sfx", *l1 = "english(us)";
    for (const char *c = l0; ; ++c) { u16(&lm, (unsigned char)*c); if (!*c) break; }
    for (const char *c = l1; ; ++c) { u16(&lm, (unsigned char)*c); if (!*c) break; }
    while (lm.n % 4) u8(&lm, 0);
    /* the files: after the header; banks aligned on 16 */
    size_t hn_guess = 8 + 20 + lm.n + (4 + 2 * 20) + (4 + 3 * 20) + (4 + 1 * 24);
    size_t at = (hn_guess + 15) & ~(size_t)15;
    size_t fs[6] = { 100, 333, 2000, 2000, 17, 50 };
    size_t fat[6];
    for (int i = 0; i < 6; ++i) {
        if (i == 3) { fat[3] = fat[2]; continue; }   /* two streams sharing one range */
        at = (at + 15) & ~(size_t)15;
        fat[i] = at;
        at += fs[i];
    }
    u32(&bk, 2);
    for (int i = 0; i < 2; ++i) { u32(&bk, 1000u + (uint32_t)i); u32(&bk, 16); u32(&bk, (uint32_t)fs[i]); u32(&bk, (uint32_t)(fat[i] / 16)); u32(&bk, i ? 7 : 0); }
    u32(&st, 3);
    for (int i = 2; i < 5; ++i) { u32(&st, 2000u + (uint32_t)i); u32(&st, 1); u32(&st, (uint32_t)fs[i]); u32(&st, (uint32_t)fat[i]); u32(&st, i == 4 ? 9 : 7); }
    u32(&ex, 1);
    u64(&ex, 0x123456789ull); u32(&ex, 1); u32(&ex, (uint32_t)fs[5]); u32(&ex, (uint32_t)fat[5]); u32(&ex, 0);
    put(&f, "AKPK", 4);
    u32(&f, (uint32_t)(20 + lm.n + bk.n + st.n + ex.n));
    u32(&f, 1); u32(&f, (uint32_t)lm.n); u32(&f, (uint32_t)bk.n); u32(&f, (uint32_t)st.n); u32(&f, (uint32_t)ex.n);
    put(&f, lm.p, lm.n); put(&f, bk.p, bk.n); put(&f, st.p, st.n); put(&f, ex.p, ex.n);
    CHECK(f.n <= fat[0]);
    while (f.n < at) u8(&f, f.n % 97 == 0 ? 0xEE : 0);   /* padding, a few bytes not zeros */
    for (int i = 0; i < 6; ++i) if (i != 3) for (size_t k = 0; k < fs[i]; ++k) f.p[fat[i] + k] = (unsigned char)(i * 31 + k);
    ptest_mem mm;
    vg_reader r = ptest_reader(&mm, f.p, f.n);
    CHECK(AK->recognise(&r) == 1 && UP->recognise(&r) == 0);
    ptest_buf content, record;
    int ok = round_trip(f.p, f.n, &content, &record, err);
    CHECK(ok);
    if (!ok) fprintf(stderr, "  akpk: %s\n", err);
    else {
        listing l;
        CHECK(do_list(f.p, f.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *m = find_member(&l, "bank/english(us)/1001.bnk");
        CHECK(m && m->size == 333 && memcmp(content.p + m->at, f.p + fat[1], 333) == 0);
        m = find_member(&l, "stream/english(us)/2003.wem");
        const lmember *m2 = find_member(&l, "stream/english(us)/2002.wem");
        CHECK(m && m2 && m->at == m2->at && m->size == 2000);
        CHECK(find_member(&l, "stream/lang9/2004.wem") != NULL);
        CHECK(find_member(&l, "external/sfx/4886718345.wem") != NULL);
        CHECK(content.n == 100 + 333 + 2000 + 17 + 50);
        free_listing(&l);
        fuzz(f.p, f.n, &record, &content, rounds);
        free(content.p);
        free(record.p);
    }
    free(lm.p); free(bk.p); free(st.p); free(ex.p); free(f.p);
}

/* ---- a real file too large to hold: readers over files, the content and record written to files beside it -------- */

typedef struct fdr { int fd; } fdr;
static int fdr_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    unsigned char *o = buf;
    while (n) { ssize_t k = pread(((fdr *)ctx)->fd, o, n, (off_t)at); if (k <= 0) return VG_ERR; o += k; at += (uint64_t)k; n -= (size_t)k; }
    return VG_OK;
}
typedef struct fdw { int fd; } fdw;
static int fdw_write(void *ctx, const void *b, size_t n) { return write(((fdw *)ctx)->fd, b, n) == (ssize_t)n ? VG_OK : VG_ERR; }

static int big_file(const char *path, const char *base, uint64_t size)
{
    char err[256] = "", cp[4096], rp[4096];
    const char *tmpd = getenv("UNREAL_TMP") ? getenv("UNREAL_TMP") : ".";
    snprintf(cp, sizeof cp, "%s/unreal_test_content.%d", tmpd, (int)getpid());
    snprintf(rp, sizeof rp, "%s/unreal_test_record.%d", tmpd, (int)getpid());
    fdr a = { open(path, O_RDONLY) };
    vg_reader r = { &a, size, fdr_read };
    P = UP->recognise(&r) ? UP : EC->recognise(&r) ? EC : EC4->recognise(&r) ? EC4 : AK->recognise(&r) ? AK : NULL;
    if (!P) { fprintf(stderr, "  %-60.60s not recognised\n", base); close(a.fd); return 0; }
    listing l;
    memset(&l, 0, sizeof l);
    l.order_ok = l.parents_ok = 1;
    int ok = P->list(&r, collect, &l, err, 256) == VG_OK;
    CHECK(ok && l.order_ok && l.parents_ok);
    size_t files = 0;
    for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
    fdw cw = { open(cp, O_RDWR | O_CREAT | O_TRUNC, 0600) }, rw = { open(rp, O_RDWR | O_CREAT | O_TRUNC, 0600) };
    vg_writer cwr = { &cw, fdw_write }, rwr = { &rw, fdw_write };
    clock_t t0 = clock();
    int dr = ok ? P->decode(&r, &cwr, &rwr, err, 256) : VG_ERR;
    double dt = (double)(clock() - t0) / CLOCKS_PER_SEC, et = 0;
    int same = 0;
    struct stat cs, rs_;
    uint64_t cn = 0, rn = 0;
    if (dr == VG_OK && fstat(cw.fd, &cs) == 0 && fstat(rw.fd, &rs_) == 0) {
        cn = (uint64_t)cs.st_size;
        rn = (uint64_t)rs_.st_size;
        fdr cr = { cw.fd }, rr = { rw.fd };
        vg_reader c = { &cr, cn, fdr_read }, rec = { &rr, rn, fdr_read };
        t0 = clock();
        uint64_t n = P->encoded_size(&c, &rec, err, 256);
        void *e = n == size ? P->encoder_open(&c, &rec, err, 256) : NULL;
        if (e) {
            unsigned char *x = malloc(1u << 20), *y = malloc(1u << 20);
            same = 1;
            for (uint64_t at = 0; at < size && same; at += 1u << 20) {
                size_t k = size - at < (1u << 20) ? (size_t)(size - at) : (1u << 20);
                same = P->encode(e, at, x, k, err, 256) == VG_OK && fdr_read(&a, at, y, k) == VG_OK && memcmp(x, y, k) == 0;
            }
            free(x);
            free(y);
            P->encoder_close(e);
        }
        et = (double)(clock() - t0) / CLOCKS_PER_SEC;
    }
    CHECK(same);
    fprintf(stderr, "  %-60.60s %-7s %s %7zu members  content %10llu  record %9llu (%5.1f%%)  big file                       decode %6.1f MB/s  rebuild %6.1f MB/s%s%s\n",
            base, P->name, same ? "OK  " : "FAIL", files, (unsigned long long)cn, (unsigned long long)rn, 100.0 * (double)rn / (double)(size ? size : 1),
            (double)size / 1e6 / (dt > 1e-6 ? dt : 1e-6), (double)size / 1e6 / (et > 1e-6 ? et : 1e-6), same ? "" : "  ", same ? "" : err);
    close(cw.fd);
    close(rw.fd);
    unlink(cp);
    unlink(rp);
    close(a.fd);
    free_listing(&l);
    return 0;
}

/* ---- UPKG 5: Splinter Cell: Double Agent's Xbox packages ---------------------------------------------------------- */

/* kind 0: version 100, licensee 127 (a word after the flags; names a length byte, the bytes, a NUL, the flags);
 * kind 1: version 201, licensee 0 (every name reference in the imports and exports a second compact index after it);
 * kind 2: version 100, licensee 17 (Splinter Cell's own UE2 layout, which versions 4 and 5 read alike). Names: None,
 * Core, Engine, Package, Class, Sound, the package, Snd_A, Snd_B, Grp. Imports: Core.Class Sound in Engine, Core.Package
 * Engine. Exports: Grp (a Package), Snd_A and Snd_B (Sounds, Snd_B inside Grp). */
static const char *SC_NAMES[10] = { "None", "Core", "Engine", "Package", "Class", "Sound", "pkg", "Snd_A", "Snd_B", "Grp" };
static bb sc_package(int kind, const unsigned char *da, size_t na, const unsigned char *db, size_t nb, int nul_bad)
{
    bb b = { 0 };
    int ver = kind == 1 ? 201 : 100, lic = kind == 0 ? 127 : kind == 2 ? 17 : 0, nmx = kind == 1;
    u32(&b, 0x9E2A83C1u); u16(&b, (unsigned)ver); u16(&b, (unsigned)lic); u32(&b, 0x13);
    if (kind == 0) u32(&b, 1);
    size_t f_at = b.n;
    for (int k = 0; k < 6; ++k) u32(&b, 0);
    if (kind == 0) { u32(&b, 0x0FF0ADDEu); ci(&b, 6); put(&b, "\x9e\x93\x9e\x9d\x8a\xff", 6); }   /* (licensee bytes: unread) */
    for (int k = 0; k < 16; ++k) u8(&b, (unsigned)(k * 13));
    u32(&b, 1); u32(&b, 3); u32(&b, 10);
    size_t no = b.n;
    for (int i = 0; i < 10; ++i) {
        size_t L = strlen(SC_NAMES[i]);
        if (kind == 0) { u8(&b, (unsigned)L); put(&b, SC_NAMES[i], L); u8(&b, nul_bad && i == 7 ? 'x' : 0); }
        else { ci(&b, (int32_t)L + 1); put(&b, SC_NAMES[i], L + 1); }
        u32(&b, 0x04071000u);
    }
    size_t xa = b.n; put(&b, da, na);
    size_t xb = b.n; put(&b, db, nb);
    size_t io = b.n;
    /* imports: Core.Class Sound (outer: import 2), Core.Package Engine; version 201's second indexes, some of them long */
    ci(&b, 1); if (nmx) ci(&b, 20); ci(&b, 4); if (nmx) ci(&b, 677); u32(&b, (uint32_t)-2); ci(&b, 5); if (nmx) ci(&b, 752652);
    ci(&b, 1); if (nmx) ci(&b, 20); ci(&b, 3); if (nmx) ci(&b, 674); u32(&b, 0); ci(&b, 2); if (nmx) ci(&b, 21);
    size_t eo = b.n;
    /* exports: Grp (class 0... a Package import is not here: class 0 is "Class"; flags), Snd_A, Snd_B in Grp */
    ci(&b, 0); ci(&b, 0); u32(&b, 0); ci(&b, 9); if (nmx) ci(&b, 240); u32(&b, 0x000f0004u); ci(&b, 0);
    ci(&b, -1); ci(&b, 0); u32(&b, 0); ci(&b, 7); if (nmx) ci(&b, 131186); u32(&b, 0x000f0004u); ci(&b, (int32_t)na); ci(&b, (int32_t)xa);
    ci(&b, -1); ci(&b, 0); u32(&b, 1); ci(&b, 8); if (nmx) ci(&b, 1076); u32(&b, 0x000f0004u); ci(&b, (int32_t)nb); ci(&b, (int32_t)xb);
    set32(&b, f_at, 10); set32(&b, f_at + 4, (uint32_t)no); set32(&b, f_at + 8, 3); set32(&b, f_at + 12, (uint32_t)eo);
    set32(&b, f_at + 16, 2); set32(&b, f_at + 20, (uint32_t)io);
    return b;
}

static void test_upkg5(void)
{
    fprintf(stderr, "UPKG 5: Splinter Cell: Double Agent's Xbox packages\n");
    char err[256] = "";
    unsigned char da[19], db[3000];
    for (size_t i = 0; i < sizeof da; ++i) da[i] = (unsigned char)(0xA0 + i);
    for (size_t i = 0; i < sizeof db; ++i) db[i] = (unsigned char)rnd();
    for (int kind = 0; kind < 3; ++kind) {
        bb pk = sc_package(kind, da, sizeof da, db, sizeof db, 0);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, pk.p, pk.n);
        listing l;
        /* version 4: 100/127 refused (its tables misread), 201 not recognised, 100/17 read */
        P = UP4;
        if (kind == 0) { CHECK(UP4->recognise(&r) == 1 && do_list(pk.p, pk.n, &l, err) == VG_ERR); free_listing(&l); }
        if (kind == 1) CHECK(UP4->recognise(&r) == 0 && UP3->recognise(&r) == 0);
        ptest_buf c4 = { 0 }, r4 = { 0 };
        if (kind == 2) CHECK(do_decode(pk.p, pk.n, &c4, &r4, err) == VG_OK);
        /* version 5: its exports, paths through the outers, the record version 4's layout */
        P = UP5;
        CHECK(UP5->recognise(&r) == 1);
        int ok = do_list(pk.p, pk.n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok && l.parents_ok);
        if (!ok) fprintf(stderr, "  kind %d: list: %s\n", kind, err);
        ptest_buf c = { 0 }, rec = { 0 };
        CHECK(do_decode(pk.p, pk.n, &c, &rec, err) == VG_OK);
        const lmember *a = find_member(&l, "Snd_A.Sound"), *b2 = find_member(&l, "Grp/Snd_B.Sound"), *g = find_member(&l, "Grp.Class");
        CHECK(a && b2 && g && a->size == sizeof da && b2->size == sizeof db && g->size == 0);
        if (a && b2) {
            CHECK(a->at + sizeof da <= c.n && memcmp(c.p + a->at, da, sizeof da) == 0);
            CHECK(b2->at + sizeof db <= c.n && memcmp(c.p + b2->at, db, sizeof db) == 0);
        }
        CHECK(rec.n >= 64 && memcmp(rec.p + rec.n - 64, "VGUPKG04", 8) == 0);
        unsigned char *o = NULL;
        uint64_t on = 0;
        CHECK(rebuild(&c, &rec, &o, &on, err) == VG_OK && on == pk.n && memcmp(o, pk.p, pk.n) == 0);
        free(o); o = NULL;
        P = UP4;                                       /* version 4's encoder closes version 5's record */
        CHECK(rebuild(&c, &rec, &o, &on, err) == VG_OK && on == pk.n && memcmp(o, pk.p, pk.n) == 0);
        free(o);
        if (kind == 2) CHECK(r4.n == rec.n && memcmp(r4.p, rec.p, rec.n) == 0 && c4.n == c.n && memcmp(c4.p, c.p, c.n) == 0);
        P = UP5;
        if (rec.n && c.n) fuzz(pk.p, pk.n, &rec, &c, 100);   /* (only over a record that decoded) */
        free(c.p); free(rec.p); free(c4.p); free(r4.p);
        free_listing(&l);
        free(pk.p);
    }
    P = UP5;
    listing l;
    /* 100/127: a name whose NUL is not one refused */
    bb bad = sc_package(0, da, sizeof da, db, sizeof db, 1);
    CHECK(do_list(bad.p, bad.n, &l, err) == VG_ERR && strstr(err, "name table"));
    free_listing(&l);
    free(bad.p);
    /* 201 with licensee 1, and 202: not read */
    bb v = sc_package(1, da, sizeof da, db, sizeof db, 0);
    v.p[6] = 1;
    CHECK(do_list(v.p, v.n, &l, err) == VG_ERR && strstr(err, "not one this plugin reads"));
    free_listing(&l);
    v.p[6] = 0; v.p[4] = 202;
    CHECK(do_list(v.p, v.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(v.p);
    /* 201 laid out without the second indexes (version 201's reading needs them): refused */
    bb w = sc_package(2, da, sizeof da, db, sizeof db, 0);
    w.p[4] = 201; w.p[5] = 0; w.p[6] = 0;
    CHECK(do_list(w.p, w.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(w.p);
    /* 100 with licensee 126 laid out as 127: version 5 reads 127 alone, so it is refused */
    bb x = sc_package(0, da, sizeof da, db, sizeof db, 0);
    x.p[6] = 126;
    CHECK(do_list(x.p, x.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(x.p);
}

int main(int argc, char **argv)
{
    UP1 = vg_plugin_find("UPKG", 1);
    EC1 = vg_plugin_find("UECHUNK", 1);
    UP2 = vg_plugin_find("UPKG", 2);
    EC2 = vg_plugin_find("UECHUNK", 2);
    UP3 = vg_plugin_find("UPKG", 3);
    EC3 = vg_plugin_find("UECHUNK", 3);
    UP4 = vg_plugin_find("UPKG", 4);
    EC5 = vg_plugin_find("UECHUNK", 5);
    CHECK(UP4 && EC5);
    if (!UP4 || !EC5) return PTEST_DONE();
    EC4 = vg_plugin_find("UECHUNK", 4);
    CHECK(UP3 && EC3 && EC4);
    if (!UP3 || !EC3 || !EC4) return PTEST_DONE();
    AK = vg_plugin_find("AKPK", 1);
    CHECK(UP1 && EC1 && UP2 && EC2 && AK);
    if (!UP1 || !EC1 || !UP2 || !EC2 || !AK) return PTEST_DONE();
    UP5 = vg_plugin_find("UPKG", 5);
    CHECK(UP5 != NULL);
    if (!UP5) return PTEST_DONE();
    VER = getenv("UNREAL_VERSION") ? atoi(getenv("UNREAL_VERSION")) : 2;
    if (VER < 1 || VER > 5) VER = 2;
    UP = VER == 1 ? UP1 : VER == 5 ? UP5 : VER == 4 ? UP4 : VER == 3 ? UP3 : UP2;   /* (3: the LZ model's LZOM segments; 4: LZOP, UPKG 4 and UECHUNK 5; 5: UPKG 5) */
    EC = VER == 1 ? EC1 : VER >= 4 ? EC5 : VER == 3 ? EC3 : EC2;
    char err[256] = "";

    /* ---- real files ---------------------------------------------------------------------------------------------- */
    for (int ai = 1; ai < argc; ++ai) {
        struct stat st;
        const char *bname = strrchr(argv[ai], '/') ? strrchr(argv[ai], '/') + 1 : argv[ai];
        if (stat(argv[ai], &st) == 0 && (uint64_t)st.st_size > (256u << 20)) { big_file(argv[ai], bname, (uint64_t)st.st_size); continue; }
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[ai], &n);
        if (!a) { fprintf(stderr, "  %s: does not read\n", argv[ai]); CHECK(0); continue; }
        ptest_mem m;
        vg_reader r = ptest_reader(&m, a, n);
        P = UP->recognise(&r) ? UP : EC->recognise(&r) ? EC : EC4->recognise(&r) ? EC4 : AK->recognise(&r) ? AK : NULL;
        const char *base = strrchr(argv[ai], '/') ? strrchr(argv[ai], '/') + 1 : argv[ai];
        if (!P) { fprintf(stderr, "  %-60.60s not recognised\n", base); free(a); continue; }
        listing l;
        if (do_list(a, n, &l, err) != VG_OK) { fprintf(stderr, "  %-60.60s %s list: %s\n", base, P->name, err); CHECK(0); free(a); continue; }
        CHECK(l.order_ok && l.parents_ok);
        size_t files = 0;
        for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
        ptest_buf content, record;
        clock_t t0 = clock();
        int dr = do_decode(a, n, &content, &record, err);
        double dt = (double)(clock() - t0) / CLOCKS_PER_SEC;
        if (dr != VG_OK) { fprintf(stderr, "  %-60.60s %s decode: %s\n", base, P->name, err); CHECK(0); free_listing(&l); free(a); continue; }
        /* every member's extent is inside the content */
        int ext_ok = 1;
        for (size_t i = 0; i < l.n; ++i) if (l.m[i].nx && l.m[i].at + l.m[i].size > content.n) ext_ok = 0;
        CHECK(ext_ok);
        unsigned char *b = NULL;
        uint64_t bn = 0;
        t0 = clock();
        int er = rebuild(&content, &record, &b, &bn, err);
        double et = (double)(clock() - t0) / CLOCKS_PER_SEC;
        int same = er == VG_OK && bn == n && memcmp(a, b, n) == 0;
        CHECK(same);
        rstats s;
        record_stats(&record, &s);
        fprintf(stderr, "  %-40.40s %-7s %u %s %6zu members  content %10zu  record %9zu (%5.1f%%)  RAW %9llu  LZOT %6llu ops %9llu  LZOM %6llu body %9llu  LZOP %6llu  units %llu fam / %llu tok  decode %6.1f MB/s  rebuild %6.1f MB/s%s%s\n",
                base, P->name, P->version, same ? "OK  " : "FAIL", files, content.n, record.n, 100.0 * (double)record.n / (double)(n ? n : 1),
                (unsigned long long)s.rawseg, (unsigned long long)s.lzot, (unsigned long long)s.lzot_ops, (unsigned long long)s.lzom, (unsigned long long)s.lzom_body,
                (unsigned long long)s.lzop,
                (unsigned long long)s.fam, (unsigned long long)s.tok,
                (double)n / 1e6 / (dt > 1e-6 ? dt : 1e-6), (double)n / 1e6 / (et > 1e-6 ? et : 1e-6), er == VG_OK ? "" : "  ", er == VG_OK ? "" : err);
        free(b);
        free(content.p);
        free(record.p);
        free_listing(&l);
        free(a);
    }
    if (argc > 1) return PTEST_DONE();
    if (getenv("UPKG5_ONLY")) { test_upkg5(); return PTEST_DONE(); }   /* (version 5's own cases: for mutation runs) */
    int rounds = getenv("UNREAL_FUZZ") ? atoi(getenv("UNREAL_FUZZ")) : 150;
    for (VER = 1; VER <= 2; ++VER) {   /* every case through version 1, then version 2 */
        UP = VER == 1 ? UP1 : UP2;
        EC = VER == 1 ? EC1 : EC2;
        test_lzo();
        test_packages(rounds);
        test_chunks(rounds);
    }
    test_lzot();
    test_lzop();
    test_wide(rounds);
    test_akpk(rounds);
    test_upkg5();
    for (size_t i = 0; i < NX; ++i) free(XDATA[i]);
    return PTEST_DONE();
}

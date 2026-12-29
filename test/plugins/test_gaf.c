/* test_gaf.c - the GAF plugin, version 1 (arc-misc5): Cavedog's GAF animation files.
 *
 * Known answers: rows coded by hand from the coder's rules as the real files show them (each rule found on Total
 * Annihilation's and Kingdoms' own GAFs: a run of 128 transparent pixels as skips of 127 and 1, a run counted to 128,
 * the run seen through the literal run's room, a literal run written at 128 and the repeat of 2 after it, an all
 * transparent row with no codes). Synthetic GAFs built from those rows: stored, compressed and layered frames, a shared
 * picture, version 0's header, headers 20 bytes apart; members by entry and frame; a damaged picture kept as its codes;
 * refusals (another coder's row, an unknown compression, overlapping pictures, a picture read two ways, files cut short);
 * hostile records and bytes. Real GAFs given on the command line are each made again bit for bit. */
#include "ptest.h"
#include "vgplugin.h"

#include <stdint.h>

static const vg_plugin *P;

/* ---- a GAF writer: Cavedog's layout (pictures first, padding to 4, frame headers, entries) ---- */
typedef struct tframe { uint16_t w, h; int16_t x, y; uint8_t tr, comp; const uint8_t *data; size_t n; int share; int layers; } tframe;
typedef struct tentry { const char *name; const tframe *f; int nf; } tentry;
typedef struct { uint8_t *p; size_t n, cap; } buf;
static void put(buf *b, const void *p, size_t n) { if (b->n + n > b->cap) { b->cap = (b->n + n) * 2 + 64; b->p = realloc(b->p, b->cap); } memcpy(b->p + b->n, p, n); b->n += n; }
static void put16(buf *b, uint32_t v) { uint8_t t[2] = { (uint8_t)v, (uint8_t)(v >> 8) }; put(b, t, 2); }
static void put32(buf *b, uint32_t v) { uint8_t t[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) }; put(b, t, 4); }
static void set32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* frames: share = k + 1 points the picture at frame k's (of the same entry); layers = 2 makes a frame of two layers
 * whose pictures are this frame's data twice over (two headers, one picture). hstride 24 or 20; version 0x00010100 or 0 */
static uint8_t *make_gaf(const tentry *E, int ne, uint32_t version, int hstride, size_t *outn)
{
    buf b = { 0 };
    put32(&b, version); put32(&b, (uint32_t)ne); put32(&b, 0);
    for (int i = 0; i < ne; i++) put32(&b, 0);
    uint32_t dat[16][16], lay[16][16];
    for (int e = 0; e < ne; e++)
        for (int k = 0; k < E[e].nf; k++) {
            const tframe *F = &E[e].f[k];
            if (F->share) { dat[e][k] = dat[e][F->share - 1]; continue; }
            dat[e][k] = (uint32_t)b.n; put(&b, F->data, F->n);
        }
    for (int e = 0; e < ne; e++)
        for (int k = 0; k < E[e].nf; k++)
            if (E[e].f[k].layers) { lay[e][k] = (uint32_t)b.n; put32(&b, 0); put32(&b, 0); }
    while (b.n % 4) { uint8_t z = 0; put(&b, &z, 1); }
    uint32_t hdr[16][16], sub[16][16][2];
    for (int e = 0; e < ne; e++)
        for (int k = 0; k < E[e].nf; k++) {
            const tframe *F = &E[e].f[k];
            int nl = F->layers ? 2 : 0;
            for (int l = 0; l < nl; l++) {
                sub[e][k][l] = (uint32_t)b.n;
                put16(&b, F->w); put16(&b, F->h); put16(&b, (uint16_t)F->x); put16(&b, (uint16_t)F->y);
                uint8_t t[2] = { F->tr, F->comp }; put(&b, t, 2); put16(&b, 0); put32(&b, 0); put32(&b, dat[e][k]);
                if (hstride == 24) put32(&b, 0x74656d6d);   /* (a fifth word, garbage as Cavedog's tools leave it) */
            }
            hdr[e][k] = (uint32_t)b.n;
            put16(&b, F->w); put16(&b, F->h); put16(&b, (uint16_t)F->x); put16(&b, (uint16_t)F->y);
            uint8_t t[2] = { F->tr, F->comp }; put(&b, t, 2); put16(&b, (uint32_t)nl); put32(&b, 0); put32(&b, nl ? lay[e][k] : dat[e][k]);
            if (hstride == 24) put32(&b, 0);
            if (nl) { set32(b.p + lay[e][k], sub[e][k][0]); set32(b.p + lay[e][k] + 4, sub[e][k][1]); }
        }
    for (int e = 0; e < ne; e++) {
        set32(b.p + 12 + 4 * e, (uint32_t)b.n);
        put16(&b, (uint32_t)E[e].nf); put16(&b, 1); put32(&b, 0);
        char nm[32] = { 0 };
        strncpy(nm, E[e].name, 31);
        put(&b, nm, 32);
        for (int k = 0; k < E[e].nf; k++) { put32(&b, hdr[e][k]); put32(&b, 100 + (uint32_t)k); }
    }
    *outn = b.n;
    return b.p;
}

/* ---- the known rows: pixels and the codes Cavedog's coder writes for them, by hand ---- */
#define T 9   /* the transparent index */
typedef struct krow { uint16_t w; uint8_t px[400]; uint8_t codes[64]; uint16_t nc; const char *what; } krow;
static krow K[10];
static int NK = 0;
static void kadd(const char *what, const uint8_t *px, uint16_t w, const uint8_t *codes, uint16_t nc)
{
    krow *k = &K[NK++];
    k->what = what; k->w = w; memcpy(k->px, px, w); memcpy(k->codes, codes, nc); k->nc = nc;
}
static void known_rows(void)
{
    uint8_t px[400];
    /* skip 3, a literal A B B (a run of 2 inside a literal run stays in it), a run of 4 C (written: literal, repeat),
     * trailing transparent pixels skipped too */
    { uint8_t p[11] = { T, T, T, 0xA0, 0xB0, 0xB0, 0xC0, 0xC0, 0xC0, 0xC0, T }; uint8_t c[] = { 0x07, 0x08, 0xA0, 0xB0, 0xB0, 0x0E, 0xC0, 0x03 };
      kadd("literal, repeat, trailing skip", p, 11, c, sizeof c); }
    /* an all transparent row: no codes */
    { memset(px, T, 40); kadd("all transparent", px, 40, NULL, 0); }
    /* a run of 2 with no literal run being gathered: a repeat; then a literal of 1 */
    { uint8_t p[3] = { 0xB0, 0xB0, 0xA0 }; uint8_t c[] = { 0x06, 0xB0, 0x00, 0xA0 }; kadd("repeat of 2 first", p, 3, c, sizeof c); }
    /* a run of 129: counted to 128 (repeats of 64 and 64), the one left a literal */
    { memset(px, 0x55, 129); uint8_t c[] = { 0xFE, 0x55, 0xFE, 0x55, 0x00, 0x55 }; kadd("run of 129", px, 129, c, sizeof c); }
    /* a run of 65: repeats of 64 and 1 */
    { memset(px, 0x56, 65); uint8_t c[] = { 0xFE, 0x56, 0x02, 0x56 }; kadd("run of 65", px, 65, c, sizeof c); }
    /* 132 transparent then a pixel: skips of 127, 1 (the run of 128) and 4 */
    { memset(px, T, 132); px[132] = 0x77; uint8_t c[] = { 0xFF, 0x03, 0x09, 0x00, 0x77 }; kadd("skip of 132", px, 133, c, sizeof c); }
    /* 128 literal pixels then D D: the literal run written at 128 (copies of 64 and 64), then D D a repeat */
    { for (int i = 0; i < 128; i++) px[i] = (uint8_t)(i & 1 ? 0x20 + (i >> 1) % 50 : 0x80 + (i >> 1) % 50); px[128] = px[129] = 0xDD;
      uint8_t c[] = { 0xFC, 0xFC, 0x06, 0xDD }; kadd("literal of 128, then a repeat of 2", px, 130, c, sizeof c); }
    /* 127 literal pixels then E E E: seen through the room left (1), the first E joins the literal run (128, written),
     * then E E a repeat */
    { for (int i = 0; i < 127; i++) px[i] = (uint8_t)(i & 1 ? 0x20 + (i >> 1) % 50 : 0x80 + (i >> 1) % 50); px[127] = px[128] = px[129] = 0xEE;
      uint8_t c[] = { 0xFC, 0xFC, 0x06, 0xEE }; kadd("literal of 127, then a run of 3", px, 130, c, sizeof c); }
    /* 124 literal pixels then 7 F: seen through the room left (4), a repeat of all 7 */
    { for (int i = 0; i < 124; i++) px[i] = (uint8_t)(i & 1 ? 0x20 + (i >> 1) % 50 : 0x80 + (i >> 1) % 50); memset(px + 124, 0xFF, 7);
      uint8_t c[] = { 0xFC, 0xEC, 0x1A, 0xFF }; kadd("literal of 124, then a run of 7", px, 131, c, sizeof c); }
}
/* a known row's codes in full (the literal bytes the codes copy come from its pixels): the codes above name the
 * literal copies' headers only where the literal is long, so expand them here */
static size_t row_bytes(const krow *k, uint8_t *out)
{
    /* walk the hand codes: a copy header 0xFC / 0xF0 / 0x00.. is followed by its pixels, taken from px in order */
    size_t o = 0, x = 0, i = 0;
    while (i < k->nc) {
        uint8_t b = k->codes[i++];
        out[o++] = b;
        if (b & 1) x += b >> 1;
        else if (b & 2) { out[o++] = k->codes[i++]; x += (b >> 2) + 1; }
        else {
            size_t n = (size_t)(b >> 2) + 1;
            /* short literals list their pixels in the hand codes, long ones (64) do not */
            if (n <= 8 && i + n <= k->nc && memcmp(k->codes + i, k->px + x, n) == 0) i += n;
            memcpy(out + o, k->px + x, n); o += n; x += n;
        }
    }
    return o;
}
static size_t picture(const krow *k, uint8_t *out)   /* one row: u16 count, codes */
{
    size_t n = row_bytes(k, out + 2);
    out[0] = (uint8_t)n; out[1] = (uint8_t)(n >> 8);
    return n + 2;
}

/* ---- running the plugin ---- */
typedef struct { ptest_buf c, r; int ok; } rt;
typedef struct { char path[256]; uint64_t size, at; int n; } mem;
static mem MEMS[256];
static int NMEMS;
static int on_member(void *u, const vg_member *m)
{
    (void)u;
    if (m->kind != VG_FILE || NMEMS >= 256) return VG_OK;
    mem *x = &MEMS[NMEMS++];
    snprintf(x->path, sizeof x->path, "%s", m->path); x->size = m->size; x->n = (int)m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    CHECK(m->where == VG_IN_CONTENT);
    return VG_OK;
}
static const mem *find(const char *p) { for (int i = 0; i < NMEMS; i++) if (!strcmp(MEMS[i].path, p)) return &MEMS[i]; return NULL; }

static int roundtrip(const uint8_t *f, size_t n, rt *R, char *why, size_t wn)
{
    memset(R, 0, sizeof *R);
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, f, n);
    why[0] = 0;
    if (!P->recognise(&rd)) { snprintf(why, wn, "not recognised"); return 0; }
    NMEMS = 0;
    if (P->list(&rd, on_member, NULL, why, wn) != VG_OK) return 0;
    vg_writer cw = ptest_writer(&R->c), rw = ptest_writer(&R->r);
    if (P->decode(&rd, &cw, &rw, why, wn) != VG_OK) return 0;
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, R->c.p, R->c.n), rr = ptest_reader(&rm, R->r.p, R->r.n);
    if (P->encoded_size(&cr, &rr, why, wn) != n) return 0;
    void *e = P->encoder_open(&cr, &rr, why, wn);
    if (!e) return 0;
    uint8_t *o = malloc(n ? n : 1);
    int ok = 1;
    /* in odd pieces, out of order */
    for (size_t at = n; at > 0;) { size_t k = at < 777 ? at : 777; at -= k; if (P->encode(e, at, o + at, k, why, wn) != VG_OK) { ok = 0; break; } }
    P->encoder_close(e);
    ok = ok && memcmp(o, f, n) == 0;
    free(o);
    R->ok = ok;
    return ok;
}
static void rt_free(rt *R) { free(R->c.p); free(R->r.p); }

static int refused(const uint8_t *f, size_t n, const char *what)
{
    ptest_mem m;
    vg_reader rd = ptest_reader(&m, f, n);
    if (!P->recognise(&rd)) return 1;
    char err[512] = "";
    ptest_buf c = { 0 }, r = { 0 };
    vg_writer cw = ptest_writer(&c), rw = ptest_writer(&r);
    int d = P->decode(&rd, &cw, &rw, err, sizeof err);
    free(c.p); free(r.p);
    if (d == VG_OK) return 0;
    if (what && !strstr(err, what)) { fprintf(stderr, "  refused, but: %s\n", err); return 0; }
    return 1;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GAF", 1);
    CHECK(P && P->abi == VG_PLUGIN_ABI && P->decode && P->record_kept);
    if (!P) return PTEST_DONE();
    known_rows();
    uint8_t pics[10][600];
    size_t pn[10];
    for (int i = 0; i < NK; i++) pn[i] = picture(&K[i], pics[i]);

    /* 1. every known row, a frame of its own (height 1): made again, each picture its pixels */
    {
        tframe f[10];
        for (int i = 0; i < NK; i++) f[i] = (tframe){ K[i].w, 1, 0, 0, T, 1, pics[i], pn[i], 0, 0 };
        tentry e[1] = { { "ROWS", f, NK } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010100, 24, &n);
        rt R;
        char why[512];
        int ok = roundtrip(g, n, &R, why, sizeof why);
        CHECK(ok);
        if (!ok) fprintf(stderr, "  known rows: %s\n", why);
        int each = 1;
        for (int i = 0; i < NK && ok; i++) {
            char p[32]; snprintf(p, sizeof p, "ROWS/%d", i);
            const mem *m = find(p);
            int good = m && m->size == K[i].w && memcmp(R.c.p + m->at, K[i].px, K[i].w) == 0;
            if (!good) { each = 0; fprintf(stderr, "  known row %d (%s): not its pixels\n", i, K[i].what); }
        }
        CHECK(each);
        if (ok) {
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(P->record_kept(&kr) == 0);
            CHECK(R.r.n < n);   /* (the headers and the entry, three parameters a picture) */
        }
        rt_free(&R); free(g);
        /* each known row against the plugin's coder alone: a GAF of that row only, its codes the hand codes */
        for (int i = 0; i < NK; i++) {
            tframe f1[1] = { { K[i].w, 1, 0, 0, T, 1, pics[i], pn[i], 0, 0 } };
            tentry e1[1] = { { "R", f1, 1 } };
            g = make_gaf(e1, 1, 0x00010100, 24, &n);
            int okr = roundtrip(g, n, &R, why, sizeof why);
            if (!okr) fprintf(stderr, "  known row %d (%s): %s\n", i, K[i].what, why);
            CHECK(okr);
            rt_free(&R); free(g);
        }
    }

    /* 2. a picture of several rows (the known rows padded to 140 wide with transparent pixels), stored frames, a frame of
     * two layers over one picture, two frames sharing a picture; version 0's header with 20-byte headers too */
    uint8_t rows[2000], raw[140 * 6], all[140 * 10];
    size_t rn = 0;
    int nr = 0;
    for (int i = 0; i < NK; i++) {
        if (K[i].w > 140) continue;
        krow k = K[i];
        memset(k.px + k.w, T, 140 - k.w);
        k.w = 140;
        /* the padded row's codes: its trailing skip grows (rows 0, 2, 6.. differ from the hand codes past their end) */
        uint8_t tmp[600];
        size_t tn = row_bytes(&K[i], tmp);
        /* the hand codes end where the row ended; the padding adds transparent pixels: a skip, or a longer last skip */
        uint16_t extra = (uint16_t)(140 - K[i].w);
        int last_skip = 0;
        uint32_t last_run = 0;
        for (size_t q = 0; q < tn;) {   /* (the codes walked: is the last one a skip?) */
            uint8_t b = tmp[q++];
            last_skip = b & 1;
            if (b & 1) last_run = b >> 1;
            else if (b & 2) q++;
            else q += (size_t)(b >> 2) + 1;
        }
        if (K[i].nc == 0) { memcpy(all + 140 * nr, k.px, 140); rows[rn] = 0; rows[rn + 1] = 0; rn += 2; nr++; continue; }   /* (still all transparent) */
        /* the trailing transparent run (the row's last skip and the padding) as the coder writes it: 128 at a time, a
         * run of 128 as skips of 127 and 1 */
        uint32_t run = extra;
        if (last_skip) { run += last_run; tn--; }
        while (run) { uint32_t c = run < 128 ? run : 128; if (c == 128) { tmp[tn++] = 0xFF; tmp[tn++] = 0x03; } else tmp[tn++] = (uint8_t)(c << 1 | 1); run -= c; }
        rows[rn] = (uint8_t)tn; rows[rn + 1] = (uint8_t)(tn >> 8); memcpy(rows + rn + 2, tmp, tn); rn += 2 + tn;
        memcpy(all + 140 * nr, k.px, 140);
        nr++;
    }
    for (size_t i = 0; i < sizeof raw; i++) raw[i] = (uint8_t)(i * 7 + (i >> 5));
    for (int v = 0; v < 2; v++) {
        tframe f[5] = { { 140, (uint16_t)nr, -3, 4, T, 1, rows, rn, 0, 0 }, { 140, 6, 0, 0, T, 0, raw, sizeof raw, 0, 0 },
                        { 140, (uint16_t)nr, 1, 1, T, 1, NULL, 0, 1, 0 }, { 140, 6, 0, 0, T, 0, raw, sizeof raw, 0, 1 },
                        { 140, (uint16_t)nr, 0, 0, T, 1, NULL, 0, 1, 0 } };
        tentry e[2] = { { "ANIM", f, 3 }, { "LAYERED", f + 3, 2 } };
        e[1].f = (tframe[]){ f[3], { 140, (uint16_t)nr, 0, 0, T, 1, rows, rn, 0, 0 } };
        size_t n;
        uint8_t *g = make_gaf(e, 2, v ? 0 : 0x00010100, v ? 20 : 24, &n);
        rt R;
        char why[512];
        int ok = roundtrip(g, n, &R, why, sizeof why);
        CHECK(ok);
        if (!ok) fprintf(stderr, "  layered (v%d): %s\n", v, why);
        if (ok) {
            const mem *a0 = find("ANIM/0"), *a1 = find("ANIM/1"), *a2 = find("ANIM/2"), *l0 = find("LAYERED/0/0"), *l1 = find("LAYERED/0/1"), *l2 = find("LAYERED/1");
            CHECK(a0 && a1 && a2 && l0 && l1 && l2 && NMEMS == 6);
            if (a0 && a1 && a2 && l0 && l1 && l2) {
                CHECK(a0->size == 140u * (unsigned)nr && memcmp(R.c.p + a0->at, all, a0->size) == 0);
                CHECK(a1->size == sizeof raw && memcmp(R.c.p + a1->at, raw, sizeof raw) == 0);
                CHECK(a2->at == a0->at && a2->size == a0->size);      /* (a shared picture: one copy in the content) */
                CHECK(l0->at == l1->at && l0->size == sizeof raw);    /* (two layers over one picture) */
                CHECK(l2->size == a0->size && memcmp(R.c.p + l2->at, all, a0->size) == 0 && l2->at != a0->at);
                CHECK(R.c.n == 2 * (140u * (unsigned)nr) + 2 * sizeof raw);
            }
            ptest_mem km;
            vg_reader kr = ptest_reader(&km, R.r.p, R.r.n);
            CHECK(P->record_kept(&kr) == 0);
            fprintf(stderr, "  layered%s: %zu bytes, content %zu, record %zu, %d members\n", v ? " (version 0, 20-byte headers)" : "", n, R.c.n, R.r.n, NMEMS);
            /* a picture's width changed in the record: not made again (or refused) */
            ptest_buf bad = { 0 };
            ptest_buf_write(&bad, R.r.p, R.r.n);
            int changed = 0;
            for (size_t i = 0; i + 2 < bad.n && !changed; i++)
                if (bad.p[i] == 0x8C && bad.p[i + 1] == 0x01 && bad.p[i + 2] == (uint8_t)nr) { bad.p[i] = 0x8B; changed = 1; }   /* (140 as a varint: 8C 01) */
            CHECK(changed);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, bad.p, bad.n);
            void *en = P->encoder_open(&cr, &rr, why, sizeof why);
            int same = 0;
            if (en) { uint8_t *o = malloc(n); same = P->encode(en, 0, o, n, why, sizeof why) == VG_OK && memcmp(o, g, n) == 0; free(o); P->encoder_close(en); }
            CHECK(!same);
            free(bad.p);
            /* records that are not GAF/1's */
            uint8_t junk[100]; memset(junk, 0x41, sizeof junk);
            vg_reader jr = ptest_reader(&rm, junk, sizeof junk);
            CHECK(P->record_kept(&jr) == UINT64_MAX);
            CHECK(P->encoder_open(&cr, &jr, why, sizeof why) == NULL);
        }
        /* cut short anywhere in the frame headers or entries: refused with the fixed message, or not recognised */
        int cuts = 0, fixed = 0;
        for (size_t c = n - 1; c > n - 120 && c > 16; c -= 7) { cuts++; fixed += refused(g, c, NULL); }
        CHECK(fixed == cuts);
        CHECK(refused(g, n - 4, "cut short: the format says"));
        rt_free(&R); free(g);
    }

    /* 3. refusals: another coder's row (B B as a literal where Cavedog's coder writes a repeat; a literal split at 3),
     * compression 4 (Kingdoms' TAF pixels), overlapping pictures, a picture read two ways */
    {
        uint8_t other[] = { 4, 0, 0x04, 0xB0, 0xB0, 0x03 }, split[] = { 9, 0, 0x08, 1, 2, 3, 0x04, 4, 5, 0x00, 6 };
        uint8_t px1[] = { 0xB0, 0xB0, T };
        (void)px1;
        tframe f[1] = { { 3, 1, 0, 0, T, 1, other, sizeof other, 0, 0 } };
        tentry e[1] = { { "OTHER", f, 1 } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010100, 24, &n);
        CHECK(refused(g, n, "Cavedog's coder"));
        free(g);
        f[0] = (tframe){ 6, 1, 0, 0, T, 1, split, sizeof split, 0, 0 };
        g = make_gaf(e, 1, 0x00010100, 24, &n);
        CHECK(refused(g, n, "Cavedog's coder"));
        free(g);
        f[0] = (tframe){ 3, 2, 0, 0, T, 3, raw, 12, 0, 0 };
        g = make_gaf(e, 1, 0x00010100, 24, &n);
        CHECK(refused(g, n, "compression 3"));
        free(g);
        /* two frames whose pictures overlap: frame 1's data pointer moved 2 bytes into frame 0's */
        tframe f2[2] = { { 140, 6, 0, 0, T, 0, raw, sizeof raw, 0, 0 }, { 10, 6, 0, 0, T, 0, raw, 60, 0, 0 } };
        tentry e2[1] = { { "OVER", f2, 2 } };
        g = make_gaf(e2, 1, 0x00010100, 24, &n);
        /* frame 1's header is at n - 40 - 16 - 24 (24-byte headers, the entry 40 + 16 bytes): its data offset at +16 */
        size_t h1 = n - 40 - 16 - 24;
        CHECK(g[h1] == 10);
        set32(g + h1 + 16, 12 + 4 + 2);
        CHECK(refused(g, n, "overlap"));
        /* the same picture read by a frame of another size */
        set32(g + h1 + 16, 12 + 4);
        CHECK(refused(g, n, "two ways"));
        free(g);
    }

    /* 3b. a TAF (Kingdoms' 16-bit frames): compression 5 and 4, 2 bytes a pixel stored as they are, the layer count's
     * byte after it 0xFF in one frame (as Kingdoms' TAFs have it); members their pixels */
    {
        tframe f[2] = { { 6, 5, 0, 0, 0, 5, raw, 60, 0, 0 }, { 4, 3, 0, 0, 0, 4, raw + 100, 24, 0, 0 } };
        tentry e[1] = { { "TAF", f, 2 } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010100, 24, &n);
        size_t h0 = n - 40 - 16 - 48;   /* (frame 0's header: before frame 1's 24 and the entry's 40 + 16) */
        CHECK(g[h0] == 6 && g[h0 + 9] == 5 && g[h0 + 11] == 0);
        g[h0 + 11] = 0xFF;
        rt R;
        char why[512];
        int ok = roundtrip(g, n, &R, why, sizeof why);
        CHECK(ok);
        if (!ok) fprintf(stderr, "  taf: %s\n", why);
        const mem *m0 = find("TAF/0"), *m1 = find("TAF/1");
        CHECK(ok && m0 && m0->size == 60 && memcmp(R.c.p + m0->at, raw, 60) == 0);
        CHECK(ok && m1 && m1->size == 24 && memcmp(R.c.p + m1->at, raw + 100, 24) == 0);
        if (ok) { ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n); CHECK(P->record_kept(&kr) == 0); }
        rt_free(&R); free(g);
    }

    /* 4. a damaged picture (a copy running past its row): kept as its codes, the member "<name>.rle"; the frame beside it
     * made again as usual */
    {
        uint8_t dam[] = { 3, 0, 0x0C, 0x11, 0x12 };   /* (a copy of 4 with 2 bytes left in the row) */
        tframe f[2] = { { 4, 1, 0, 0, T, 1, dam, sizeof dam, 0, 0 }, { K[0].w, 1, 0, 0, T, 1, pics[0], pn[0], 0, 0 } };
        tentry e[1] = { { "DAMAGED", f, 2 } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010100, 24, &n);
        rt R;
        char why[512];
        int ok = roundtrip(g, n, &R, why, sizeof why);
        CHECK(ok);
        const mem *m = find("DAMAGED/0.rle"), *m1 = find("DAMAGED/1");
        CHECK(m && m->size == sizeof dam && ok && memcmp(R.c.p + m->at, dam, sizeof dam) == 0);
        CHECK(m1 && m1->size == K[0].w);
        if (ok) { ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n); CHECK(P->record_kept(&kr) == 0); }
        rt_free(&R); free(g);
    }

    /* 5. not GAFs: zeros, another version, an entry without its fixed fields */
    {
        uint8_t z[200] = { 0 };
        ptest_mem m;
        vg_reader rd = ptest_reader(&m, z, sizeof z);
        CHECK(!P->recognise(&rd));
        tframe f[1] = { { K[0].w, 1, 0, 0, T, 1, pics[0], pn[0], 0, 0 } };
        tentry e[1] = { { "X", f, 1 } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010101, 24, &n);
        rd = ptest_reader(&m, g, n);
        CHECK(!P->recognise(&rd));
        set32(g, 0x00010100);
        CHECK(P->recognise(&rd));
        g[n - 40 - 8 + 2] = 2;   /* (the entry's u16 1) */
        CHECK(!P->recognise(&rd));
        free(g);
    }

    /* 6. damaged files and records: never a crash; what decodes encodes back */
    {
        tframe f[3] = { { 140, (uint16_t)nr, 0, 0, T, 1, rows, rn, 0, 0 }, { 140, 6, 0, 0, T, 0, raw, sizeof raw, 0, 0 }, { 140, (uint16_t)nr, 0, 0, T, 1, NULL, 0, 1, 1 } };
        tentry e[1] = { { "FUZZ", f, 3 } };
        size_t n;
        uint8_t *g = make_gaf(e, 1, 0x00010100, 24, &n);
        uint32_t s = 12345;
        int decoded = 0, tried = 0, back = 0;
        uint8_t *h = malloc(n);
        for (int t = 0; t < 600; t++) {
            memcpy(h, g, n);
            for (int k = 0; k < 1 + t % 4; k++) { s = s * 1103515245u + 12345u; h[(s >> 8) % n] ^= (uint8_t)(1u << ((s >> 4) % 8)); }
            rt R;
            char why[512];
            ptest_mem m;
            vg_reader rd = ptest_reader(&m, h, n);
            if (!P->recognise(&rd)) continue;
            tried++;
            ptest_buf c = { 0 }, r = { 0 };
            vg_writer cw = ptest_writer(&c), rw = ptest_writer(&r);
            if (P->decode(&rd, &cw, &rw, why, sizeof why) == VG_OK) { decoded++; free(c.p); free(r.p); back += roundtrip(h, n, &R, why, sizeof why); rt_free(&R); }
            else { free(c.p); free(r.p); }
        }
        CHECK(back == decoded);
        /* damaged records */
        rt R;
        char why[512];
        CHECK(roundtrip(g, n, &R, why, sizeof why));
        int opened = 0;
        for (int t = 0; t < 400; t++) {
            ptest_buf b = { 0 };
            ptest_buf_write(&b, R.r.p, R.r.n);
            s = s * 1103515245u + 12345u; b.p[(s >> 8) % b.n] ^= (uint8_t)(1u << ((s >> 4) % 8));
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, R.c.p, R.c.n), rr = ptest_reader(&rm, b.p, b.n);
            (void)P->record_kept(&rr);
            void *en = P->encoder_open(&cr, &rr, why, sizeof why);
            if (en) { opened++; uint8_t *o = malloc(n); (void)P->encode(en, 0, o, n, why, sizeof why); free(o); P->encoder_close(en); }
            free(b.p);
        }
        fprintf(stderr, "  damaged: %d files recognised, %d decoded and made again; %d damaged records opened (no crash)\n", tried, decoded, opened);
        rt_free(&R);
        free(h); free(g);
    }

    /* real GAFs on the command line: each made again bit for bit */
    int real = 0, made = 0;
    for (int i = 1; i < argc; i++) {
        size_t n;
        uint8_t *f = ptest_slurp(argv[i], &n);
        if (!f) continue;
        real++;
        rt R;
        char why[512];
        int ok = roundtrip(f, n, &R, why, sizeof why);
        if (ok) { ptest_mem km; vg_reader kr = ptest_reader(&km, R.r.p, R.r.n); ok = P->record_kept(&kr) == 0; }
        made += ok;
        if (!ok) fprintf(stderr, "  real %s: %s\n", argv[i], why);
        rt_free(&R); free(f);
    }
    if (real) { fprintf(stderr, "  real GAFs: %d of %d made again\n", made, real); CHECK(made == real); }
    return PTEST_DONE();
}

/* test_vfs4a.c - the VFS4A plugin, versions 1 to 4 (version 4: Metro 2033's QuickLZ chunks made again by our QuickLZ 1.4
 * level 3, src/plugins/qlz14.c, known answers from QuickLZ 1.4.1 run as a black box; no fallbacks; damaged files kept as
 * shipped; case_v4, VFS4A_V4_ONLY runs it alone) (src/plugins/vfs4a.c; version 2: QuickLZ chunks by the LZ model; version 3: Metro 2033's update packages, content.upkN, with their own file table): 4A Games .vfs archives with their index as side input 1.
 * Synthetic archives of both kinds: Last Light Redux (.vfx; stored files, LZ4 blocks made by lz4 r117's stream, blocks
 * made by another LZ4 compressor kept as ops, duplicates, an empty file) and Metro 2033 (.vfi; QuickLZ level 3 chunks
 * whose matches reach into earlier chunks, stored chunks); damaged archives and indexes; then real ones given on the
 * command line as pairs: archive index (`--version N` before them: that plugin version, 1 by default). case_upk (version 3):
 * an update package beside a .vfi that names no archive of its size: versions 1 and 2 refuse it, version 3 lists and
 * decodes it with version 2's record layout (version 2's encoder closes it); a .vfs gives version 2's very record;
 * damaged packages (the trailer's GUID, the head's word, sub-chunk 2, the table cut) refused. VFS4A_V3_ONLY runs it alone. */
#include "lz4x.h"
#include "qlz14.h"
#include "segrec.h"

#include "ppc.h"

static unsigned char *TEXT, *MIXED, *RAND;
static const size_t TEXT_N = 300000, MIXED_N = 250000, RAND_N = 40000;
static const unsigned char GUID[16] = { 0x78, 0xb9, 0x8e, 0xf4, 0x7e, 0xaf, 0xb0, 0x42, 0xbf, 0x37, 0xd2, 0x09, 0x7a, 0x92, 0xaf, 0x9a };

static void make_sources(void)
{
    static const char *words[] = { "metro ", "station ", "tunnel ", "ranger ", "artyom ", "filter ", "mask ", "ammo " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 7 ? 'a' + rnd() % 5 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

/* ---- LZ4 blocks ------------------------------------------------------------------------------------------------------ */

/* lz4 r117's linked blocks of d[0, n), blk bytes each, as the format holds them */
static void l117_file(ptest_buf *o, const unsigned char *d, size_t n, size_t blk)
{
    unsigned char *out = malloc(LZ4X_BOUND(blk));
    lz4x *s = lz4x_new();
    lz4x_r117_reset(s, 4u << 20);
    for (size_t at = 0; at < n; at += blk) {
        size_t k = n - at < blk ? n - at : blk;
        long c = lz4x_r117_block(s, d + at, k, out);
        w32(o, (uint32_t)c + 8); w32(o, (uint32_t)k); wbytes(o, out, (size_t)c);
    }
    lz4x_free(s);
    free(out);
}

/* another LZ4 compressor: greedy, the longest match of 4+ bytes among the last 64 places, each block alone */
static void other_lz4_block(ptest_buf *o, const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    size_t anchor = 0, i = 0;
    while (n >= 13 && i + 12 < n) {
        size_t best = 0, bo = 0;
        for (size_t back = 1; back <= 64 && back <= i; ++back) {
            size_t L = 0;
            while (i + L + 5 < n && d[i + L] == d[i - back + L]) ++L;
            if (L > best) { best = L; bo = back; }
        }
        if (best < 4) { ++i; continue; }
        size_t ll = i - anchor, ml = best - 4;
        w8(&b, (unsigned)((ll >= 15 ? 15 : ll) << 4 | (ml >= 15 ? 15 : ml)));
        if (ll >= 15) { size_t x = ll - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
        wbytes(&b, d + anchor, ll);
        w16(&b, (unsigned)bo);
        if (ml >= 15) { size_t x = ml - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
        i += best;
        anchor = i;
    }
    size_t ll = n - anchor;
    w8(&b, (unsigned)((ll >= 15 ? 15 : ll) << 4));
    if (ll >= 15) { size_t x = ll - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
    wbytes(&b, d + anchor, ll);
    w32(o, (uint32_t)b.n + 8); w32(o, (uint32_t)n); wbytes(o, b.p, b.n);
    free(b.p);
}

/* ---- QuickLZ level 3 chunks (a plain greedy compressor: every match form, history across chunks) -------------------- */

static void qlz_chunk(ptest_buf *o, const unsigned char *hist, size_t at, size_t dn)
{
    ptest_buf body = { 0 }, items = { 0 };
    uint32_t cw = 0;
    int nb = 0;
    unsigned char code[4];
    size_t pos = at, end = at + dn;
    #define FLUSH_CW() do { cw |= 1u << 31; w32(&body, cw); wbytes(&body, items.p, items.n); items.n = 0; cw = 0; nb = 0; } while (0)
    while (pos < end) {
        size_t best = 0, bo = 0;
        if (pos + 3 + 11 <= end)
            for (size_t back = 3; back <= 3000 && back <= pos; back += (back < 100 ? 1 : 37)) {
                size_t L = 0;
                while (L < 258 && pos + L + 11 < end && hist[pos + L] == hist[pos - back + L]) ++L;
                if (L > best) { best = L; bo = back; }
            }
        int k;
        if (best >= 3) {
            uint32_t f;
            if (best == 3 && bo < 64) { f = (uint32_t)bo << 2; k = 1; }
            else if (best == 3 && bo < 16384) { f = (uint32_t)bo << 2 | 1; k = 2; }
            else if (best <= 18 && bo < 1024) { f = (uint32_t)bo << 6 | (uint32_t)(best - 3) << 2 | 2; k = 2; }
            else if (best <= 33) { f = (uint32_t)bo << 7 | (uint32_t)(best - 2) << 2 | 3; k = 3; }
            else { f = (uint32_t)bo << 15 | (uint32_t)(best - 3) << 7 | 3; k = 4; }
            for (int j = 0; j < k; ++j) code[j] = (unsigned char)(f >> (8 * j));
            cw |= 1u << nb;
            wbytes(&items, code, (size_t)k);
            pos += best;
        } else {
            w8(&items, hist[pos]);
            pos += 1;
        }
        if (++nb == 31) FLUSH_CW();
    }
    if (nb) FLUSH_CW();
    #undef FLUSH_CW
    size_t cc = body.n + 3;
    if (cc > 255 || dn > 255) { cc = body.n + 9; w8(o, 0x7f); w32(o, (uint32_t)cc); w32(o, (uint32_t)dn); }
    else { w8(o, 0x7d); w8(o, (unsigned)cc); w8(o, (unsigned)dn); }
    wbytes(o, body.p, body.n);
    free(body.p); free(items.p);
}

static void qlz_file(ptest_buf *o, const unsigned char *d, size_t n, size_t chunk, int stored_every)
{
    for (size_t at = 0, i = 0; at < n; at += chunk, ++i) {
        size_t k = n - at < chunk ? n - at : chunk;
        if (stored_every && i % stored_every == 1) {
            if (k + 3 <= 255) { w8(o, 0x7c); w8(o, (unsigned)(k + 3)); w8(o, (unsigned)k); }
            else { w8(o, 0x7e); w32(o, (uint32_t)(k + 9)); w32(o, (uint32_t)k); }
            wbytes(o, d + at, k);
        } else qlz_chunk(o, d, at, k);
    }
}

/* ---- archives ----------------------------------------------------------------------------------------------------- */

enum { M_STORED, M_L117, M_OTHER, M_QLZ, M_QLZS, M_EMPTY };
typedef struct vfile { const char *name; const unsigned char *d; size_t n; int mode; } vfile;

typedef struct built { ptest_buf arc, idx; } built;

static void arc_body(built *B, const vfile *f, int nf, uint32_t *off, uint32_t *cs, int dup)
{
    w32(&B->arc, 0); w32(&B->arc, 0x06225 + (uint32_t)nf);
    for (int i = 0; i < nf + dup; ++i) {
        const vfile *v = &f[i < nf ? i : 0];
        size_t at = B->arc.n;
        if (i >= nf || v->mode == M_STORED) wbytes(&B->arc, v->d, v->n);
        else if (v->mode == M_L117) l117_file(&B->arc, v->d, v->n, 20000);
        else if (v->mode == M_OTHER) { for (size_t a = 0; a < v->n; a += 30000) other_lz4_block(&B->arc, v->d + a, v->n - a < 30000 ? v->n - a : 30000); }
        else if (v->mode == M_QLZ) qlz_file(&B->arc, v->d, v->n, 50000, 0);
        else if (v->mode == M_QLZS) qlz_file(&B->arc, v->d, v->n, 40000, 2);
        off[i] = v->mode == M_EMPTY ? 0 : (uint32_t)at;
        cs[i] = (uint32_t)(B->arc.n - at);
    }
    w32(&B->arc, 3); w32(&B->arc, 16); wbytes(&B->arc, GUID, 16);
}

static void xname(ptest_buf *b, const char *s, unsigned key)
{
    size_t L = strlen(s);
    w8(b, (unsigned)L + 1); w8(b, key);
    for (size_t i = 0; i < L; ++i) w8(b, (unsigned char)s[i] ^ key);
    w8(b, 0);
}

/* a Redux archive and its .vfx: root, folder "content", the files; with dup, a duplicate of the first file */
static built make_vfx(const vfile *f, int nf, int dup)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, dup);
    ptest_buf *x = &B.idx;
    w32(x, 1); w32(x, 1); wbytes(x, GUID, 16); w32(x, 2); w32(x, (uint32_t)nf + 2); w32(x, (uint32_t)dup);
    wbytes(x, "content00.vfs0", 15); w32(x, 2); wbytes(x, "2034\\000", 9); wbytes(x, "2034\\l00", 9); w32(x, (uint32_t)B.arc.n);
    wbytes(x, "content01.vfs0", 15); w32(x, 0); w32(x, (uint32_t)B.arc.n + 1);
    w16(x, 8); w16(x, 1); w32(x, 1); xname(x, "", 0);
    w16(x, 8); w16(x, (unsigned)nf); w32(x, 2); xname(x, "content", 0xA9);
    for (int i = 0; i < nf; ++i) {
        w16(x, 0); w16(x, 0); w32(x, off[i]); w32(x, (uint32_t)f[i].n); w32(x, cs[i]); xname(x, f[i].name, 0x30 + (unsigned)i);
    }
    for (int i = 0; i < dup; ++i) { w16(x, 0); w16(x, 0); w32(x, off[nf + i]); w32(x, (uint32_t)f[0].n); w32(x, cs[nf + i]); w32(x, 2); }
    w32(x, 0); w32(x, 0);
    return B;
}

/* a Metro 2033 archive and its .vfi (two archives: this one, number 1, and another) */
static built make_vfi(const vfile *f, int nf)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, 0);
    ptest_buf *x = &B.idx, files = { 0 };
    w32(x, 0xFFFFFFFFu); w32(x, 20); w32(x, 0); wbytes(x, GUID, 16);
    w32(x, 0); w32(x, 8 + 16 + 8 + 0 + 8 + 4);
    w32(x, 0); w32(x, 16); wbytes(x, "videos.vfs0", 12); w32(x, 5);
    w32(x, 1); w32(x, 0); w32(x, 2); w32(x, 4); w32(x, 0);
    for (int i = 0; i < nf; ++i) {
        char nm[256];
        snprintf(nm, sizeof nm, "content\\%s", f[i].name);
        uint32_t h = 0x9E3779B1u * (uint32_t)(i + 7);
        w32(&files, h); w32(&files, off[i]); w32(&files, (uint32_t)f[i].n); w32(&files, cs[i]);
        size_t L = strlen(nm);
        w32(&files, (uint32_t)L + 1);
        for (size_t k = 0; k < L; ++k) w8(&files, (unsigned char)nm[k] ^ (h & 0xFF));
        w8(&files, 0);
    }
    w32(x, 1); w32(x, (uint32_t)(8 + 17 + 8 + files.n + 8 + 4));
    w32(x, 0); w32(x, 17); wbytes(x, "content.vfs0\0", 13); w32(x, (uint32_t)B.arc.n);
    w32(x, 1); w32(x, (uint32_t)files.n); wbytes(x, files.p, files.n);
    w32(x, 2); w32(x, 4); w32(x, 0);
    free(files.p);
    return B;
}

static void use_side(const built *B) { SIDE = B->idx.p; SIDE_N = B->idx.n; }
static void free_built(built *B) { free(B->arc.p); free(B->idx.p); }

static void expect(const built *B, const vfile *f, int nf, const char *prefix, const char *want_stats)
{
    use_side(B);
    listing l;
    char err[256] = "";
    int ok = do_list(B->arc.p, B->arc.n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  list: %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip(prefix, B->arc.p, B->arc.n, &c, &r, 60, stats));
    for (int i = 0; i < nf; ++i) {
        char p[256];
        snprintf(p, sizeof p, "content/%s", f[i].name);
        for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    if (want_stats && !strstr(stats, want_stats)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted \"%s\")\n", prefix, stats, want_stats); }
    free_listing(&l);
    free(c.p); free(r.p);
}

static void case_redux(void)
{
    vfile f[] = {
        { "config.bin", TEXT, 5000, M_STORED },
        { "textures\\a.dds", TEXT, TEXT_N, M_L117 },
        { "textures\\b.dds", MIXED, MIXED_N, M_L117 },
        { "other.bin", MIXED, 70000, M_OTHER },
        { "empty.txt", TEXT, 0, M_EMPTY },
        { "rand.bin", RAND, RAND_N, M_L117 },
    };
    built B = make_vfx(f, 6, 1);
    expect(&B, f, 6, "redux", "2 stored, 30 lz4 r117 blocks, 3 LZ4 blocks by ops");
    /* the duplicate: the first file's name again, its own bytes */
    listing l;
    char err[256];
    use_side(&B);
    CHECK(do_list(B.arc.p, B.arc.n, &l, err) == VG_OK && find_member(&l, "content/config.bin~2") != NULL && find_member(&l, "content/empty.txt") != NULL);
    free_listing(&l);
    /* the record costs lz4 r117's blocks nothing: far less than the files it stands for */
    ptest_buf c, r;
    CHECK(do_decode(B.arc.p, B.arc.n, &c, &r, err) == VG_OK && r.n < 5000 + 70000 / 2);
    free(c.p); free(r.p);
    fuzz_archive("redux", B.arc.p, B.arc.n, 150);
    fuzz_record("redux", B.arc.p, B.arc.n, 200);
    /* damaged: an LZ4 block that reaches before its file */
    {
        built D = make_vfx(f + 1, 1, 0);
        use_side(&D);
        D.arc.p[8 + 8 + 2 + 30] ^= 0xFF;
        ptest_buf c2, r2;
        int rc = do_decode(D.arc.p, D.arc.n, &c2, &r2, err);
        CHECK(rc == VG_ERR || (r2.n > 0));   /* either refused, or (a flip inside literals) still bit for bit */
        free(c2.p); free(r2.p);
        D.arc.p[8 + 8 + 2 + 30] ^= 0xFF;
        p32(D.arc.p + 8 + 4, 1u << 30);      /* the first block states a decoded size larger than its file's */
        CHECK(do_decode(D.arc.p, D.arc.n, &c2, &r2, err) == VG_ERR && strstr(err, "fit"));
        free(c2.p); free(r2.p);
        free_built(&D);
    }
    /* the archive's trailer must carry the index's GUID, and the index must name an archive of its size */
    {
        built D = make_vfx(f, 2, 0);
        use_side(&D);
        D.arc.p[D.arc.n - 1] ^= 1;
        listing l2;
        CHECK(do_list(D.arc.p, D.arc.n, &l2, err) == VG_ERR && strstr(err, "GUID"));
        free_listing(&l2);
        D.arc.p[D.arc.n - 1] ^= 1;
        CHECK(do_list(D.arc.p, D.arc.n - 1, &l2, err) == VG_ERR);
        free_listing(&l2);
        free_built(&D);
    }
    SIDE = B.idx.p; SIDE_N = B.idx.n;
    /* the index damaged: refused or read, never a crash */
    for (int k = 0; k < 200; ++k) {
        unsigned char *ix = malloc(B.idx.n);
        memcpy(ix, B.idx.p, B.idx.n);
        size_t m = B.idx.n;
        if (k % 2) m = (size_t)(rnd() % B.idx.n); else ix[rnd() % B.idx.n] ^= (unsigned char)(1 + rnd() % 255);
        SIDE = ix; SIDE_N = m;
        listing l2;
        (void)do_list(B.arc.p, B.arc.n, &l2, err);
        free_listing(&l2);
        ptest_buf c2, r2;
        if (do_decode(B.arc.p, B.arc.n, &c2, &r2, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n);
            void *e = do_open(&cr, &rr, err);
            unsigned char *o = malloc(B.arc.n);
            CHECK(e && enc_range(e, 0, o, B.arc.n) == VG_OK && memcmp(o, B.arc.p, B.arc.n) == 0);
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c2.p); free(r2.p);
        free(ix);
    }
    free_built(&B);
}

static void case_2033(void)
{
    vfile f[] = {
        { "sounds\\a.ogg", RAND, RAND_N, M_STORED },
        { "shaders\\text.bin", TEXT, TEXT_N, M_QLZ },
        { "maps\\mixed.bin", MIXED, MIXED_N, M_QLZS },
        { "small.txt", TEXT, 40, M_QLZ },
        { "tiny.txt", TEXT, 7, M_QLZ },
    };
    built B = make_vfi(f, 5);
    expect(&B, f, 5, "2033", "1 stored, 0 lz4 r117 blocks, 0 LZ4 blocks by ops, 15 QuickLZ chunks by ops, 0 kept");
    /* version 2: QuickLZ chunks by the LZ model, their history the file's chunks before (fetched at random places) */
    use_side(&B);
    later_version("2033 v2", vg_plugin_find("VFS4A", 2), B.arc.p, B.arc.n, "QuickLZ chunks by the model", 1.5);
    fuzz_archive("2033", B.arc.p, B.arc.n, 150);
    fuzz_record("2033", B.arc.p, B.arc.n, 200);
    /* a chunk that states more decoded bytes than its file's: refused */
    {
        use_side(&B);
        unsigned char *a = malloc(B.arc.n);
        memcpy(a, B.arc.p, B.arc.n);
        size_t at = 8 + RAND_N;     /* text.bin's first chunk: 0x7f, its size, its decoded size */
        CHECK(a[at] == 0x7f);
        p32(a + at + 5, g32(a + at + 5) + 1);
        ptest_buf c, r;
        char err[256];
        CHECK(do_decode(a, B.arc.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(a);
    }
    free_built(&B);
}

/* an update package (content.upkN): the files' data, then its own sub-chunk 1, sub-chunk 2 and the trailer */
static void make_upk(ptest_buf *o, const vfile *f, int nf)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, 0);
    size_t data_end = B.arc.n - 24;
    p32(B.arc.p + 4, (uint32_t)(data_end - 8));
    ptest_buf files = { 0 };
    for (int i = 0; i < nf; ++i) {
        char nm[256];
        snprintf(nm, sizeof nm, "content\\%s", f[i].name);
        uint32_t h = f[i].mode == M_EMPTY ? 0 : 0x85EBCA6Bu * (uint32_t)(i + 3);
        w32(&files, h); w32(&files, f[i].mode == M_EMPTY ? (uint32_t)data_end : off[i]); w32(&files, (uint32_t)f[i].n); w32(&files, cs[i]);
        size_t L = strlen(nm);
        w32(&files, (uint32_t)L + 1);
        for (size_t k = 0; k < L; ++k) w8(&files, (unsigned char)nm[k] ^ (h & 0xFF));
        w8(&files, 0);
    }
    wbytes(o, B.arc.p, data_end);
    w32(o, 1); w32(o, (uint32_t)files.n); wbytes(o, files.p, files.n);
    w32(o, 2); w32(o, 4); w32(o, 0);
    w32(o, 3); w32(o, 16); wbytes(o, GUID, 16);
    free(files.p); free(B.arc.p);
}

static void case_upk(void)
{
    const vg_plugin *P1 = vg_plugin_find("VFS4A", 1), *P2 = vg_plugin_find("VFS4A", 2), *P3 = vg_plugin_find("VFS4A", 3);
    CHECK(P1 && P2 && P3 && P3->nsides == 1);
    if (!P1 || !P2 || !P3) return;
    vfile f[] = {
        { "scripts.bin", TEXT, TEXT_N, M_QLZ },
        { "maps\\l01\\level.bin", RAND, RAND_N, M_STORED },
        { "maps\\l01\\nav_map.pc", TEXT, 0, M_EMPTY },
        { "textures\\mixed.512", MIXED, MIXED_N, M_QLZS },
    };
    vfile g[] = { { "other.bin", TEXT, 9000, M_QLZ } };
    built S = make_vfi(g, 1);              /* the folder's index: its archives are videos.vfs0 and content.vfs0, not this */
    ptest_buf u = { 0 };
    make_upk(&u, f, 4);
    use_side(&S);
    char err[256] = "";
    listing l;
    /* versions 1 and 2: no archive of the index has its size */
    P = P1;
    CHECK(do_list(u.p, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
    free_listing(&l);
    P = P2;
    CHECK(do_list(u.p, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
    free_listing(&l);
    /* version 3: its own table */
    P = P3;
    int ok = do_list(u.p, u.n, &l, err) == VG_OK;
    size_t nfiles = 0;
    for (size_t k = 0; k < l.n; ++k) nfiles += l.m[k].kind == VG_FILE;
    CHECK(ok && nfiles == 4 && l.n == 8 && l.order_ok && l.parents_ok);   /* (and its four folders) */
    if (!ok) fprintf(stderr, "  upk: list: %s\n", err);
    else if (nfiles != 4 || !l.order_ok || !l.parents_ok) { fprintf(stderr, "  upk: %zu members, order %d, parents %d\n", l.n, l.order_ok, l.parents_ok); for (size_t k = 0; k < l.n; ++k) fprintf(stderr, "    %s\n", l.m[k].path); }
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("upk v3", u.p, u.n, &c, &r, 60, stats));
    check_member(&l, &c, "content/scripts.bin", TEXT, TEXT_N);
    check_member(&l, &c, "content/maps/l01/level.bin", RAND, RAND_N);
    check_member(&l, &c, "content/textures/mixed.512", MIXED, MIXED_N);
    const lmember *e = find_member(&l, "content/maps/l01/nav_map.pc");
    CHECK(e && e->size == 0);
    CHECK(c.n == TEXT_N + RAND_N + MIXED_N);
    CHECK(strstr(stats, "1 stored") != NULL);
    free_listing(&l);
    /* the record is version 2's layout: version 2's encoder makes the package again from it */
    P = P2;
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *en = do_open(&cr, &rr, err);
        unsigned char *o = malloc(u.n);
        CHECK(en && do_size(&cr, &rr, err) == u.n && enc_range(en, 0, o, u.n) == VG_OK && memcmp(o, u.p, u.n) == 0);
        if (en) P->encoder_close(en);
        free(o);
    }
    free(c.p); free(r.p);
    /* a .vfs of the index: version 3's record is version 2's, byte for byte */
    {
        use_side(&S);
        ptest_buf c2, r2, c3, r3;
        P = P2;
        CHECK(do_decode(S.arc.p, S.arc.n, &c2, &r2, err) == VG_OK);
        P = P3;
        CHECK(do_decode(S.arc.p, S.arc.n, &c3, &r3, err) == VG_OK);
        CHECK(r2.n == r3.n && memcmp(r2.p, r3.p, r2.n) == 0 && c2.n == c3.n && memcmp(c2.p, c3.p, c2.n) == 0);
        free(c2.p); free(r2.p); free(c3.p); free(r3.p);
    }
    /* damaged packages: refused, never a made-up table */
    P = P3;
    {
        unsigned char *a = malloc(u.n);
        memcpy(a, u.p, u.n);
        a[u.n - 1] ^= 1;                                   /* the trailer's GUID is not the index's */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "GUID"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + 4, g32(a + 4) + 1);                        /* the head's word misses sub-chunk 1 */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + u.n - 36 + 8, 7);                          /* sub-chunk 2's zero word */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + u.n - 36, 5);                              /* sub-chunk 2's id */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR);
        free_listing(&l);
        memcpy(a, u.p, u.n);
        size_t t1 = 8 + g32(a + 4);                        /* sub-chunk 1 a byte longer than the tail leaves it */
        p32(a + t1 + 4, g32(a + t1 + 4) + 1);
        CHECK(do_list(a, u.n, &l, err) == VG_ERR);
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + t1 + 8 + 16, 0x7FFFFFFF);                  /* the first name's length past the table */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "own file table"));
        free_listing(&l);
        {
            /* the table's last entry (mixed.512, the last file's bytes) 7 bytes longer: its bytes reach into the table */
            memcpy(a, u.p, u.n);
            size_t r2 = t1 + 8, fend = t1 + 8 + g32(a + t1 + 4);
            while (r2 < fend) {
                uint32_t L2 = g32(a + r2 + 16);
                if (r2 + 20 + L2 >= fend) break;
                r2 += 20 + L2;
            }
            p32(a + r2 + 12, g32(a + r2 + 12) + 7);
            CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "runs into the table"));
            free_listing(&l);
            /* sub-chunk 1 short by exactly its last entry (the rest still reads as whole entries): refused, never a
             * table with a file left out */
            memcpy(a, u.p, u.n);
            p32(a + t1 + 4, (uint32_t)(r2 - (t1 + 8)));
            CHECK(do_list(a, u.n, &l, err) == VG_ERR);
            free_listing(&l);
        }
        free(a);
    }
    use_side(&S);
    fuzz_archive("upk v3", u.p, u.n, 150);
    fuzz_record("upk v3", u.p, u.n, 150);
    P = P1;
    free(u.p);
    free_built(&S);
}

/* ---- version 4 ------------------------------------------------------------------------------------------------------ */

/* the known answers' inputs: words, runs and random stretches (the same generator made QuickLZ 1.4.1's answers) */
static uint64_t ks;
static uint64_t kr(void) { ks ^= ks << 13; ks ^= ks >> 7; ks ^= ks << 17; return ks; }
static unsigned char *ka_input(size_t n, uint64_t seed)
{
    static const char *w[] = { "metro ", "2033 ", "ranger ", "tunnel ", "station ", "\x00\x00\x00\x00", "artyom ", "gasmask " };
    unsigned char *d = malloc(n);
    ks = seed;
    size_t i = 0;
    while (i < n) {
        unsigned t = (unsigned)(kr() % 16);
        size_t L = 1 + (size_t)(kr() % 600);
        if (t < 9) { while (L-- && i < n) { const char *x = w[kr() % 8]; size_t k = x[0] ? strlen(x) : 4; for (size_t j = 0; j < k && i < n; ++j) d[i++] = (unsigned char)x[j]; } }
        else if (t < 12) { unsigned char c = (unsigned char)kr(); while (L-- && i < n) d[i++] = c; }
        else { while (L-- && i < n) d[i++] = (unsigned char)kr(); }
    }
    return d;
}
static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; } return h; }

/* qlz14's stream of d[0, n) in chunks of ch bytes (as QuickLZ's qlz_compress called once a chunk); pad bytes: what the
 * padding of a chunk padded to 12 bytes holds (QuickLZ leaves its output buffer's bytes there) */
static void q14_file(ptest_buf *o, const unsigned char *d, size_t n, size_t ch, unsigned char padbyte)
{
    qlz14 *q = qlz14_new();
    unsigned char *out = malloc(QLZ14_BOUND(ch));
    for (size_t at = 0; at < n; at += ch) {
        size_t k = n - at < ch ? n - at : ch;
        int st;
        unsigned pad;
        size_t c = qlz14_chunk(q, d + at, (uint32_t)k, out, &st, &pad);
        memset(out + c - pad, padbyte, pad);
        wbytes(o, out, c);
    }
    free(out);
    qlz14_free(q);
}

static void case_ka(void)
{
    /* QuickLZ 1.4.1 (and 1.4.0) built with level 3 and a streaming buffer of 131072, qlz_compress once a chunk: its
     * streams' lengths and FNV-1a hashes. 1.5.0 makes ka2 in 1000-byte chunks otherwise, 1.5.1 all but ka3, ka4 to ka6. */
    static const struct { size_t n; uint64_t seed; size_t ch; size_t len; uint64_t h; } K[] = {
        { 300000, 1, 131072, 67772, 0x1a4aaeb0c805afa6ull },   /* chunks that do not fit the buffer: each afresh */
        { 300000, 1, 20000, 68140, 0xbe871b1bdb14c4aaull },    /* epochs of chunks in the buffer, matches across chunks */
        { 200000, 2, 65536, 46547, 0x0f22697b763f8d3eull },
        { 200000, 2, 1000, 49649, 0x977638022ea45127ull },     /* chunks stored whole, the state after them */
        { 70000, 3, 70000, 14201, 0x9a2d91bd1aeded3cull },
        { 70000, 3, 4096, 14523, 0xdad8227bcad30b13ull },
        { 230, 4, 131072, 119, 0x35513bb0715dd025ull },        /* 216 bytes and up: the 9-byte header */
        { 215, 5, 131072, 110, 0x05c8845c74eacbd9ull },        /* under 216: the 3-byte header */
    };
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        unsigned char *d = ka_input(K[k].n, K[k].seed);
        ptest_buf o = { 0 };
        q14_file(&o, d, K[k].n, K[k].ch, 0);
        int ok = o.n == K[k].len && fnv(o.p, o.n) == K[k].h;
        CHECK(ok);
        if (!ok) fprintf(stderr, "  known answer %zu (%zu bytes in %zu-byte chunks): %zu bytes, %016llx\n", k, K[k].n, K[k].ch, o.n, (unsigned long long)fnv(o.p, o.n));
        free(o.p); free(d);
    }
    /* small ones whole: random 2000 bytes then 600 zeros (stored whole: the rule's two halves both hold at the 65th control
     * word), 21 bytes, 5 bytes (the 3-byte header), 3 bytes (padded to 12: QuickLZ's own padding bytes here are 0) */
    {
        unsigned char d[2600];
        ks = 9;
        for (int i = 0; i < 2000; ++i) d[i] = (unsigned char)kr();
        memset(d + 2000, 0, 600);
        ptest_buf o = { 0 };
        q14_file(&o, d, 2600, 131072, 0);
        CHECK(o.n == 2609 && fnv(o.p, o.n) == 0x73c731d48145fc6aull && o.p[0] == 0x7e && memcmp(o.p + 9, d, 2600) == 0);
        free(o.p);
    }
    static const unsigned char a5[] = { 0x7d, 0x10, 0x15, 0x08, 0x00, 0x00, 0x80, 0x61, 0x62, 0x63, 0xee, 0x00, 0x63, 0x61, 0x62, 0x63 };
    static const unsigned char a6[] = { 0x7d, 0x0c, 0x05, 0x00, 0x00, 0x00, 0x80, 0x4d, 0x65, 0x74, 0x72, 0x6f };
    static const unsigned char a7[] = { 0x7d, 0x0c, 0x03, 0x00, 0x00, 0x00, 0x80, 0x61, 0x62, 0x63, 0x00, 0x00 };
    const struct { const char *in; size_t n; const unsigned char *want; size_t wn; unsigned pad; } S[] = {
        { "abcabcabcabcabcabcabc", 21, a5, sizeof a5, 0 }, { "Metro", 5, a6, sizeof a6, 0 }, { "abc", 3, a7, sizeof a7, 2 } };
    for (size_t k = 0; k < 3; ++k) {
        qlz14 *q = qlz14_new();
        unsigned char out[64];
        int st;
        unsigned pad;
        size_t c = qlz14_chunk(q, (const unsigned char *)S[k].in, (uint32_t)S[k].n, out, &st, &pad);
        CHECK(c == S[k].wn && memcmp(out, S[k].want, c) == 0 && !st && pad == S[k].pad);
        qlz14_free(q);
    }
}

/* a segrec record whose first stored segment is made SR_KEEP (its bytes, from the content, kept in the record too): a
 * fallback in version 4's own layout, which version 4's encoder must refuse. 0, or -1 when the record does not read. */
static int keep_record(const ptest_buf *r, const ptest_buf *c, ptest_buf *o)
{
    if (r->n < 64) return -1;
    const unsigned char *t = r->p + r->n - 64;
    uint64_t f[7];
    for (int i = 0; i < 7; ++i) { f[i] = 0; for (int k = 0; k < 8; ++k) f[i] |= (uint64_t)t[8 + 8 * i + k] << (8 * k); }
    uint64_t ns = f[2], at = f[3], tn = f[4], hat = f[5], hn = f[6];
    if (at > r->n || tn > r->n - at || hat > r->n || hn > r->n - hat) return -1;
    size_t i = (size_t)at, e = (size_t)(at + tn);
    ptest_buf tab = { 0 };
    uint64_t blob = 0, cat = 0, ins_at = 0, ins_c = 0, ins_n = 0;
    int done = 0;
    for (uint64_t q = 0; q < ns; ++q) {
        uint64_t v[5] = { 0 };
        int nv = 3;
        for (int j = 0; j < nv; ++j) {
            unsigned sh = 0;
            for (;;) { if (i >= e) { free(tab.p); return -1; } unsigned ch = r->p[i++]; v[j] |= (uint64_t)(ch & 0x7f) << sh; sh += 7; if (!(ch & 0x80)) break; }
            if (j == 0) nv = v[0] == SR_KEEP ? 4 : v[0] >= SR_CODED ? 5 : 3;
        }
        uint64_t cn = v[0] == SR_RAW ? 0 : v[0] == SR_STORED ? v[2] : v[3], rn = v[0] == SR_RAW ? v[2] : v[0] == SR_STORED ? 0 : v[0] == SR_KEEP ? v[2] : v[4];
        if (!done && v[0] == SR_STORED && v[2] > 0) { v[0] = SR_KEEP; v[3] = v[2]; nv = 4; ins_at = blob; ins_c = cat; ins_n = v[2]; done = 1; }
        for (int j = 0; j < nv; ++j) { uint64_t x = v[j]; do { unsigned char ch = (unsigned char)(x & 0x7f); x >>= 7; w8(&tab, ch | (x ? 0x80 : 0)); } while (x); }
        blob += rn;
        cat += cn;
    }
    if (!done || ins_c + ins_n > c->n || blob > at) { free(tab.p); return -1; }
    memset(o, 0, sizeof *o);
    wbytes(o, r->p, (size_t)ins_at);
    wbytes(o, c->p + ins_c, (size_t)ins_n);
    wbytes(o, r->p + ins_at, (size_t)(blob - ins_at));
    uint64_t nat = o->n;
    wbytes(o, tab.p, tab.n);
    uint64_t nhat = o->n;
    wbytes(o, r->p + hat, (size_t)hn);
    unsigned char tr[64];
    memcpy(tr, t, 64);
    uint64_t nf[7] = { f[0], f[1], f[2], nat, tab.n, nhat, hn };
    for (int k = 0; k < 7; ++k) for (int b = 0; b < 8; ++b) tr[8 + 8 * k + b] = (unsigned char)(nf[k] >> (8 * b));
    wbytes(o, tr, 64);
    free(tab.p);
    return 0;
}

static void case_v4(void)
{
    const vg_plugin *P2 = vg_plugin_find("VFS4A", 2), *P3 = vg_plugin_find("VFS4A", 3), *P4 = vg_plugin_find("VFS4A", 4);
    CHECK(P2 && P3 && P4 && P4->nsides == 1 && P4->record_kept);
    if (!P2 || !P3 || !P4) return;
    const vg_plugin *keep = P;
    char err[256] = "";
    case_ka();
    /* Metro 2033: files made by QuickLZ 1.4 (in 128 KiB chunks as Metro's, in 20000- and 1000-byte chunks: epochs, stored
     * chunks), a stored file, an empty one, a tiny one padded with bytes of QuickLZ's buffer */
    unsigned char *ka = ka_input(200000, 2);
    ptest_buf f1 = { 0 }, f2 = { 0 }, f3 = { 0 }, f4 = { 0 };
    q14_file(&f1, TEXT, TEXT_N, 131072, 0);
    q14_file(&f2, ka, 200000, 20000, 0);
    q14_file(&f3, ka, 150000, 1000, 0);
    q14_file(&f4, (const unsigned char *)"abc", 3, 131072, 0xA5);
    /* an archive of these streams: arc_body makes each file's bytes by its mode, so the streams go in by hand */
    built B = { { 0 }, { 0 } };
    {
        vfile f[] = {
            { "sounds\\a.ogg", RAND, RAND_N, M_STORED },
            { "shaders\\text.bin", f1.p, f1.n, M_STORED },
            { "maps\\ka.bin", f2.p, f2.n, M_STORED },
            { "maps\\ka1000.bin", f3.p, f3.n, M_STORED },
            { "tiny.txt", f4.p, f4.n, M_STORED },
            { "empty.txt", TEXT, 0, M_EMPTY },
        };
        B = make_vfi(f, 6);
        /* the index states the files' decoded sizes (the streams went in as stored bytes) */
        const size_t us[] = { RAND_N, TEXT_N, 200000, 150000, 3, 0 };
        size_t r = 0;
        unsigned char *x = B.idx.p;
        while (r + 8 <= B.idx.n && !(g32(x + r) == 1 && g32(x + r + 8) == 0)) ++r;   /* the archive chunk 1 */
        size_t at = r + 8 + 8 + 17;                                                    /* past sub-chunk 0 */
        CHECK(g32(x + at) == 1);
        at += 8;
        for (int i = 0; i < 6; ++i) { p32(x + at + 8, (uint32_t)us[i]); at += 20 + g32(x + at + 16); }
    }
    vfile want[] = {
        { "sounds\\a.ogg", RAND, RAND_N, 0 }, { "shaders\\text.bin", TEXT, TEXT_N, 0 }, { "maps\\ka.bin", ka, 200000, 0 },
        { "maps\\ka1000.bin", ka, 150000, 0 }, { "tiny.txt", (const unsigned char *)"abc", 3, 0 },
    };
    P = P4;
    expect(&B, want, 5, "2033 v4", "1 stored, 0 lz4 r117 blocks, 164 QuickLZ 1.4 chunks, 0 damaged kept as shipped");
    {
        use_side(&B);
        ptest_buf c, r;
        CHECK(do_decode(B.arc.p, B.arc.n, &c, &r, err) == VG_OK);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P4->record_kept(&rr) == 0);                        /* layout and parameters only (the padding: 2 bytes) */
        CHECK(r.n < 4000);                                        /* 165 chunks and six files: a table, no streams */
        CHECK(P3->record_kept && P3->record_kept(&rr) == UINT64_MAX);   /* version 2's layout does not read it */
        ptest_mem cm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n);
        P = P2;
        CHECK(do_size(&cr, &rr, err) == UINT64_MAX);
        P = P4;
        free(c.p); free(r.p);
        /* version 3 refuses the padded chunk (tiny.txt); version 4's record with its stored file made SR_KEEP: the encoder
         * refuses it, though the record reads */
        P = P3;
        CHECK(do_decode(B.arc.p, B.arc.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        P = P4;
        CHECK(do_decode(B.arc.p, B.arc.n, &c, &r, err) == VG_OK);
        ptest_buf k = { 0 };
        CHECK(keep_record(&r, &c, &k) == 0);
        vg_reader cr4 = ptest_reader(&cm, c.p, c.n), rk = ptest_reader(&rm, k.p, k.n);
        CHECK(do_size(&cr4, &rk, err) == B.arc.n && P4->record_kept(&rk) == RAND_N);
        err[0] = 0;
        CHECK(do_open(&cr4, &rk, err) == NULL && strstr(err, "closes no fallback"));
        free(c.p); free(r.p); free(k.p);
    }
    fuzz_archive("2033 v4", B.arc.p, B.arc.n, 120);
    fuzz_record("2033 v4", B.arc.p, B.arc.n, 200);
    free_built(&B);
    /* the test's own greedy QuickLZ compressor (not QuickLZ 1.4's choices): version 4 refuses the archive, version 3 decodes it */
    {
        vfile f[] = { { "shaders\\text.bin", TEXT, TEXT_N, M_QLZ }, { "a.ogg", RAND, 5000, M_STORED } };
        built D = make_vfi(f, 2);
        use_side(&D);
        ptest_buf c, r;
        P = P4;
        CHECK(do_decode(D.arc.p, D.arc.n, &c, &r, err) == VG_ERR && strstr(err, "not QuickLZ 1.4 level 3's"));
        free(c.p); free(r.p);
        listing l;
        CHECK(do_list(D.arc.p, D.arc.n, &l, err) == VG_OK && find_member(&l, "content/shaders/text.bin"));   /* (it lists) */
        free_listing(&l);
        P = P3;
        CHECK(do_decode(D.arc.p, D.arc.n, &c, &r, err) == VG_OK);
        free(c.p); free(r.p);
        free_built(&D);
    }
    /* damaged as shipped: a QuickLZ file whose entry states one byte more than its chunks make (and one whose first chunk
     * does not read): listed as "<path>.qlz", its stored bytes, made again exactly */
    {
        ptest_buf g = { 0 };
        q14_file(&g, TEXT, 50000, 131072, 0);
        unsigned char *bad = malloc(g.n);
        memcpy(bad, g.p, g.n);
        bad[9] ^= 0x80;                                  /* the first control word: a match where a literal was, ... */
        bad[1] = 7;                                      /* ... and the chunk's size cut to 7: it does not decode */
        vfile f[] = { { "level.bin", g.p, g.n, M_STORED }, { "cut.bin", bad, g.n, M_STORED }, { "ok.bin", f1.p, f1.n, M_STORED } };
        built D = make_vfi(f, 3);
        const size_t us[] = { 50001, 50000, TEXT_N };
        size_t r0 = 0;
        unsigned char *x = D.idx.p;
        while (r0 + 8 <= D.idx.n && !(g32(x + r0) == 1 && g32(x + r0 + 8) == 0)) ++r0;
        size_t at = r0 + 8 + 8 + 17 + 8;
        for (int i = 0; i < 3; ++i) { p32(x + at + 8, (uint32_t)us[i]); at += 20 + g32(x + at + 16); }
        use_side(&D);
        P = P4;
        listing l;
        CHECK(do_list(D.arc.p, D.arc.n, &l, err) == VG_OK);
        const lmember *m1 = find_member(&l, "content/level.bin.qlz"), *m2 = find_member(&l, "content/cut.bin.qlz"), *m3 = find_member(&l, "content/ok.bin");
        CHECK(m1 && m1->size == g.n && m2 && m2->size == g.n && m3 && m3->size == TEXT_N && !find_member(&l, "content/level.bin"));
        ptest_buf c, r;
        char stats[256] = "";
        CHECK(round_trip("damaged v4", D.arc.p, D.arc.n, &c, &r, 40, stats));
        CHECK(strstr(stats, "2 damaged kept as shipped") != NULL);
        check_member(&l, &c, "content/level.bin.qlz", g.p, g.n);
        check_member(&l, &c, "content/cut.bin.qlz", bad, g.n);
        check_member(&l, &c, "content/ok.bin", TEXT, TEXT_N);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r.p, r.n);
        CHECK(P4->record_kept(&rr) == 0);
        free(c.p); free(r.p);
        free_listing(&l);
        /* version 3 refuses it (a file that does not decode) */
        P = P3;
        CHECK(do_decode(D.arc.p, D.arc.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        free_built(&D);
        free(g.p); free(bad);
    }
    /* version 3's exact cases under version 4: Last Light Redux's lz4 r117 files (and a stored one, an empty one, a
     * duplicate): the same content as version 3, a record that keeps nothing; another LZ4 compressor's file refused; an
     * LZ4 file whose block reaches past its file kept as shipped ("<path>.lz4") */
    {
        vfile f[] = {
            { "config.bin", TEXT, 5000, M_STORED },
            { "textures\\a.dds", TEXT, TEXT_N, M_L117 },
            { "textures\\b.dds", MIXED, MIXED_N, M_L117 },
            { "empty.txt", TEXT, 0, M_EMPTY },
            { "rand.bin", RAND, RAND_N, M_L117 },
        };
        built R = make_vfx(f, 5, 1);
        P = P4;
        expect(&R, f, 5, "redux v4", "2 stored, 30 lz4 r117 blocks, 0 QuickLZ 1.4 chunks, 0 damaged kept as shipped");
        use_side(&R);
        ptest_buf c3, r3, c4, r4;
        P = P3;
        CHECK(do_decode(R.arc.p, R.arc.n, &c3, &r3, err) == VG_OK);
        P = P4;
        CHECK(do_decode(R.arc.p, R.arc.n, &c4, &r4, err) == VG_OK);
        CHECK(c3.n == c4.n && memcmp(c3.p, c4.p, c3.n) == 0);
        ptest_mem rm;
        vg_reader rr = ptest_reader(&rm, r4.p, r4.n);
        CHECK(P4->record_kept(&rr) == 0);
        free(c3.p); free(r3.p); free(c4.p); free(r4.p);
        fuzz_record("redux v4", R.arc.p, R.arc.n, 120);
        free_built(&R);
        vfile g[] = { { "other.bin", MIXED, 70000, M_OTHER }, { "config.bin", TEXT, 5000, M_STORED } };
        built O = make_vfx(g, 2, 0);
        use_side(&O);
        CHECK(do_decode(O.arc.p, O.arc.n, &c4, &r4, err) == VG_ERR && strstr(err, "not lz4 r117's"));
        free(c4.p); free(r4.p);
        free_built(&O);
        vfile h[] = { { "textures\\a.dds", TEXT, TEXT_N, M_L117 }, { "config.bin", TEXT, 5000, M_STORED } };
        built D = make_vfx(h, 2, 0);
        p32(D.arc.p + 8 + 4, 1u << 20);                  /* the first block states more decoded bytes than its file's */
        use_side(&D);
        listing l;
        CHECK(do_list(D.arc.p, D.arc.n, &l, err) == VG_OK && find_member(&l, "content/textures/a.dds.lz4") && find_member(&l, "content/config.bin"));
        free_listing(&l);
        char stats[256] = "";
        CHECK(round_trip("redux damaged v4", D.arc.p, D.arc.n, &c4, &r4, 30, stats) && strstr(stats, "1 damaged kept as shipped"));
        free(c4.p); free(r4.p);
        free_built(&D);
    }
    /* version 3's update packages under version 4 (their own file table), QuickLZ 1.4's files in them */
    {
        vfile f[] = { { "scripts.bin", f2.p, f2.n, M_STORED }, { "maps\\l01\\level.bin", RAND, RAND_N, M_STORED }, { "maps\\l01\\nav_map.pc", TEXT, 0, M_EMPTY } };
        vfile g[] = { { "other.bin", TEXT, 9000, M_QLZ } };
        built S = make_vfi(g, 1);
        ptest_buf u = { 0 };
        make_upk(&u, f, 3);
        /* the table's first entry: its decoded size */
        size_t t1 = 8 + g32(u.p + 4);
        p32(u.p + t1 + 8 + 8, 200000);
        use_side(&S);
        P = P4;
        listing l;
        CHECK(do_list(u.p, u.n, &l, err) == VG_OK);
        ptest_buf c, r;
        char stats[256] = "";
        CHECK(round_trip("upk v4", u.p, u.n, &c, &r, 40, stats) && strstr(stats, "10 QuickLZ 1.4 chunks"));
        check_member(&l, &c, "content/scripts.bin", ka, 200000);
        free_listing(&l);
        free(c.p); free(r.p); free(u.p);
        free_built(&S);
    }
    free(f1.p); free(f2.p); free(f3.p); free(f4.p); free(ka);
    P = keep;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("VFS4A", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 1 && P->decode_sides && P->encoder_open_sides && !P->decode);
    make_sources();
    if (getenv("VFS4A_V4_ONLY")) {
        fprintf(stderr, "version 4 (QuickLZ 1.4, no fallbacks)\n");
        case_v4();
        free(TEXT); free(MIXED); free(RAND);
        return PTEST_DONE();
    }
    if (!getenv("VFS4A_V3_ONLY")) {
        fprintf(stderr, "Last Light Redux (.vfx, LZ4)\n");
        case_redux();
        fprintf(stderr, "Metro 2033 (.vfi, QuickLZ)\n");
        case_2033();
    }
    fprintf(stderr, "Metro 2033 update packages (version 3)\n");
    case_upk();
    if (!getenv("VFS4A_V3_ONLY")) {
        fprintf(stderr, "version 4 (QuickLZ 1.4, no fallbacks)\n");
        case_v4();
    }
    for (int i = 1; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--version") == 0) {   /* the real files after it: that plugin version */
            P = vg_plugin_find("VFS4A", (uint32_t)atoi(argv[i + 1]));
            CHECK(P != NULL);
            if (!P) break;
            fprintf(stderr, "real files with VFS4A %u\n", P->version);
            continue;
        }
        real_file(argv[i], argv[i + 1]);
    }
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}

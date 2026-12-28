/* test_zstd.c - the ZSTD and ZSTDDICT plugins, version 1: zstd files made here with the plugins' own zstd 1.4.5 and 1.3.7
 * (zsengine.h: streaming at levels 19, 3 and 1, with a checksum, without a content size; one pass in memory past the
 * window) and with the system's libzstd (a newer encoder: kept as a model or raw); several frames with skippable frames
 * and junk between and after; an empty frame; frames with a dictionary trained here (ZSTDDICT, the dictionary a side
 * input), a raw-content dictionary, a frame that needs a dictionary given to ZSTD (refused), the wrong dictionary
 * (refused). Every decoded file is made again bit for bit from content + record, at any offset; damaged files and records
 * are refused or read without a crash.
 *
 * Extra arguments are real zstd files to round-trip too (read only), each `-d DICT` before them naming the dictionary the
 * files after it use (ZSTDDICT); their frames, how many were made again, the record size and speeds are printed.
 */
#include "psimple.h"
#include "zsengine.h"
#include "zsmodel.h"

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <zdict.h>
#include <time.h>
#include <zlib.h>

static const vg_plugin *P, *PD, *P2, *PD2, *P3, *PD3;   /* versions 1, 2 and 3 */

/* ---- making frames ------------------------------------------------------------------------------------------------ */

/* a frame by the plugins' engine: ver 145 or 137, streamed in pieces of `piece` bytes (pledged: the size known) */
static void eng_frame(ptest_buf *b, int ver, int level, int mode, int checksum, int pledged, const unsigned char *d, size_t n,
                      const void *dict, size_t ndict, int dict_id)
{
    vgzs_cfg c = { level, mode, checksum, dict_id, pledged, n };
    void *e = ver == 145 ? zs145_enc_open(&c, dict, ndict) : zs137_enc_open(&c, dict, ndict);
    CHECK(e != NULL);
    if (!e) return;
    unsigned char out[50000];
    size_t pos = 0;
    for (;;) {
        size_t k = n - pos < 70000 ? n - pos : 70000, off = 0;
        int end = pos + k == n, r;
        do {
            size_t used, made;
            r = ver == 145 ? zs145_enc_step(e, d + pos + off, k - off, &used, out, sizeof out, &made, end)
                           : zs137_enc_step(e, d + pos + off, k - off, &used, out, sizeof out, &made, end);
            off += used;
            b_put(b, out, made);
            CHECK(r >= 0);
            if (r < 0) break;
            if (!end && off == k && made < sizeof out) break;
        } while (r == 0);
        pos += k;
        if (end || r != 0) break;
    }
    if (ver == 145) zs145_enc_close(e); else zs137_enc_close(e);
}

static void once_frame(ptest_buf *b, int ver, int level, const unsigned char *d, size_t n, const void *dict, size_t ndict)
{
    vgzs_cfg c = { level, VGZS_LOAD, 0, ndict != 0, 1, n };
    size_t cap = ZSTD_compressBound(n) + 64;
    unsigned char *o = malloc(cap);
    size_t m = ver == 145 ? zs145_enc_once(&c, dict, ndict, d, n, o, cap) : zs137_enc_once(&c, dict, ndict, d, n, o, cap);
    CHECK(m > 0);
    b_put(b, o, m);
    free(o);
}

/* a frame by the system's libzstd (1.5.7 here: made again by the plugins' own 1.5.7); odd: with hash and chain tables of
 * a size no level gives (an encoder no vendored libzstd is: a model unit) */
static void sys_frame_x(ptest_buf *b, int level, const unsigned char *d, size_t n, const void *dict, size_t ndict, int odd)
{
    ZSTD_CCtx *z = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(z, ZSTD_c_compressionLevel, level);
    if (odd) { ZSTD_CCtx_setParameter(z, ZSTD_c_hashLog, 15); ZSTD_CCtx_setParameter(z, ZSTD_c_chainLog, 15); }
    if (ndict) ZSTD_CCtx_loadDictionary(z, dict, ndict);
    size_t cap = ZSTD_compressBound(n);
    unsigned char *o = malloc(cap);
    size_t m = ZSTD_compress2(z, o, cap, d, n);
    CHECK(!ZSTD_isError(m));
    if (!ZSTD_isError(m)) b_put(b, o, m);
    free(o);
    ZSTD_freeCCtx(z);
}
static void sys_frame(ptest_buf *b, int level, const unsigned char *d, size_t n, const void *dict, size_t ndict) { sys_frame_x(b, level, d, n, dict, ndict, 0); }
static void odd_frame(ptest_buf *b, int level, const unsigned char *d, size_t n, const void *dict, size_t ndict) { sys_frame_x(b, level, d, n, dict, ndict, 1); }

static unsigned char *mixed(size_t n)
{
    unsigned char *d = malloc(n), *t = ps_bytes(n, 0);
    for (size_t i = 0; i < n;) {
        size_t k = 1 + (size_t)(ps_rnd() % 5000);
        if (k > n - i) k = n - i;
        int kind = (int)(ps_rnd() % 4);
        if (kind == 0) memcpy(d + i, t + i, k);
        else if (kind == 1) for (size_t j = 0; j < k; ++j) d[i + j] = (unsigned char)ps_rnd();
        else if (kind == 2) memset(d + i, (int)(ps_rnd() & 255), k);
        else for (size_t j = 0; j < k; ++j) d[i + j] = (unsigned char)("ABCDEFGH"[ps_rnd() % 8]);   /* skewed literals */
        i += k;
    }
    free(t);
    return d;
}

/* records like "key=value;" over a small vocabulary: what a dictionary helps with */
static unsigned char *records(size_t n, uint64_t seed)
{
    static const char *K[] = { "Actor", "Position", "Rotation", "Scale", "Hash", "Name", "Links", "Phive", "Dynamic", "Static" };
    unsigned char *d = malloc(n);
    uint64_t s = seed;
    size_t i = 0;
    while (i < n) {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        char t[64];
        int k = snprintf(t, sizeof t, "%s=%u;", K[(s >> 33) % 10], (unsigned)((s >> 40) % 1000));
        for (int j = 0; j < k && i < n; ++j) d[i++] = (unsigned char)t[j];
    }
    return d;
}

/* ---- the record ---------------------------------------------------------------------------------------------------- */

typedef struct rstat { uint64_t units, made, model, raw, v145, v137, v157, once, v152, layout; } rstat;
static int rv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) { if (*i >= n) return -1; unsigned c = p[(*i)++]; *v |= (uint64_t)(c & 127) << s; if (!(c & 128)) return 0; }
    return -1;
}
static int record_stats(const ptest_buf *r, rstat *st)
{
    memset(st, 0, sizeof *st);
    if (r->n < 40 || (memcmp(r->p + r->n - 40, "VGZSREC1", 8) != 0 && memcmp(r->p + r->n - 40, "VGZSREC2", 8) != 0)) return -1;
    st->layout = r->p[r->n - 33] == '2' ? 2 : 1;
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    uint64_t hd, v;
    if (rv(x, n, &i, &hd)) return -1;
    if (hd) for (int k = 0; k < 3; ++k) if (rv(x, n, &i, &v)) return -1;
    if (rv(x, n, &i, &st->units)) return -1;
    for (uint64_t u = 0; u < st->units; ++u) {
        uint64_t gap, len, usize, kind, ver, flags, lv;
        if (rv(x, n, &i, &gap) || rv(x, n, &i, &len) || rv(x, n, &i, &usize) || rv(x, n, &i, &kind)) return -1;
        if (kind == 0) { ++st->raw; continue; }
        if (kind == 2) { ++st->model; if (rv(x, n, &i, &flags) || rv(x, n, &i, &v) || rv(x, n, &i, &v)) return -1; continue; }
        ++st->made;
        if (rv(x, n, &i, &ver) || rv(x, n, &i, &flags) || rv(x, n, &i, &lv)) return -1;
        if (ver == 0) ++st->v145; else if (ver == 1) ++st->v137; else if (ver == 3) { ++st->v152; if (lv != 18) return -1; } else ++st->v157;
        if (flags & 1) ++st->once;
        for (uint64_t k = 0; k < (len + (1u << 20) - 1) >> 20; ++k) if (rv(x, n, &i, &v)) return -1;
    }
    return 0;
}

static int content_is(const ptest_buf *c, const unsigned char *d, size_t n) { return c->n == n && (n == 0 || memcmp(c->p, d, n) == 0); }

/* ---- the round trip with or without the side --------------------------------------------------------------------- */

static int z_decode(const vg_plugin *Q, const unsigned char *a, size_t n, const unsigned char *dict, size_t ndict, ptest_buf *c, ptest_buf *r, char *err)
{
    ptest_mem m, dm;
    vg_reader cr = ptest_reader(&m, a, n), side = ptest_reader(&dm, dict, ndict);
    memset(c, 0, sizeof *c);
    memset(r, 0, sizeof *r);
    vg_writer cw = ptest_writer(c), rw = ptest_writer(r);
    return Q->nsides ? Q->decode_sides(&cr, &side, &cw, &rw, err, 256) : Q->decode(&cr, &cw, &rw, err, 256);
}

static void *z_open(const vg_plugin *Q, const ptest_buf *c, const ptest_buf *r, const unsigned char *dict, size_t ndict,
                    ptest_mem *cm, ptest_mem *rm, ptest_mem *dm, vg_reader rs[3], char *err)
{
    rs[0] = ptest_reader(cm, c->p, c->n);
    rs[1] = ptest_reader(rm, r->p, r->n);
    rs[2] = ptest_reader(dm, dict, ndict);
    return Q->nsides ? Q->encoder_open_sides(&rs[0], &rs[1], &rs[2], err, 256) : Q->encoder_open(&rs[0], &rs[1], err, 256);
}

static int z_round_trip(const vg_plugin *Q, const char *label, const unsigned char *a, size_t n, const unsigned char *dict, size_t ndict,
                        ptest_buf *c, ptest_buf *r, int nrandom)
{
    char err[256] = "";
    int ok = z_decode(Q, a, n, dict, ndict, c, r, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", label, err); return 0; }
    ptest_mem cm, rm, dm;
    vg_reader rs[3];
    void *e = z_open(Q, c, r, dict, ndict, &cm, &rm, &dm, rs, err);
    CHECK(e != NULL);
    if (!e) { fprintf(stderr, "  %s: encoder_open: %s\n", label, err); return 0; }
    CHECK((Q->nsides ? Q->encoded_size_sides(&rs[0], &rs[1], &rs[2], err, sizeof err) : Q->encoded_size(&rs[0], &rs[1], err, sizeof err)) == n);
    unsigned char *out = malloc(n ? n : 1);
    int whole = Q->encode(e, 0, out, n, err, sizeof err) == VG_OK && memcmp(out, a, n) == 0;
    CHECK(whole);
    if (!whole) fprintf(stderr, "  %s: the whole file is not made again: %s\n", label, err);
    memset(out, 0, n);
    int seq = 1;
    for (size_t at = 0; at < n && seq;) {
        size_t k = 1 + (size_t)(ps_rnd() % 9000);
        if (k > n - at) k = n - at;
        seq = Q->encode(e, at, out + at, k, err, sizeof err) == VG_OK;
        at += k;
    }
    CHECK(seq && memcmp(out, a, n) == 0);
    int rnd_ok = 1;
    unsigned char *piece = malloc(200000);
    for (int i = 0; i < nrandom && rnd_ok && n; ++i) {
        uint64_t at = ps_rnd() % n;
        size_t k = (size_t)(ps_rnd() % (i % 4 == 0 ? 200000 : 300)) + 1;
        if (k > n - at) k = (size_t)(n - at);
        rnd_ok = Q->encode(e, at, piece, k, err, sizeof err) == VG_OK && memcmp(piece, a + at, k) == 0;
    }
    CHECK(rnd_ok);
    CHECK(n == 0 || Q->encode(e, n - 1, piece, 2, err, sizeof err) != VG_OK);
    free(piece);
    free(out);
    Q->encoder_close(e);
    return whole && seq && rnd_ok;
}

/* damaged records: refused at open or at encode, or (when the damage missed what matters) the same bytes; never a crash */
static void hostile_record(const vg_plugin *Q, const ptest_buf *c, const ptest_buf *r, const unsigned char *a, size_t n,
                           const unsigned char *dict, size_t ndict, int rounds)
{
    unsigned char *o = malloc(n ? n : 1);
    int wrong = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf x = { 0 };
        b_put(&x, r->p, r->n);
        size_t at = (k % 3) ? r->n - 1 - (size_t)(ps_rnd() % (r->n < 120 ? r->n : 120)) : (size_t)(ps_rnd() % r->n);
        x.p[at] ^= (unsigned char)(1u << (ps_rnd() % 8));
        if (k % 9 == 4) x.n = (size_t)(ps_rnd() % r->n);
        ptest_mem cm, rm, dm;
        vg_reader rs[3];
        char err[256];
        void *e = z_open(Q, c, &x, dict, ndict, &cm, &rm, &dm, rs, err);
        if (e) {
            if (Q->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) != 0) ++wrong;
            Q->encoder_close(e);
        }
        free(x.p);
    }
    CHECK(wrong == 0);
    if (wrong) fprintf(stderr, "  %d damaged records gave other bytes without refusing\n", wrong);
    free(o);
}


/* ---- version 2 against version 1 ------------------------------------------------------------------------------------ */

/* a record's units as its index lists them: kind, libzstd, flags, level (zigzag) */
typedef struct ulist { uint64_t n; unsigned kind[64], ver[64], flags[64], lv[64]; int layout; } ulist;
static int units_of(const ptest_buf *r, ulist *u)
{
    memset(u, 0, sizeof *u);
    if (r->n < 40 || memcmp(r->p + r->n - 40, "VGZSREC", 7) != 0 || r->p[r->n - 33] < '1' || r->p[r->n - 33] > '3') return -1;
    u->layout = r->p[r->n - 33] - '0';   /* (layout 3: ver is the release, 10507 and so on) */
    const unsigned char *t = r->p + r->n - 40;
    uint64_t ia = 0, in = 0, hd, v, nu;
    for (int k = 0; k < 8; ++k) { ia |= (uint64_t)t[24 + k] << (8 * k); in |= (uint64_t)t[32 + k] << (8 * k); }
    const unsigned char *x = r->p + ia;
    size_t i = 0, n = (size_t)in;
    if (rv(x, n, &i, &hd)) return -1;
    if (hd) for (int k = 0; k < 3; ++k) if (rv(x, n, &i, &v)) return -1;
    if (rv(x, n, &i, &nu) || nu > 64) return -1;
    u->n = nu;
    for (uint64_t k = 0; k < nu; ++k) {
        uint64_t gap, len, usize, kind, ver = 0, flags = 0, lv = 0;
        if (rv(x, n, &i, &gap) || rv(x, n, &i, &len) || rv(x, n, &i, &usize) || rv(x, n, &i, &kind)) return -1;
        if (kind == 1) {
            if (rv(x, n, &i, &ver) || rv(x, n, &i, &flags) || rv(x, n, &i, &lv)) return -1;
            for (uint64_t s = 0; s < (len + (1u << 20) - 1) >> 20; ++s) if (rv(x, n, &i, &v)) return -1;
        } else if (kind == 2) { if (rv(x, n, &i, &flags) || rv(x, n, &i, &v) || rv(x, n, &i, &v)) return -1; }
        u->kind[k] = (unsigned)kind; u->ver[k] = (unsigned)ver; u->flags[k] = (unsigned)flags; u->lv[k] = (unsigned)lv;
    }
    return 0;
}

/* ---- version 3 against version 2 ------------------------------------------------------------------------------------ */

static const unsigned REL_OF_V2[4] = { 10405, 10307, 10507, 10502 };   /* layout 2's libzstd numbers as layout 3 names them */

/* Version 3 on a file version 2 (Q2) decodes: when version 2 makes it, version 3 makes it again exactly by the same paths
 * unit for unit (the release layout 2's number names; 1.5.7's and 1.5.2's paths without ONCE are CALL in layout 3), its
 * record of layout 3 and keeping nothing; when version 2 refuses it, version 3 refuses it as a plugin gap or makes it
 * exactly by a path of its own. 1: version 3 made it. */
static int v3_same(const vg_plugin *Q2, const char *label, const unsigned char *a, size_t n, const unsigned char *dict, size_t nd)
{
    const vg_plugin *Q3 = Q2 == PD2 ? PD3 : P3;
    ptest_buf c2, r2, c3, r3;
    char err[256] = "", l3[200];
    snprintf(l3, sizeof l3, "%s (version 3)", label);
    int ok2 = z_decode(Q2, a, n, dict, nd, &c2, &r2, err) == VG_OK, made3 = 0;
    ulist u2, u3;
    if (ok2) {
        made3 = z_round_trip(Q3, l3, a, n, dict, nd, &c3, &r3, 10);
        CHECK(made3 && content_is(&c3, c2.p, c2.n));
        int same = made3 && units_of(&r2, &u2) == 0 && units_of(&r3, &u3) == 0 && u3.layout == 3 && u3.n == u2.n;
        for (uint64_t k = 0; same && k < u2.n; ++k) {
            unsigned f2 = u2.flags[k] | (u2.ver[k] >= 2 && !(u2.flags[k] & 1) ? 32u : 0u);
            same = u3.kind[k] == 1 && u2.ver[k] < 4 && u3.ver[k] == REL_OF_V2[u2.ver[k]] && u3.flags[k] == f2 && u3.lv[k] == u2.lv[k];
        }
        CHECK(same);
        if (!same) fprintf(stderr, "  %s: version 3 made it by other paths than version 2\n", label);
        if (made3) {
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r3.p, r3.n);
            CHECK(Q3->record_kept && Q3->record_kept(&rr) == 0);
            free(c3.p); free(r3.p);
        }
    } else {
        int rc = z_decode(Q3, a, n, dict, nd, &c3, &r3, err);
        if (rc == VG_OK) {
            free(c3.p); free(r3.p);
            made3 = z_round_trip(Q3, l3, a, n, dict, nd, &c3, &r3, 10);
            CHECK(made3 && units_of(&r3, &u3) == 0 && u3.layout == 3);
            free(c3.p); free(r3.p);
        } else {
            CHECK(strstr(err, "plugin gap") != NULL);
            free(c3.p); free(r3.p);
        }
    }
    free(c2.p); free(r2.p);
    return made3;
}

/* Version 2 (Q2) on a file version 1 (Q1) decodes: when version 1 makes every frame by an exact path, version 2 makes
 * the file again exactly, unit for unit by the same path (encoder, mode, flags, level), its record of layout 2; when
 * version 1 needs a model or a kept frame for any, version 2 refuses the file, naming a plugin gap. 1: accepted. */
static int v2_same(const vg_plugin *Q1, const char *label, const unsigned char *a, size_t n, const unsigned char *dict, size_t nd)
{
    const vg_plugin *Q2 = Q1 == PD ? PD2 : P2;
    ptest_buf c1, r1, c2, r2;
    char err[256] = "";
    int ok1 = z_decode(Q1, a, n, dict, nd, &c1, &r1, err) == VG_OK;
    CHECK(ok1);
    ulist u1, u2;
    int made = ok1 && units_of(&r1, &u1) == 0 && u1.layout == 1, accepted = 0;
    for (uint64_t k = 0; made && k < u1.n; ++k) if (u1.kind[k] != 1) made = 0;
    if (made) {
        char l2[200];
        snprintf(l2, sizeof l2, "%s (version 2)", label);
        accepted = z_round_trip(Q2, l2, a, n, dict, nd, &c2, &r2, 10);
        CHECK(accepted && content_is(&c2, c1.p, c1.n));
        int same = accepted && units_of(&r2, &u2) == 0 && u2.layout == 2 && u2.n == u1.n;
        for (uint64_t k = 0; same && k < u1.n; ++k)
            same = u2.kind[k] == 1 && u2.ver[k] == u1.ver[k] && u2.flags[k] == u1.flags[k] && u2.lv[k] == u1.lv[k];
        CHECK(same);
        if (!same) fprintf(stderr, "  %s: version 2 made it by other paths\n", label);
        if (accepted) { free(c2.p); free(r2.p); }
    } else {
        int rc = z_decode(Q2, a, n, dict, nd, &c2, &r2, err);
        CHECK(rc == VG_ERR && strstr(err, "plugin gap"));
        if (rc != VG_ERR) fprintf(stderr, "  %s: version 2 did not refuse a file version 1 keeps a model or frame of\n", label);
        free(c2.p); free(r2.p);
    }
    free(c1.p); free(r1.p);
    v3_same(Q1 == PD ? PD2 : P2, label, a, n, dict, nd);
    return accepted;
}

/* ---- the cases ------------------------------------------------------------------------------------------------------ */

static void case_made(void)
{
    size_t n = 700000;
    unsigned char *d = mixed(n);
    struct { int ver, level, mode, ck, pledged; const char *label; unsigned v145, v137; } T[] = {
        { 145, 19, VGZS_ATTACH, 0, 1, "1.4.5 level 19", 1, 0 },
        { 145, 19, VGZS_ATTACH, 1, 1, "1.4.5 level 19, checksum", 1, 0 },
        { 145, 19, VGZS_ATTACH, 0, 0, "1.4.5 level 19, no content size", 1, 0 },
        { 137, 19, VGZS_LOAD, 0, 1, "1.3.7 level 19", 0, 1 },
        { 145, 19, VGZS_LOAD, 1, 1, "1.4.5 level 19 loaded, checksum", 1, 0 },
    };
    for (size_t k = 0; k < sizeof T / sizeof T[0]; ++k) {
        ptest_buf b = { 0 }, c, r;
        eng_frame(&b, T[k].ver, T[k].level, T[k].mode, T[k].ck, T[k].pledged, d, n, NULL, 0, 0);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        CHECK(z_round_trip(P, T[k].label, b.p, b.n, NULL, 0, &c, &r, 40));
        CHECK(v2_same(P, T[k].label, b.p, b.n, NULL, 0) == 1);
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.units == 1 && st.made == 1 && st.v145 == T[k].v145 && st.v137 == T[k].v137);
        CHECK(r.n < 120);
        if (k == 0) {
            listing l;
            char err[256];
            CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, d, n));
            ps_free_listing(&l);
            hostile_record(P, &c, &r, b.p, b.n, NULL, 0, 150);
            /* the segment CRC (the varint before the final gap's 0 and the trailer) changed: refused, though the bytes
             * libzstd makes are the frame's */
            ptest_buf x = { 0 };
            b_put(&x, r.p, r.n);
            CHECK(x.p[x.n - 41] == 0 && (x.p[x.n - 43] & 0x80));
            x.p[x.n - 43] ^= 0x01;
            ptest_mem cm, rm, dm;
            vg_reader rs[3];
            char e2[256] = "";
            void *e = z_open(P, &c, &x, NULL, 0, &cm, &rm, &dm, rs, e2);
            unsigned char *o = malloc(b.n);
            CHECK(e && P->encode(e, 0, o, b.n, e2, sizeof e2) == VG_ERR && strstr(e2, "not made again"));
            if (e) P->encoder_close(e);
            free(o); free(x.p);
        }
        free(c.p); free(r.p); free(b.p);
    }
    free(d);
}

static void case_once_in_memory(void)
{
    /* 9 MB at level 19, loaded afresh: its window (8 MiB) is shorter than its content (as Tears of the Kingdom's Mals
     * archives): made in memory, in one pass */
    size_t n = 9000000, period = 8000000;   /* repeats from just inside the window: the streaming buffer loses some */
    unsigned char *d = mixed(n);
    for (size_t i = period; i < n; ++i) d[i] = (i % 1000 == 7) ? (unsigned char)ps_rnd() : d[i - period];
    ptest_buf b = { 0 }, c, r, s = { 0 };
    once_frame(&b, 145, 19, d, n, NULL, 0);
    eng_frame(&s, 145, 19, VGZS_LOAD, 0, 1, d, n, NULL, 0, 0);
    CHECK(s.n != b.n || memcmp(s.p, b.p, b.n) != 0);   /* (the streaming encoder makes other bytes there) */
    CHECK(z_round_trip(P, "one pass", b.p, b.n, NULL, 0, &c, &r, 30));
    CHECK(v2_same(P, "one pass", b.p, b.n, NULL, 0) == 1);
    CHECK(content_is(&c, d, n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.once == 1);
    free(c.p); free(r.p); free(b.p); free(s.p); free(d);
}

static void case_frames(void)
{
    size_t n = 400000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, want = { 0 }, c, r;
    eng_frame(&b, 145, 19, VGZS_ATTACH, 0, 1, d, 150000, NULL, 0, 0); b_put(&want, d, 150000);
    odd_frame(&b, 5, d + 3, 70000, NULL, 0); b_put(&want, d + 3, 70000);   /* odd settings: a model */
    b_u32(&b, 0x184D2A53); b_u32(&b, 11); b_put(&b, "hello there", 11);   /* a skippable frame */
    eng_frame(&b, 145, 19, VGZS_ATTACH, 1, 1, d, 0, NULL, 0, 0);           /* an empty frame */
    eng_frame(&b, 137, 19, VGZS_LOAD, 0, 1, d + 150000, 250000, NULL, 0, 0); b_put(&want, d + 150000, 250000);
    sys_frame(&b, 19, d, 200000, NULL, 0); b_put(&want, d, 200000);       /* another libzstd */
    b_put(&b, "junk after the last frame", 25);
    CHECK(z_round_trip(P, "frames", b.p, b.n, NULL, 0, &c, &r, 80));
    CHECK(v2_same(P, "frames", b.p, b.n, NULL, 0) == 0);   /* (version 1 keeps a model here) */
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.units == 5 && st.made >= 3 && st.model >= 1 && st.made + st.model + st.raw == 5);
    fprintf(stderr, "  frames: %llu made, %llu model, %llu raw; record %zu of %zu\n", (unsigned long long)st.made,
            (unsigned long long)st.model, (unsigned long long)st.raw, r.n, b.n);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, b.n, 30);
    free(want.p); free(b.p); free(d);
}

/* content whose blocks zstd sends raw (random), RLE (one byte over a whole block) and compressed */
static unsigned char *blocky(size_t *n)
{
    size_t a = 200000, z = 300000, t = 400000;
    unsigned char *d = malloc(a + z + t), *x = ps_bytes(a, 1), *y = mixed(t);
    memcpy(d, x, a);
    memset(d + a, 0x41, z);
    memcpy(d + a + z, y, t);
    free(x); free(y);
    *n = a + z + t;
    return d;
}

static void case_other_encoder(void)
{
    /* the system's libzstd with tables of sizes no level gives: no vendored libzstd makes it, a model unit */
    size_t n;
    unsigned char *d = blocky(&n);
    const int levels[3] = { 19, 3, 1 };
    for (int k = 0; k < 3; ++k) {
        ptest_buf b = { 0 }, c, r;
        odd_frame(&b, levels[k], d, n, NULL, 0);
        char label[64];
        snprintf(label, sizeof label, "system libzstd level %d, odd tables", levels[k]);
        CHECK(z_round_trip(P, label, b.p, b.n, NULL, 0, &c, &r, 30));
        CHECK(v2_same(P, label, b.p, b.n, NULL, 0) == 0);   /* (version 1 keeps a model here) */
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.units == 1 && st.model == 1);
        fprintf(stderr, "  system libzstd %s level %d, odd tables: %s, record %zu of %zu (%.1f%%)\n", ZSTD_versionString(), levels[k],
                st.made ? "made" : st.model ? "model" : "raw", r.n, b.n, 100.0 * (double)r.n / (double)b.n);
        CHECK(r.n < b.n / 5);
        if (k == 0) hostile_record(P, &c, &r, b.p, b.n, NULL, 0, 150);
        {
            /* each of the model body's first bytes (its version, strategy, sizes and the frame header it keeps) changed:
             * refused, never other bytes (the unit's CRC) */
            unsigned char *o = malloc(b.n);
            int wrong = 0;
            for (size_t at = 0; at < 24; ++at)
                for (unsigned mask = 1; mask < 4; mask <<= 1) {
                    ptest_buf x = { 0 };
                    b_put(&x, r.p, r.n);
                    x.p[at] ^= (unsigned char)mask;
                    ptest_mem cm, rm, dm;
                    vg_reader rs[3];
                    char err[256];
                    void *e = z_open(P, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err);
                    if (e && P->encode(e, 0, o, b.n, err, sizeof err) == VG_OK && memcmp(o, b.p, b.n) != 0) wrong++;
                    if (e) P->encoder_close(e);
                    free(x.p);
                }
            CHECK(wrong == 0);
            free(o);
        }
        free(c.p); free(r.p); free(b.p);
    }
    /* with a checksum */
    {
        ptest_buf b = { 0 }, c, r;
        ZSTD_CCtx *z = ZSTD_createCCtx();
        ZSTD_CCtx_setParameter(z, ZSTD_c_compressionLevel, 7);
        ZSTD_CCtx_setParameter(z, ZSTD_c_checksumFlag, 1);
        ZSTD_CCtx_setParameter(z, ZSTD_c_hashLog, 15);
        size_t cap = ZSTD_compressBound(n);
        unsigned char *o = malloc(cap);
        size_t m = ZSTD_compress2(z, o, cap, d, n);
        b_put(&b, o, m);
        free(o);
        ZSTD_freeCCtx(z);
        CHECK(z_round_trip(P, "system libzstd, checksum", b.p, b.n, NULL, 0, &c, &r, 20));
        CHECK(v2_same(P, "system libzstd, checksum", b.p, b.n, NULL, 0) == 0);   /* (version 1 keeps a model here) */
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.model == 1);
        free(c.p); free(r.p); free(b.p);
    }
    /* the system's libzstd 1.5.7 at a level, as it is: made again by the plugins' own 1.5.7 (ZSTD_compress2, in memory) */
    /* zstd 1.5.7's ZSTD_compress2 at level 19 (as the TotK recomp's patches were made; 1.5 MB: its streaming calls fed in
     * pieces make other bytes than its one pass): made again by the encoder adapted from 1.5.7, in memory */
    {
        size_t nm = 1500000;
        unsigned char *dm = mixed(nm);
        ptest_buf b = { 0 }, c, r;
        vgzs_cfg cf = { 19, VGZS_ATTACH, 0, 0, 1, nm };
        {
            unsigned char *f = malloc(nm + 65536);
            size_t fn = zs157_enc_once(&cf, NULL, 0, dm, nm, f, nm + 65536);
            CHECK(fn > 0);
            b_put(&b, f, fn);
            free(f);
        }
        void *e = zs157_enc_open(&cf, NULL, 0);
        unsigned char *o = malloc(nm + 4096);
        size_t pos = 0, no = 0;
        int rr = 0;
        while (e && rr == 0 && pos < nm) { size_t k = nm - pos < 300000 ? nm - pos : 300000, u, m; rr = zs157_enc_step(e, dm + pos, k, &u, o + no, nm + 4096 - no, &m, 0); pos += u; no += m; }
        while (e && rr == 0) { size_t u, m; rr = zs157_enc_step(e, NULL, 0, &u, o + no, nm + 4096 - no, &m, 1); no += m; }
        CHECK(rr == 1 && (no != b.n || memcmp(o, b.p, b.n) != 0));
        if (e) zs157_enc_close(e);
        free(o);
        CHECK(z_round_trip(P, "zstd 1.5.7 ZSTD_compress2, level 19", b.p, b.n, NULL, 0, &c, &r, 20));
        CHECK(v2_same(P, "zstd 1.5.7 ZSTD_compress2, level 19", b.p, b.n, NULL, 0) == 1);
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.v157 == 1 && r.n < 120);
        free(c.p); free(r.p); free(b.p); free(dm);
    }
    free(d);
}

/* the model alone: a body makes its frame, a damaged body is refused or makes other bytes (never a crash) */
static void case_model(void)
{
    size_t n = 300000;
    unsigned char *d = mixed(n);
    ptest_buf f = { 0 };
    sys_frame(&f, 12, d, n, NULL, 0);
    unsigned char *body = NULL;
    size_t nb = 0;
    zsm_stats st;
    char err[256] = "";
    CHECK(zsm_make(f.p, f.n, d, n, NULL, &body, &nb, &st, err, sizeof err) == 1);
    if (!body) { fprintf(stderr, "  model: %s\n", err); free(f.p); free(d); return; }
    fprintf(stderr, "  model of a level 12 frame: %zu of %zu (%.1f%%), %llu blocks, %llu sequences (%llu predicted whole)\n", nb, f.n,
            100.0 * (double)nb / (double)f.n, (unsigned long long)st.blocks, (unsigned long long)st.sequences, (unsigned long long)st.seq_predicted);
    CHECK(st.compressed >= 1 && st.sequences > 1000 && st.seq_predicted > st.sequences / 4);
    uint64_t nf, nc;
    CHECK(zsm_check(body, nb, &nf, &nc) == 0 && nf == f.n && nc == n);
    unsigned char *o = malloc(f.n);
    CHECK(zsm_build(body, nb, d, n, NULL, o, f.n, err, sizeof err) == 0 && memcmp(o, f.p, f.n) == 0);
    /* other content: refused or other bytes */
    d[n / 2] ^= 1;
    CHECK(zsm_build(body, nb, d, n, NULL, o, f.n, err, sizeof err) != 0 || memcmp(o, f.p, f.n) != 0);
    d[n / 2] ^= 1;
    int same = 0;
    for (int k = 0; k < 60; ++k) {
        unsigned char *x = malloc(nb);
        memcpy(x, body, nb);
        size_t at = (size_t)(ps_rnd() % nb);
        x[at] ^= (unsigned char)(1u << (ps_rnd() % 8));
        if (zsm_build(x, k % 5 == 4 ? at : nb, d, n, NULL, o, f.n, err, sizeof err) == 0 && memcmp(o, f.p, f.n) == 0) same++;
        free(x);
    }
    CHECK(same < 10);   /* (a flip in the coder's last bytes can leave the frame as it was) */
    free(o); free(body); free(f.p); free(d);
}

static void case_dict(void)
{
    /* a dictionary trained here, ID 77 */
    size_t ns = 400, each = 2000;
    unsigned char *samples = malloc(ns * each);
    size_t *sizes = malloc(ns * sizeof *sizes);
    for (size_t i = 0; i < ns; ++i) {
        unsigned char *x = records(each, 1000 + i);
        memcpy(samples + i * each, x, each);
        sizes[i] = each;
        free(x);
    }
    unsigned char dict[16384];
    size_t nd = ZDICT_trainFromBuffer(dict, sizeof dict, samples, sizes, (unsigned)ns);
    CHECK(!ZDICT_isError(nd) && nd >= 8);
    if (!ZDICT_isError(nd)) { dict[4] = 77; dict[5] = dict[6] = dict[7] = 0; }   /* its ID: 77 */
    CHECK(ZDICT_getDictID(dict, nd) == 77);
    free(samples); free(sizes);
    if (ZDICT_isError(nd)) return;
    size_t n = 30000;
    unsigned char *d = records(n, 5);
    struct { int ver, mode; const char *label; } T[] = { { 145, VGZS_ATTACH, "dict 1.4.5 attached" }, { 145, VGZS_LOAD, "dict 1.4.5 loaded" } };
    for (int k = 0; k < 2; ++k) {
        ptest_buf b = { 0 }, c, r;
        if (T[k].mode == VGZS_LOAD) once_frame(&b, 145, 19, d, n, dict, nd);
        else eng_frame(&b, 145, 19, VGZS_ATTACH, 0, 1, d, n, dict, nd, 1);
        CHECK(ps_recognise(PD, b.p, b.n) == 1);
        CHECK(z_round_trip(PD, T[k].label, b.p, b.n, dict, nd, &c, &r, 40));
        CHECK(v2_same(PD, T[k].label, b.p, b.n, dict, nd) == 1);
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.v145 == 1);
        char err[256] = "";
        /* ZSTD (no side) refuses a frame that names a dictionary */
        ptest_buf c2, r2;
        CHECK(z_decode(P, b.p, b.n, NULL, 0, &c2, &r2, err) == VG_ERR && strstr(err, "ZSTDDICT"));
        free(c2.p); free(r2.p);
        /* another dictionary: refused at decode and at encoder open */
        unsigned char other[16384];
        memcpy(other, dict, nd);
        other[4] = 78;
        CHECK(z_decode(PD, b.p, b.n, other, nd, &c2, &r2, err) == VG_ERR);
        free(c2.p); free(r2.p);
        other[4] = 77;
        other[nd - 1] ^= 1;   /* the same ID, other bytes */
        ptest_mem cm, rm, dm;
        vg_reader rs[3];
        CHECK(z_open(PD, &c, &r, other, nd, &cm, &rm, &dm, rs, err) == NULL && strstr(err, "dictionary"));
        if (k == 0) hostile_record(PD, &c, &r, b.p, b.n, dict, nd, 100);
        free(c.p); free(r.p); free(b.p);
    }
    /* 1.5 MB loaded afresh in one pass: the streaming calls, the dictionary attached, make other bytes (as with Tears of the
     * Kingdom's Bootup pack): a ONCE unit of 1.4.5 */
    {
        size_t nb = 1500000;
        unsigned char *e = records(nb, 11);
        ptest_buf b = { 0 }, s2 = { 0 }, c, r;
        once_frame(&b, 145, 19, e, nb, dict, nd);
        eng_frame(&s2, 145, 19, VGZS_ATTACH, 0, 1, e, nb, dict, nd, 1);
        CHECK(s2.n != b.n || memcmp(s2.p, b.p, b.n) != 0);
        CHECK(z_round_trip(PD, "dict 1.4.5 loaded, large", b.p, b.n, dict, nd, &c, &r, 20));
        CHECK(v2_same(PD, "dict 1.4.5 loaded, large", b.p, b.n, dict, nd) == 1);
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1 && st.v145 == 1 && st.once == 1);
        free(c.p); free(r.p); free(b.p); free(s2.p); free(e);
    }
    /* a raw-content dictionary (no ID): the frame names none, decodes only with it */
    {
        ptest_buf b = { 0 }, c, r;
        const unsigned char *raw = d + 1000;
        unsigned char *e = records(n, 5);
        eng_frame(&b, 145, 19, VGZS_ATTACH, 0, 1, e, n, raw, 4000, 1);
        CHECK(z_round_trip(PD, "raw dictionary", b.p, b.n, raw, 4000, &c, &r, 20));
        CHECK(v2_same(PD, "raw dictionary", b.p, b.n, raw, 4000) == 1);
        CHECK(content_is(&c, e, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.made == 1);
        free(c.p); free(r.p); free(b.p); free(e);
    }
    /* a frame by the system's libzstd with the dictionary and odd tables: a model unit that reads the dictionary */
    {
        ptest_buf b = { 0 }, c, r;
        odd_frame(&b, 19, d, n, dict, nd);
        CHECK(z_round_trip(PD, "dict, system libzstd", b.p, b.n, dict, nd, &c, &r, 20));
        CHECK(v2_same(PD, "dict, system libzstd", b.p, b.n, dict, nd) == 0);   /* (version 1 keeps a model here) */
        CHECK(content_is(&c, d, n));
        rstat st;
        CHECK(record_stats(&r, &st) == 0 && st.model == 1);
        free(c.p); free(r.p); free(b.p);
    }
    free(d);
}

static void case_refused(void)
{
    size_t n = 200000;
    unsigned char *d = mixed(n);
    ptest_buf b = { 0 }, c, r;
    char err[256] = "";
    eng_frame(&b, 145, 19, VGZS_ATTACH, 1, 1, d, n, NULL, 0, 0);
    CHECK(z_decode(P, b.p, b.n - 30, NULL, 0, &c, &r, err) == VG_ERR);   /* cut short */
    free(c.p); free(r.p);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[4] |= 8;   /* the descriptor's reserved bit */
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n);
    x[b.n - 2] ^= 0x55;   /* the checksum */
    CHECK(z_decode(P, x, b.n, NULL, 0, &c, &r, err) == VG_ERR);
    free(c.p); free(r.p);
    CHECK(z_round_trip(P, "refused", b.p, b.n, NULL, 0, &c, &r, 5));
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n - 1), rr = ptest_reader(&rm, r.p, r.n);
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "content"));
    /* content that is not the frame's: the encoder refuses the bytes, never gives others */
    cr = ptest_reader(&cm, c.p, c.n);
    c.p[c.n / 2] ^= 1;
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(b.n);
    CHECK(e && P->encode(e, 0, o, b.n, err, sizeof err) == VG_ERR && strstr(err, "not made again"));
    if (e) P->encoder_close(e);
    free(o);
    free(c.p); free(r.p);
    ps_hostile_container(P, b.p, b.n, 200, 40);
    free(x); free(b.p); free(d);
}

/* ---- real files ----------------------------------------------------------------------------------------------------- */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static uint64_t tot_n, tot_rec, tot_files, tot_exact, tot_units, tot_made, tot_model, tot_raw;
static double tot_dt, tot_et;

static int real_v2 = 0;   /* -2: version 2 (ZSTD 2, ZSTDDICT 2) */
static void real_zstd(const char *path, const unsigned char *dict, size_t ndict, int quiet)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    /* the plugin: ZSTDDICT when a frame names a dictionary (and one was given) */
    const vg_plugin *Q = real_v2 ? P2 : P;
    if (ndict && n > 5 && (a[4] & 3)) Q = real_v2 ? PD2 : PD;
    ptest_buf c, r;
    char err[512] = "";
    double t0 = now();
    int ok = z_decode(Q, a, n, dict, ndict, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free(a); free(c.p); free(r.p); return; }
    ptest_mem cm, rm, dm;
    vg_reader rs[3];
    void *e = z_open(Q, &c, &r, dict, ndict, &cm, &rm, &dm, rs, err);
    unsigned char *o = malloc(n ? n : 1);
    int same = e && Q->encode(e, 0, o, n, err, sizeof err) == VG_OK && memcmp(o, a, n) == 0;
    double t2 = now();
    CHECK(same);
    if (!same) fprintf(stderr, "  %s: %s\n", path, err);
    if (e) Q->encoder_close(e);
    rstat st;
    record_stats(&r, &st);
    tot_files++; tot_exact += same; tot_n += n; tot_rec += r.n; tot_units += st.units; tot_made += st.made; tot_model += st.model; tot_raw += st.raw;
    tot_dt += t1 - t0; tot_et += t2 - t1;
    if (!quiet || !st.made || !same)
        fprintf(stderr, "  %s: %s %s, %zu bytes, %llu frames (%llu made: %llu by 1.4.5, %llu by 1.3.7, %llu by 1.5.7, %llu one pass; %llu model, %llu raw); "
                "content %zu, record %zu (%.3f%%); decode %.2f MB/s, rebuild %.2f MB/s (content)\n",
                path, Q->name, same ? "BIT-EXACT" : "DIFFERS", n, (unsigned long long)st.units, (unsigned long long)st.made,
                (unsigned long long)st.v145, (unsigned long long)st.v137, (unsigned long long)st.v157, (unsigned long long)st.once, (unsigned long long)st.model,
                (unsigned long long)st.raw, c.n, r.n, 100.0 * (double)r.n / (double)n, c.n / 1e6 / (t1 - t0), c.n / 1e6 / (t2 - t1));
    free(o); free(c.p); free(r.p); free(a);
}

/* ---- ZSTD 2: zstd 1.5.2's level 9 (World of Goo 2's .image frames) --------------------------------------------- */

/* an RGBA texture's rows, of sorts: transparent patches, pixels as one near them three rows up, gradients with a little
 * noise (what lazy2 and the row match finder have choices over) */
static unsigned char *texels(size_t n, uint64_t seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = seed;
    for (size_t i = 0; i < n; ++i) {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        size_t x = (i / 4) % 512, y = i / 2048, c = i % 4;
        unsigned v;
        if (((y / 7) + (x / 64)) % 5 == 0) v = 0;
        else if (y >= 3 && (s >> 58) < 40) v = d[i - 3 * 2048 + 4 * ((s >> 40) % 3)];
        else v = (unsigned)(x * (c + 1) / 4 + y * (3 - c % 3) / 2 + ((s >> 62) & 1));
        d[i] = (unsigned char)v;
    }
    return d;
}

/* zs152's level 9 in one call (ZSTD_compress2: attached, the size known) */
static size_t goo_frame(ptest_buf *b, const unsigned char *d, size_t n)
{
    vgzs_cfg c = { 9, VGZS_ATTACH, 0, 0, 1, n };
    size_t cap = ZSTD_compressBound(n) + 64;
    unsigned char *o = malloc(cap);
    size_t m = zs152_enc_once(&c, NULL, 0, d, n, o, cap);
    if (m) b_put(b, o, m);
    free(o);
    return m;
}

static void case_goo(void)
{
    const vg_plugin *P2 = vg_plugin_find("ZSTD", 2);
    CHECK(P2 != NULL && P2->decode && P2->encoder_open && P2->nsides == 0);
    if (!P2) return;
    /* known answers: the frames zstd 1.5.2's own libzstd makes of these at level 9 (ZSTD_compress2), its size and CRC-32:
     * the hash chain (a window of 2^14), the row match finder (single segment), a window of 4 MiB over 5 MB (not single
     * segment), and a content of two whole blocks. The system's libzstd 1.6.0 makes other bytes of the last three. */
    static const struct { size_t n; uint64_t seed; size_t frame; uint32_t crc; unsigned fhd; } K[] = {
        { 12000, 1, 8454, 0xbc656a60u, 0x60 },
        { 100000, 2, 71735, 0x95398eccu, 0xa0 },
        { 300000, 3, 215032, 0x00f4c99eu, 0xa0 },
        { 5000000, 4, 3584763, 0x4fd09163u, 0x80 },
        { 262144, 5, 187856, 0x3a6e3d54u, 0xa0 },   /* two blocks exactly: the last one is the end, never an empty one after */
    };
    ptest_buf all = { 0 }, want = { 0 };
    for (size_t k = 0; k < sizeof K / sizeof K[0]; ++k) {
        unsigned char *d = texels(K[k].n, K[k].seed);
        ptest_buf b = { 0 };
        size_t m = goo_frame(&b, d, K[k].n);
        CHECK(m == K[k].frame && (uint32_t)crc32(0, b.p, (uInt)m) == K[k].crc && b.p[4] == K[k].fhd);
        if (m != K[k].frame) fprintf(stderr, "  1.5.2 level 9 of %zu bytes: %zu bytes, CRC %08x\n", K[k].n, m, (unsigned)crc32(0, b.p, (uInt)m));
        b_put(&all, b.p, b.n);
        b_put(&want, d, K[k].n);
        free(b.p);
        free(d);
    }
    /* the five frames as one file: ZSTD 2 makes each again with 1.5.2's level 9 (streamed; the 5 MB one in memory) */
    ptest_buf c, r;
    CHECK(z_round_trip(P2, "1.5.2 level 9", all.p, all.n, NULL, 0, &c, &r, 30));
    CHECK(content_is(&c, want.p, want.n));
    rstat st;
    CHECK(record_stats(&r, &st) == 0 && st.layout == 2 && st.units == 5 && st.made == 5 && st.v152 == 5 && st.once == 0);
    CHECK(r.n < 160);   /* the index alone: five units, the 5 MB frame's four segment CRCs, the trailer */
    if (r.n >= 160) fprintf(stderr, "  ZSTD 2's record: %zu bytes\n", r.n);
    {
        listing l;
        char err[256];
        CHECK(ps_list(P2, all.p, all.n, &l, err) == VG_OK && l.n == 1 && ps_member_is(&l, "data", c.p, want.p, want.n));
        ps_free_listing(&l);
    }
    /* ZSTD 1 has no level 9: its record is of layout 1, and none of its units is 1.5.2's */
    {
        ptest_buf c1, r1;
        char err[256] = "";
        CHECK(z_decode(P, all.p, all.n, NULL, 0, &c1, &r1, err) == VG_OK);
        rstat s1;
        CHECK(record_stats(&r1, &s1) == 0 && s1.layout == 1 && s1.units == 5 && s1.v152 == 0 && r1.n > 20 * r.n);
        fprintf(stderr, "  ZSTD 1's record %zu bytes, ZSTD 2's %zu, of %zu\n", r1.n, r.n, all.n);
        /* ZSTD 2 refuses ZSTD 1's record (layout 1: models are not its ways) */
        ptest_mem cm, rm, dm;
        vg_reader rs[3];
        void *e = z_open(P2, &c1, &r1, NULL, 0, &cm, &rm, &dm, rs, err);
        CHECK(e == NULL && strstr(err, "not a ZSTD 2 record"));
        if (e) P2->encoder_close(e);
        /* and ZSTD 1 refuses ZSTD 2's (layout 2) */
        e = z_open(P, &c, &r, NULL, 0, &cm, &rm, &dm, rs, err);
        CHECK(e == NULL && strstr(err, "not a ZSTD 1 record"));
        if (e) P->encoder_close(e);
        CHECK(P->encoded_size(&rs[0], &rs[1], err, sizeof err) == UINT64_MAX && P2->encoded_size(&rs[0], &rs[1], err, sizeof err) == all.n);
        free(c1.p); free(r1.p);
    }
    /* a made unit of 1.5.2 must say level 9 (here 19): refused at open */
    {
        ptest_buf x = { 0 };
        b_put(&x, r.p, r.n);
        size_t hits = 0;
        /* each unit: dict 0, units 5, gap 0, its bytes, its decoded bytes, kind 1, libzstd 3, flags 8, level 18 */
        for (size_t i = 0; i + 2 < x.n - 40; ++i) if (x.p[i] == 3 && x.p[i + 1] == 8 && x.p[i + 2] == 18) { x.p[i + 2] = 38; ++hits; }
        CHECK(hits == 5);
        ptest_mem cm, rm, dm;
        vg_reader rs[3];
        char err[256] = "";
        void *e = z_open(P2, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err);
        CHECK(e == NULL && strstr(err, "not consistent"));
        if (e) P2->encoder_close(e);
        free(x.p);
    }
    hostile_record(P2, &c, &r, all.p, all.n, NULL, 0, 60);
    /* NO FALLBACK (USER 12-28): a frame no exact path makes refuses the whole file, never a model or kept bytes. Another
     * level of 1.5.2 (8), the system's libzstd at level 9 (1.6.0: its row match finder chooses otherwise), a level-9 frame
     * without its content size; alone, and after a good frame (and 1.5.2's level 19, as version 1 has it) */
    {
        unsigned char *d = texels(100000, 2);
        ptest_buf bad[4] = { { 0 }, { 0 }, { 0 }, { 0 } };
        vgzs_cfg c8 = { 8, VGZS_ATTACH, 0, 0, 1, 100000 }, c19 = { 19, VGZS_ATTACH, 0, 0, 1, 100000 };
        size_t cap = ZSTD_compressBound(100000) + 64;
        unsigned char *o = malloc(cap);
        size_t m = zs152_enc_once(&c8, NULL, 0, d, 100000, o, cap);
        CHECK(m > 0); b_put(&bad[0], o, m);
        m = zs152_enc_once(&c19, NULL, 0, d, 100000, o, cap);
        CHECK(m > 0); b_put(&bad[1], o, m);
        sys_frame(&bad[2], 9, d, 100000, NULL, 0);
        vgzs_cfg cn = { 9, VGZS_ATTACH, 0, 0, 0, 100000 };   /* (ZSTD_c_contentSizeFlag 0: no content size in the header) */
        m = zs152_enc_once(&cn, NULL, 0, d, 100000, o, cap);
        CHECK(m > 0); b_put(&bad[3], o, m);
        CHECK((bad[2].p[4] & 0xC0) != 0 && (bad[3].p[4] & 0xE0) == 0);
        /* (the system's frame is not 1.5.2's, the other levels' are not level 9's) */
        ptest_buf good = { 0 };
        goo_frame(&good, d, 100000);
        for (int k = 0; k < 3; ++k) CHECK(bad[k].n != good.n || memcmp(bad[k].p, good.p, good.n) != 0);
        static const char *L[4] = { "1.5.2 level 8", "1.5.2 level 19", "system libzstd level 9", "no content size" };
        for (int k = 0; k < 4; ++k) {
            if (k == 1) {   /* 1.5.2's level 19: version 2 makes it only where an inherited level-19 path does (as version 1) */
                v2_same(P, L[k], bad[k].p, bad[k].n, NULL, 0);
                continue;
            }
            for (int after = 0; after < 2; ++after) {
                ptest_buf f = { 0 }, c2, r2;
                if (after) b_put(&f, good.p, good.n);
                b_put(&f, bad[k].p, bad[k].n);
                char err[256] = "";
                int rc = z_decode(P2, f.p, f.n, NULL, 0, &c2, &r2, err);
                CHECK(rc == VG_ERR && strstr(err, after ? "frame 1 is not made again" : "frame 0 is not made again") && strstr(err, "plugin gap"));
                if (rc != VG_ERR) fprintf(stderr, "  %s%s: not refused (record %zu bytes)\n", L[k], after ? " after a good frame" : "", r2.n);
                /* ZSTD 1 still takes it (a model or a level-19 unit) */
                ptest_buf c1, r1;
                CHECK(z_decode(P, f.p, f.n, NULL, 0, &c1, &r1, err) == VG_OK);
                if (k == 2 && !after) {
                    /* that record (a model unit) relabelled layout 2: version 2 refuses it at open (layout 2 holds made
                     * units alone), never makes the frame from the model */
                    ulist u1;
                    CHECK(units_of(&r1, &u1) == 0 && u1.n == 1 && u1.kind[0] == 2);
                    r1.p[r1.n - 33] = '2';
                    ptest_mem cm, rm, dm;
                    vg_reader rs[3];
                    void *e2 = z_open(P2, &c1, &r1, NULL, 0, &cm, &rm, &dm, rs, err);
                    CHECK(e2 == NULL && strstr(err, "not consistent"));
                    if (e2) P2->encoder_close(e2);
                }
                free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(f.p);
            }
        }
        for (int k = 0; k < 4; ++k) free(bad[k].p);
        free(good.p); free(o); free(d);
    }
    free(c.p); free(r.p); free(all.p); free(want.p);
}

/* ---- ZSTD 3: every level of 1.5.7, 1.5.5, 1.5.2, 1.4.8 and 1.4.5 ------------------------------------------------- */

typedef struct trel {
    unsigned release;
    void *(*open)(const vgzs_cfg *, const void *, size_t);
    int (*step)(void *, const void *, size_t, size_t *, void *, size_t, size_t *, int);
    void (*close)(void *);
    size_t (*once)(const vgzs_cfg *, const void *, size_t, const void *, size_t, void *, size_t);
} trel;
static const trel TREL[] = {
    { 10507, zs157_enc_open, zs157_enc_step, zs157_enc_close, zs157_enc_once },
    { 10505, zs155_enc_open, zs155_enc_step, zs155_enc_close, zs155_enc_once },
    { 10502, zs152_enc_open, zs152_enc_step, zs152_enc_close, zs152_enc_once },
    { 10408, zs148_enc_open, zs148_enc_step, zs148_enc_close, zs148_enc_once },
    { 10405, zs145_enc_open, zs145_enc_step, zs145_enc_close, zs145_enc_once },
};
static const trel *trel_of(unsigned release) { for (size_t i = 0; i < sizeof TREL / sizeof TREL[0]; ++i) if (TREL[i].release == release) return &TREL[i]; return NULL; }

/* a frame by our adapted encoder of a release: mode S (streamed in 128 KiB pieces, the size pledged, the end after them),
 * E (the same, the end with the last piece: the zstd command line), U (streamed, the size not pledged), C (ZSTD_compress2),
 * N (ZSTD_compress2 without the content size in the header), O (one pass: ZSTD_compressCCtx). 0: refused. */
static size_t rel_frame(ptest_buf *b, unsigned release, int level, char mode, int checksum, const unsigned char *d, size_t n)
{
    const trel *t = trel_of(release);
    if (!t) return 0;
    vgzs_cfg c = { level, mode == 'O' ? VGZS_LOAD : VGZS_ATTACH, checksum, 0, mode != 'U' && mode != 'N', n };
    size_t cap = ZSTD_compressBound(n) + 1024, m = 0;
    unsigned char *o = malloc(cap);
    if (mode == 'C' || mode == 'N' || mode == 'O') m = t->once(&c, NULL, 0, d, n, o, cap);
    else {
        void *z = t->open(&c, NULL, 0);
        size_t p = 0, used, made;
        int r = 0;
        while (z && p < n) {
            size_t k = n - p < (128u << 10) ? n - p : (128u << 10), off = 0;
            int last = mode == 'E' && p + k == n;
            do { r = t->step(z, d + p + off, k - off, &used, o + m, cap - m, &made, last); off += used; m += made; } while (r == 0 && (last || off < k));
            if (r < 0) break;
            p += k;
        }
        if (z && mode != 'E' && r >= 0) do { r = t->step(z, NULL, 0, &used, o + m, cap - m, &made, 1); m += made; } while (r == 0);
        if (z) t->close(z);
        if (!z || r != 1) m = 0;
    }
    if (m) b_put(b, o, m);
    free(o);
    return m;
}

static void case_v3(void)
{
    CHECK(P3 != NULL && PD3 != NULL && P3->decode && P3->encoder_open && P3->nsides == 0 && PD3->nsides == 1 && PD3->decode_sides);
    if (!P3 || !PD3) return;
    /* KNOWN ANSWERS: the frames each release's own libzstd (built from its release tarball: 1.5.7, 1.5.5, 1.5.2, 1.4.8 and
     * 1.4.5, whose levels other than 19 arc-zstdlevels added) makes of these contents, their
     * size, CRC-32 and descriptor; our adapted encoder of that release must make the same bytes, and ZSTD 3 must make each
     * again from its content by that path. Modes as rel_frame's. Level 3 of each release (the command line's default),
     * the census's paths (1.5.7 level 7 ZSTD_compress2 without the size: OpenRCT2; 1.5.7 level 3 in one call: Blender;
     * 1.5.2 and 1.4.8 level 19 streamed with a checksum, 1.5.5 level 19 by ZSTD_compress2: systemd's test files) and one
     * level of each strategy family. ONLY: no other release of the four makes these bytes (checked with the four real
     * libraries), so ZSTD 3 must name this release; the others may be made by an earlier candidate's release. The last
     * two are made by the command line's way of ending alone (a content of whole blocks over a window it outgrows:
     * ZSTD_compress2 and the end after the last piece both make other bytes). */
    static const struct { unsigned release; int level; char mode; int ck; char gen; size_t n; uint64_t seed; size_t frame; uint32_t crc; unsigned fhd; int only; } K[] = {
        { 10507, 3, 'C', 0, 'r', 400000, 11, 98862, 0xddd69e5eu, 0xa0, 1 },
        { 10507, 7, 'N', 0, 't', 600000, 12, 431569, 0xb6fb4561u, 0x00, 0 },
        { 10507, 1, 'S', 1, 'r', 300000, 13, 76379, 0x505376dcu, 0xa4, 0 },
        { 10507, 12, 'O', 0, 't', 200000, 14, 144087, 0x5eb2c738u, 0xa0, 0 },
        { 10507, 16, 'S', 1, 'r', 300000, 15, 71607, 0x44430687u, 0xa4, 1 },
        { 10505, 3, 'E', 1, 'r', 262144, 21, 66616, 0xb8eec2c2u, 0xa4, 0 },
        { 10505, 19, 'C', 1, 'r', 700000, 22, 162519, 0x555651dcu, 0xa4, 1 },
        { 10505, 5, 'O', 0, 't', 250000, 23, 180652, 0x2aaa7dc7u, 0xa0, 0 },
        { 10505, 9, 'U', 0, 't', 300000, 24, 215597, 0x62adfe3au, 0x00, 0 },
        { 10505, 2, 'S', 1, 'r', 100000, 25, 26829, 0xa31b4061u, 0xa4, 0 },
        { 10505, 16, 'S', 1, 'r', 300000, 15, 71606, 0x3bcddc5eu, 0xa4, 1 },
        { 10502, 19, 'E', 1, 't', 524288, 31, 343996, 0x6ced7330u, 0xa4, 1 },
        { 10502, 3, 'S', 1, 'r', 300000, 32, 74809, 0x18c3a74eu, 0xa4, 0 },
        { 10502, 13, 'C', 1, 't', 400000, 33, 288981, 0x0f9fec29u, 0xa4, 0 },
        { 10502, 1, 'O', 0, 'r', 150000, 34, 38276, 0xe0d3dad5u, 0xa0, 0 },
        { 10502, 16, 'S', 1, 'r', 300000, 15, 71427, 0x1da34228u, 0xa4, 1 },
        { 10502, 7, 'N', 0, 't', 600000, 12, 431559, 0x7c45e801u, 0x00, 1 },
        { 10408, 19, 'S', 1, 'r', 200000, 41, 47717, 0x7a3b3c85u, 0xa4, 1 },
        { 10408, 3, 'S', 1, 't', 300000, 42, 216320, 0x0e7256acu, 0xa4, 1 },
        { 10408, 6, 'O', 0, 'r', 250000, 43, 61114, 0x37caba84u, 0xa0, 1 },
        { 10408, 17, 'C', 1, 't', 300000, 44, 209386, 0xe03078d7u, 0xa4, 1 },
        { 10408, 4, 'E', 1, 'r', 393216, 45, 98532, 0x344d99bbu, 0xa4, 1 },
        { 10405, 3, 'S', 1, 't', 300000, 51, 216218, 0x0bb924ceu, 0xa4, 1 },
        { 10405, 1, 'O', 0, 'r', 200000, 52, 50765, 0x85493a36u, 0xa0, 1 },
        { 10405, 9, 'C', 1, 't', 300000, 53, 215753, 0x18c0b4d8u, 0xa4, 1 },
        { 10505, 6, 'E', 1, 'r', 3145728, 27, 765732, 0x12e5e1b9u, 0x84, 0 },
        { 10502, 6, 'E', 1, 'r', 3145728, 27, 765668, 0xcd71844cu, 0x84, 1 },
    };
    ptest_buf all = { 0 }, want = { 0 };
    size_t nk = sizeof K / sizeof K[0];
    for (size_t k = 0; k < nk; ++k) {
        unsigned char *d = K[k].gen == 't' ? texels(K[k].n, K[k].seed) : records(K[k].n, K[k].seed);
        ptest_buf b = { 0 };
        size_t m = rel_frame(&b, K[k].release, K[k].level, K[k].mode, K[k].ck, d, K[k].n);
        int same = m == K[k].frame && (uint32_t)crc32(0, b.p, (uInt)m) == K[k].crc && b.p[4] == K[k].fhd;
        CHECK(same);
        if (!same) fprintf(stderr, "  %u level %d %c: %zu bytes, CRC %08x (want %zu, %08x)\n", K[k].release, K[k].level, K[k].mode, m,
                           m ? (unsigned)crc32(0, b.p, (uInt)m) : 0u, K[k].frame, (unsigned)K[k].crc);
        /* alone through ZSTD 3: made again at that level, the record the index alone (another release or path may make the
         * same bytes, and is tried first: 1.5.7 before 1.5.5, the streamed paths before the one-call ones) */
        char label[96];
        snprintf(label, sizeof label, "%u level %d %c", K[k].release, K[k].level, K[k].mode);
        ptest_buf c, r;
        if (m && z_round_trip(P3, label, b.p, b.n, NULL, 0, &c, &r, 6)) {
            ulist u;
            unsigned f = (K[k].ck ? 2u : 0u) | (K[k].mode != 'U' && K[k].mode != 'N' ? 8u : 0u);
            int path = units_of(&r, &u) == 0 && u.layout == 3 && u.n == 1 && u.kind[0] == 1 && trel_of(u.ver[0]) &&
                       u.lv[0] == (unsigned)(2 * K[k].level) && (u.flags[0] & (2u | 8u | 16u)) == f && (!K[k].only || u.ver[0] == K[k].release);
            /* the path it names makes these bytes: our encoder of that release by that path */
            if (path) {
                ptest_buf b2 = { 0 };
                char m2 = (u.flags[0] & 1) ? 'O' : (u.flags[0] & 32) ? (K[k].mode == 'N' ? 'N' : 'C') : (u.flags[0] & 64) ? 'E' : (u.flags[0] & 8) ? 'S' : 'U';
                path = rel_frame(&b2, u.ver[0], K[k].level, m2, K[k].ck, d, K[k].n) == m && memcmp(b2.p, b.p, m) == 0;
                free(b2.p);
            }
            CHECK(path && content_is(&c, d, K[k].n) && r.n < 80);
            if (!path) fprintf(stderr, "  %s: made by %u level %u flags %u, record %zu bytes\n", label, u.ver[0], u.lv[0] / 2, u.flags[0], r.n);
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P3->record_kept(&rr) == 0);
            free(c.p); free(r.p);
        }
        /* version 2 has none of these paths: a plugin gap */
        {
            char err[256] = "";
            CHECK(z_decode(P2, b.p, b.n, NULL, 0, &c, &r, err) == VG_ERR && strstr(err, "plugin gap"));
            free(c.p); free(r.p);
        }
        b_put(&all, b.p, b.n);
        b_put(&want, d, K[k].n);
        free(b.p);
        free(d);
    }
    /* all of them as one file: every frame made, the record the index alone; damaged records refused or harmless. Then
     * with a skippable frame among them (its bytes layout, in the record). */
    {
        ptest_buf c, r;
        int whole = z_round_trip(P3, "the known answers' frames", all.p, all.n, NULL, 0, &c, &r, 40);
        CHECK(whole);
        if (!whole) { free(all.p); free(want.p); return; }
        CHECK(content_is(&c, want.p, want.n));
        ulist u;
        CHECK(units_of(&r, &u) == 0 && u.layout == 3 && u.n == nk);
        CHECK(r.n < 60 + 20 * nk);
        hostile_record(P3, &c, &r, all.p, all.n, NULL, 0, 60);
        {
            static const unsigned char skip[12] = { 0x5A, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, 'V', 'G', 'F', 'S' };
            ptest_buf ws = { 0 }, c2, r2;
            size_t half = 0;
            for (size_t k = 0; k < 5; ++k) half += K[k].frame;
            b_put(&ws, all.p, half);
            b_put(&ws, skip, sizeof skip);
            b_put(&ws, all.p + half, all.n - half);
            CHECK(z_round_trip(P3, "with a skippable frame", ws.p, ws.n, NULL, 0, &c2, &r2, 20) && content_is(&c2, want.p, want.n));
            CHECK(r2.n == r.n + sizeof skip + 1 || r2.n == r.n + sizeof skip);   /* (its bytes, and the gap's varint) */
            free(ws.p); free(c2.p); free(r2.p);
        }
        /* the layouts kept apart: ZSTD 2 and ZSTD 1 cannot close a layout-3 record; ZSTD 3 cannot close theirs */
        ptest_mem cm, rm, dm;
        vg_reader rs[3];
        char err[256];
        CHECK(z_open(P2, &c, &r, NULL, 0, &cm, &rm, &dm, rs, err) == NULL);
        CHECK(z_open(P, &c, &r, NULL, 0, &cm, &rm, &dm, rs, err) == NULL);
        CHECK(P2->record_kept(&rs[1]) == UINT64_MAX && P3->record_kept(&rs[1]) == 0);
        free(c.p); free(r.p);
    }
    /* NOT COVERED, REFUSED: levels 22 and 21 (where their parameters for the content are no level's of 1 to 19: levels 20
     * to 22 over a small content often come to level 19's and make its bytes, which version 3 then makes as level 19), a
     * negative level, and the system's libzstd with hash and chain tables no
     * level has; alone and after a good frame. Each is a plugin gap, never a model or a kept frame. */
    {
        unsigned char *d = texels(600000, 61), *e = records(300000, 62);
        ptest_buf bad[4] = { { 0 } };
        CHECK(rel_frame(&bad[0], 10507, 22, 'S', 1, d, 600000) > 0);
        CHECK(rel_frame(&bad[1], 10505, 21, 'C', 0, d, 600000) > 0);
        CHECK(rel_frame(&bad[2], 10507, -5, 'S', 1, e, 300000) > 0);
        odd_frame(&bad[3], 3, e, 300000, NULL, 0);
        for (int k = 0; k < 4; ++k) {
            ptest_buf c, r, two = { 0 };
            char err[256] = "";
            int rc = z_decode(P3, bad[k].p, bad[k].n, NULL, 0, &c, &r, err);
            CHECK(rc == VG_ERR && strstr(err, "plugin gap"));
            if (rc != VG_ERR) fprintf(stderr, "  frame %d of a level not covered was not refused\n", k);
            free(c.p); free(r.p);
            CHECK(rel_frame(&two, 10502, 3, 'S', 1, e, 100000) > 0);   /* a good frame first */
            b_put(&two, bad[k].p, bad[k].n);
            rc = z_decode(P3, two.p, two.n, NULL, 0, &c, &r, err);
            CHECK(rc == VG_ERR && strstr(err, "frame 1") && strstr(err, "plugin gap"));
            free(c.p); free(r.p); free(two.p); free(bad[k].p);
        }
        free(d); free(e);
    }
    /* RECORDS OF LAYOUT 3 THAT NAME WHAT VERSION 3 DOES NOT MAKE are refused at open: a level over 19 or under 1, a level
     * of 1.3.7 other than 19, CALL for 1.3.7 (its adapted encoder has no ZSTD_compress2), ONCE and CALL together, a
     * release it does not have */
    {
        unsigned char *d = records(100000, 71);
        ptest_buf b = { 0 }, c, r;
        rel_frame(&b, 10505, 3, 'S', 1, d, 100000);
        char err[256] = "";
        CHECK(z_decode(P3, b.p, b.n, NULL, 0, &c, &r, err) == VG_OK);
        /* the index: has_dict 0, units 1, gap 0, n, usize, kind 1, release (3 bytes), flags, level, CRC... */
        const unsigned char *t = r.p + r.n - 40;
        uint64_t ia = 0;
        for (int k = 0; k < 8; ++k) ia |= (uint64_t)t[24 + k] << (8 * k);
        size_t i = (size_t)ia;
        uint64_t v;
        for (int k = 0; k < 6; ++k) CHECK(rv(r.p, r.n, &i, &v) == 0);   /* has_dict, units, gap, n, usize, kind */
        size_t at_rel = i;
        CHECK(rv(r.p, r.n, &i, &v) == 0 && v == 10505);
        size_t at_flags = i;
        CHECK(rv(r.p, r.n, &i, &v) == 0 && v == (2u | 8u));
        size_t at_level = i;
        CHECK(rv(r.p, r.n, &i, &v) == 0 && v == 6 && i == at_level + 1 && at_flags + 1 == at_level && at_rel + 2 == at_flags);
        static const struct { size_t off; unsigned char v; const char *what; } X[] = {
            { 2, 40, "level 20" }, { 2, 0, "level 0" }, { 2, 3, "level -2" }, { 1, 2 | 8 | 1 | 32, "ONCE and CALL" },
            { 1, 2 | 8 | 1 | 64, "ONCE and ENDLAST" }, { 1, 2 | 8 | 16, "the dictionary, in a record without one" },
        };
        for (size_t k = 0; k < sizeof X / sizeof X[0]; ++k) {
            ptest_buf x = { 0 };
            b_put(&x, r.p, r.n);
            x.p[X[k].off == 2 ? at_level : at_flags] = X[k].v;
            ptest_mem cm, rm, dm;
            vg_reader rs[3];
            void *e = z_open(P3, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err);
            CHECK(e == NULL);
            if (e) { fprintf(stderr, "  a layout-3 record naming %s opened\n", X[k].what); P3->encoder_close(e); }
            CHECK(P3->record_kept(&rs[1]) == UINT64_MAX);
            free(x.p);
        }
        /* 1.3.7 at level 3 (it keeps level 19 alone), and 1.3.7 by CALL: the release field rewritten (10307: 0xc3 0x50) */
        {
            ptest_buf x = { 0 };
            b_put(&x, r.p, r.n);
            x.p[at_rel] = 0xc3; x.p[at_rel + 1] = 0x50;
            ptest_mem cm, rm, dm;
            vg_reader rs[3];
            CHECK(z_open(P3, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err) == NULL);
            x.p[at_level] = 38;   /* level 19 */
            x.p[at_flags] = 2 | 8 | 32;
            CHECK(z_open(P3, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err) == NULL);
            x.p[at_rel] = 0x99; x.p[at_rel + 1] = 0x52;   /* 10521: no such release */
            x.p[at_flags] = 2 | 8;
            CHECK(z_open(P3, &c, &x, NULL, 0, &cm, &rm, &dm, rs, err) == NULL);
            free(x.p);
        }
        free(c.p); free(r.p); free(b.p); free(d);
    }
    /* DICTIONARIES: ZSTDDICT 3 makes 1.5.5's level 3 with the dictionary attached (streamed) and 1.4.8's level 6 with it
     * loaded (one pass) again; ZSTDDICT 2 refuses both */
    {
        unsigned char *dict = records(20000, 81), *d = records(200000, 82);
        ptest_buf f = { 0 };
        vgzs_cfg c1 = { 3, VGZS_ATTACH, 1, 1, 1, 200000 }, c2 = { 6, VGZS_LOAD, 0, 1, 1, 200000 };
        size_t cap = ZSTD_compressBound(200000) + 1024, m;
        unsigned char *o = malloc(cap);
        void *z = zs155_enc_open(&c1, dict, 20000);
        size_t used, made, p = 0, mm = 0;
        int r = 0;
        while (z && p < 200000) { r = zs155_enc_step(z, d + p, 200000 - p, &used, o + mm, cap - mm, &made, 0); p += used; mm += made; if (r < 0) break; }
        do { r = zs155_enc_step(z, NULL, 0, &used, o + mm, cap - mm, &made, 1); mm += made; } while (r == 0);
        zs155_enc_close(z);
        CHECK(r == 1);
        b_put(&f, o, mm);
        m = zs148_enc_once(&c2, dict, 20000, d, 200000, o, cap);
        CHECK(m > 0);
        b_put(&f, o, m);
        ptest_buf c, rr;
        CHECK(z_round_trip(PD3, "dictionary frames", f.p, f.n, dict, 20000, &c, &rr, 20));
        ulist u;
        int dpath = units_of(&rr, &u) == 0 && u.n == 2 && u.kind[0] == 1 && u.kind[1] == 1 && u.lv[0] == 6 && (u.flags[0] & 16) &&
                    u.lv[1] == 12 && (u.flags[1] & 16);
        CHECK(dpath);
        if (!dpath) fprintf(stderr, "  dictionary frames made by %u level %u flags %u, %u level %u flags %u\n", u.ver[0], u.lv[0] / 2, u.flags[0],
                            u.ver[1], u.lv[1] / 2, u.flags[1]);
        free(c.p); free(rr.p);
        char err[256] = "";
        CHECK(z_decode(PD2, f.p, f.n, dict, 20000, &c, &rr, err) == VG_ERR && strstr(err, "plugin gap"));
        free(c.p); free(rr.p);
        free(o); free(f.p); free(d); free(dict);
    }
    free(all.p); free(want.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ZSTD", 1);
    PD = vg_plugin_find("ZSTDDICT", 1);
    P2 = vg_plugin_find("ZSTD", 2);
    PD2 = vg_plugin_find("ZSTDDICT", 2);
    P3 = vg_plugin_find("ZSTD", 3);
    PD3 = vg_plugin_find("ZSTDDICT", 3);
    CHECK(P != NULL && PD != NULL && P2 != NULL && PD2 != NULL && P3 != NULL && PD3 != NULL);
    if (!P || !PD || !P2 || !PD2 || !P3 || !PD3) return PTEST_DONE();
    CHECK(PD2->nsides == 1 && PD2->decode_sides && PD2->encoder_open_sides && !PD2->decode && P2->nsides == 0 && P2->decode);
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    CHECK(PD->nsides == 1 && PD->decode_sides && PD->encoder_open_sides && PD->list_sides && !PD->decode);
    if (argc > 1) {
        unsigned char *dict = NULL;
        size_t nd = 0;
        int quiet = 0;
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "-q") == 0) { quiet = 1; continue; }
            if (strcmp(argv[i], "-2") == 0) { real_v2 = 1; continue; }
            if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) { free(dict); dict = ptest_slurp(argv[++i], &nd); continue; }
            real_zstd(argv[i], dict, nd, quiet);
        }
        free(dict);
        fprintf(stderr, "%llu files, %llu bit-exact; %llu frames: %llu made, %llu model, %llu raw; %llu bytes, record %llu (%.3f%%); "
                "decode %.2f s, rebuild %.2f s\n", (unsigned long long)tot_files, (unsigned long long)tot_exact, (unsigned long long)tot_units,
                (unsigned long long)tot_made, (unsigned long long)tot_model, (unsigned long long)tot_raw, (unsigned long long)tot_n,
                (unsigned long long)tot_rec, tot_n ? 100.0 * (double)tot_rec / (double)tot_n : 0.0, tot_dt, tot_et);
        return PTEST_DONE();
    }
    fprintf(stderr, "one frame, made\n");
    case_made();
    fprintf(stderr, "one pass in memory\n");
    case_once_in_memory();
    fprintf(stderr, "frames, skippable, empty, junk\n");
    case_frames();
    fprintf(stderr, "another encoder\n");
    case_other_encoder();
    fprintf(stderr, "the model\n");
    case_model();
    fprintf(stderr, "dictionaries\n");
    case_dict();
    fprintf(stderr, "refused\n");
    case_refused();
    fprintf(stderr, "ZSTD 2: 1.5.2's level 9\n");
    case_goo();
    fprintf(stderr, "ZSTD 3: every level of 1.5.7, 1.5.5, 1.5.2, 1.4.8 and 1.4.5\n");
    case_v3();
    return PTEST_DONE();
}

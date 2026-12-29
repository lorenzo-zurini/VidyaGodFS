/* test_fpdat.c - the FPDAT and FPDATRAW plugins (src/plugins/fpdat.c): 11 bit studios' resource archives (Frostpunk's
 * .dat with its .idx and .str as side inputs).
 *
 * FPDAT: a synthetic gzip archive as Frostpunk's (open members ended by a sync flush, made with zlib at level 6): five
 * records in hash order, not in place order, two in one folder, one of no bytes (the 16-byte empty member), two records
 * sharing one range, and an unnamed member between two records (a patched archive's leftover). Every resource at its
 * decoded place in the content (the unnamed member's bytes before the later ones counted), the content GZIP 1's, the
 * .dat made again whole, in pieces and at random places. Refused: a .str whose hash differs, a head that differs, a
 * record outside the .dat, two records overlapping, a record of the other flag, a record whose size is not its member's
 * (list gives it, decode refuses it), bytes between records that are not gzip members. FPDATRAW: stored Ogg resources
 * listed at their places; refused for a gzip record or a stored record whose sizes differ. Random damage to the sides
 * and the .dat never crashes either. */
#include "psimple.h"


#include <zlib.h>

extern const vg_plugin vg_plugin_fpdat, vg_plugin_fpdatraw, vg_plugin_gzip, vg_plugin_fpdath, vg_plugin_fpdatrawh;
extern const vg_plugin vg_plugin_fpdat2, vg_plugin_fpdath2, vg_plugin_gzip3;   /* arc-fpdat */
static const vg_plugin *P = &vg_plugin_fpdat, *R = &vg_plugin_fpdatraw;

static void b_u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }

/* an open gzip member of `src` (Frostpunk's: the 10-byte header, deflate at level 6 ended by Z_SYNC_FLUSH) */
static void open_member(ptest_buf *b, const unsigned char *src, size_t n)
{
    static const unsigned char H[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0 };
    b_put(b, H, 10);
    z_stream z;
    memset(&z, 0, sizeof z);
    deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    unsigned char *o = malloc(n * 2 + 1024);
    z.next_in = (unsigned char *)src; z.avail_in = (uInt)n; z.next_out = o; z.avail_out = (uInt)(n * 2 + 1024);
    deflate(&z, Z_SYNC_FLUSH);
    b_put(b, o, (size_t)(z.next_out - o));
    deflateEnd(&z);
    free(o);
}

typedef struct res { const char *name; uint32_t hash; size_t n; int kind; uint64_t at, comp; unsigned char *p; } res;
static res RS[5] = {
    { "worldmaps/endless.reslist", 0x0398d60d, 30000, 0, 0, 0, NULL },
    { "citymaps/a.opt", 0x042be1a1, 0, 0, 0, 0, NULL },
    { "worldmaps/scene.binaryscene", 0x06a7bdeb, 9000, 1, 0, 0, NULL },
    { "gameplay.binarysequences", 0x13bf7038, 70000, 0, 0, 0, NULL },
    { "sharedcopy.bin", 0x20000000, 0, 0, 0, 0, NULL },          /* the same range as record 3 (set in make) */
};
static ptest_buf DAT, IDX, STR;
static unsigned char *ORPHAN; static size_t ORPHAN_N = 5000;

static void put_head(ptest_buf *b, uint32_t n) { b_u8(b, 0); b_u8(b, 2); b_u8(b, 1); b_u32(b, n); b_u32(b, 0); }
static void make_sides(int flag)
{
    memset(&IDX, 0, sizeof IDX); memset(&STR, 0, sizeof STR);
    put_head(&IDX, 5); put_head(&STR, 5);
    for (int i = 0; i < 5; ++i) {
        b_u32(&IDX, RS[i].hash); b_u64(&IDX, RS[i].comp); b_u64(&IDX, RS[i].n); b_u64(&IDX, RS[i].at); b_u8(&IDX, (unsigned)flag);
        b_u32(&STR, RS[i].hash); b_u32(&STR, (uint32_t)strlen(RS[i].name)); b_put(&STR, RS[i].name, strlen(RS[i].name));
    }
}
/* places in the .dat: 3, 1, 0, (orphan), 2; record 4 shares record 3's range */
static void make(void)
{
    memset(&DAT, 0, sizeof DAT);
    for (int i = 0; i < 4; ++i) RS[i].p = ps_bytes(RS[i].n, RS[i].kind);
    ORPHAN = ps_bytes(ORPHAN_N, 0);
    const int order[4] = { 3, 1, 0, 2 };
    for (int k = 0; k < 4; ++k) {
        res *r = &RS[order[k]];
        if (order[k] == 2) open_member(&DAT, ORPHAN, ORPHAN_N);   /* the unnamed member */
        r->at = DAT.n;
        open_member(&DAT, r->p, r->n);
        r->comp = DAT.n - r->at;
    }
    RS[4].at = RS[3].at; RS[4].comp = RS[3].comp; RS[4].n = RS[3].n; RS[4].p = RS[3].p;
    make_sides(1);
}

static int list_s(const vg_plugin *X, const unsigned char *d, size_t dn, const ptest_buf *ix, const ptest_buf *st, listing *l, char *err)
{
    ptest_mem m, a, b;
    vg_reader c = ptest_reader(&m, d, dn), s[2] = { ptest_reader(&a, ix->p, ix->n), ptest_reader(&b, st->p, st->n) };
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return X->list_sides(&c, s, ps_collect, l, err, 256);
}
/* the .idx-only forms (FPDATH, FPDATRAWH): one side */
static int list_h(const vg_plugin *X, const unsigned char *d, size_t dn, const ptest_buf *ix, listing *l, char *err)
{
    ptest_mem m, a;
    vg_reader c = ptest_reader(&m, d, dn), s[1] = { ptest_reader(&a, ix->p, ix->n) };
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return X->list_sides(&c, s, ps_collect, l, err, 256);
}
static int decode_s(const unsigned char *d, size_t dn, const ptest_buf *ix, const ptest_buf *st, ptest_buf *co, ptest_buf *rec, char *err)
{
    ptest_mem m, a, b;
    vg_reader c = ptest_reader(&m, d, dn), s[2] = { ptest_reader(&a, ix->p, ix->n), ptest_reader(&b, st->p, st->n) };
    memset(co, 0, sizeof *co); memset(rec, 0, sizeof *rec);
    vg_writer cw = ptest_writer(co), rw = ptest_writer(rec);
    return P->decode_sides(&c, s, &cw, &rw, err, 256);
}

/* ver 1: FPDAT 1 and FPDATH 1; ver 2 (arc-fpdat): FPDAT 2 and FPDATH 2 over version 1's own exact cases (the same
 * archive: every path version 1 rebuilds, version 2 must) */
static void test_fpdat(int ver)
{
    P = ver == 1 ? &vg_plugin_fpdat : &vg_plugin_fpdat2;
    make();
    char err[256] = "";
    listing l;
    ptest_mem m;
    vg_reader c = ptest_reader(&m, DAT.p, DAT.n);
    CHECK(P->recognise(&c) == 1 && P->nsides == 2 && P->list == NULL && P->decode == NULL);
    CHECK(list_s(P, DAT.p, DAT.n, &IDX, &STR, &l, err) == VG_OK);
    CHECK(l.order_ok && l.parents_ok && l.n == 7);   /* 5 files, 2 folders */
    CHECK(ps_find(&l, "worldmaps") && ps_find(&l, "worldmaps")->kind == VG_DIR && ps_find(&l, "citymaps"));
    ptest_buf co, rec;
    int ok = decode_s(DAT.p, DAT.n, &IDX, &STR, &co, &rec, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  decode: %s\n", err); return; }
    /* the content is GZIP 1's, record and all (version 2: the content is, and its record keeps nothing) */
    ptest_buf gc, gr;
    CHECK(ps_decode(&vg_plugin_gzip, DAT.p, DAT.n, &gc, &gr, err) == VG_OK && gc.n == co.n && !memcmp(gc.p, co.p, co.n) && (ver == 2 || (gr.n == rec.n && !memcmp(gr.p, rec.p, rec.n))));
    if (ver == 2) {
        ptest_mem km; vg_reader kr = ptest_reader(&km, rec.p, rec.n);
        CHECK(P->record_kept(&kr) == 0);
        /* citymaps/a.opt, of no bytes, is the system zlib's (1.2.6 and later) member: one empty member of form 1 */
        uint64_t inner = 0;
        for (int i = 7; i >= 0; --i) inner = inner << 8 | rec.p[rec.n - 16 + i];
        CHECK(rec.n > 40 && !memcmp(rec.p + rec.n - 40, "VGFPDAT2", 8) && rec.p[inner] == 1 && (rec.p[inner + 1] & 1) == 1);
    }
    CHECK(co.n == 30000 + 9000 + 70000 + ORPHAN_N);
    for (int i = 0; i < 5; ++i) CHECK(ps_member_is(&l, RS[i].name, co.p, RS[i].p, RS[i].n));
    /* the orphan lies before record 2 in the content: record 2 begins after it */
    const lmember *x = ps_find(&l, "worldmaps/scene.binaryscene");
    CHECK(x && x->at == 70000 + 30000 + ORPHAN_N && x->where == VG_IN_CONTENT);
    CHECK(ps_find(&l, "sharedcopy.bin")->at == 0 && ps_find(&l, "gameplay.binarysequences")->at == 0);
    /* encoder through the sides forms: whole, in pieces, at random places */
    ptest_mem cm, rm, a, b;
    vg_reader cr = ptest_reader(&cm, co.p, co.n), rr = ptest_reader(&rm, rec.p, rec.n);
    vg_reader s[2] = { ptest_reader(&a, IDX.p, IDX.n), ptest_reader(&b, STR.p, STR.n) };
    CHECK(P->encoded_size_sides(&cr, &rr, s, err, sizeof err) == DAT.n);
    void *e = P->encoder_open_sides(&cr, &rr, s, err, sizeof err);
    CHECK(e != NULL);
    if (e) {
        unsigned char *o = malloc(DAT.n);
        CHECK(P->encode(e, 0, o, DAT.n, err, sizeof err) == VG_OK && !memcmp(o, DAT.p, DAT.n));
        memset(o, 0, DAT.n);
        int seq = 1;
        for (size_t at = 0; at < DAT.n && seq;) { size_t k = 1 + (size_t)(ps_rnd() % 3000); if (k > DAT.n - at) k = DAT.n - at; seq = P->encode(e, at, o + at, k, err, sizeof err) == VG_OK; at += k; }
        CHECK(seq && !memcmp(o, DAT.p, DAT.n));
        int rnd = 1;
        for (int i = 0; i < 40 && rnd; ++i) { uint64_t at = ps_rnd() % DAT.n; size_t k = 1 + (size_t)(ps_rnd() % 2000); if (k > DAT.n - at) k = (size_t)(DAT.n - at); rnd = P->encode(e, at, o, k, err, sizeof err) == VG_OK && !memcmp(o, DAT.p + at, k); }
        CHECK(rnd);
        P->encoder_close(e);
        free(o);
    }
    ps_free_listing(&l);
    free(gc.p); free(gr.p);
    {   /* FPDATH: the .idx alone, every resource by its hash, the same places, the same content and record */
        const vg_plugin *H = ver == 1 ? &vg_plugin_fpdath : &vg_plugin_fpdath2;
        CHECK(H->nsides == 1 && H->recognise(&c) == 1);
        CHECK(list_h(H, DAT.p, DAT.n, &IDX, &l, err) == VG_OK && l.n == 5);
        const lmember *y = ps_find(&l, "06a7bdeb");
        CHECK(y && y->at == x->at && y->size == 9000);
        CHECK(ps_find(&l, "0398d60d") && ps_find(&l, "20000000"));
        ps_free_listing(&l);
        ptest_mem q, qa; vg_reader dc = ptest_reader(&q, DAT.p, DAT.n), si[1] = { ptest_reader(&qa, IDX.p, IDX.n) };
        ptest_buf c2 = { 0 }, r2 = { 0 }; vg_writer cw2 = ptest_writer(&c2), rw2 = ptest_writer(&r2);
        CHECK(H->decode_sides(&dc, si, &cw2, &rw2, err, sizeof err) == VG_OK && c2.n == co.n && !memcmp(c2.p, co.p, co.n) && r2.n == rec.n && !memcmp(r2.p, rec.p, rec.n));
        free(c2.p); free(r2.p);
    }

    /* refusals */
    ptest_buf ix2, st2;
    unsigned char *d2 = malloc(DAT.n + 64);
    #define COPY() do { ix2.p = malloc(IDX.n + 64); memcpy(ix2.p, IDX.p, IDX.n); ix2.n = IDX.n; st2.p = malloc(STR.n + 64); memcpy(st2.p, STR.p, STR.n); st2.n = STR.n; } while (0)
    #define DONE() do { free(ix2.p); free(st2.p); ps_free_listing(&l); } while (0)
    COPY(); st2.p[11] ^= 1;                                  CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "not record 0")); DONE();
    COPY(); st2.p[7] = 1;                                    CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "head")); DONE();
    COPY(); ix2.n -= 1;                                      CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "records")); DONE();
    COPY(); p32(ix2.p + 11 + 2 * 29 + 20, (uint32_t)DAT.n - 10);  CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, ver == 1 ? "not inside" : "cut short: the format says ")); DONE();
    COPY(); p32(ix2.p + 11 + 2 * 29 + 20, (uint32_t)(RS[2].at - 1));  CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR); DONE();
    COPY(); p32(ix2.p + 11 + 0 * 29 + 20, (uint32_t)(RS[1].at + 3));  CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "overlap")); DONE();
    COPY(); ix2.p[11 + 1 * 29 + 28] = 0;                     CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "flag")); DONE();
    {   /* record 0's size one more: list gives it, decode refuses it */
        COPY(); p32(ix2.p + 11 + 0 * 29 + 12, 30001);
        CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_OK);
        ptest_buf c3, r3;
        CHECK(decode_s(DAT.p, DAT.n, &ix2, &st2, &c3, &r3, err) == VG_ERR && strstr(err, "record 0"));
        free(c3.p); free(r3.p); DONE();
    }
    {   /* the unnamed member's first byte damaged: the bytes between records are not gzip members */
        memcpy(d2, DAT.p, DAT.n); d2[RS[0].at + RS[0].comp] = 0;
        COPY(); CHECK(list_s(P, d2, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "no record")); DONE();
    }
    {   /* a finished gzip member with a file name after the last record: GZIP 1 reads it, the walk does not (not
         * Frostpunk's open members): decode refuses, the content no longer the records' */
        ptest_buf g = { 0 };
        b_put(&g, DAT.p, DAT.n);
        static const unsigned char GH[10] = { 0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3 };
        b_put(&g, GH, 10); b_put(&g, "x.txt", 6);
        z_stream z; memset(&z, 0, sizeof z); deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        unsigned char o[256], in[100]; memset(in, 'q', sizeof in);
        z.next_in = in; z.avail_in = sizeof in; z.next_out = o; z.avail_out = sizeof o; deflate(&z, Z_FINISH);
        b_put(&g, o, (size_t)(z.next_out - o)); deflateEnd(&z);
        const uint32_t crc = (uint32_t)crc32(0, in, sizeof in);
        b_u32(&g, crc); b_u32(&g, sizeof in);
        ptest_buf c3, r3;
        CHECK(decode_s(g.p, g.n, &IDX, &STR, &c3, &r3, err) == VG_ERR && strstr(err, "content has"));
        free(c3.p); free(r3.p); free(g.p);
    }
    {   /* a .str with bytes after its names */
        COPY(); st2.p[st2.n++] = 'x'; CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "after its names")); DONE();
    }
    memcpy(d2, DAT.p, DAT.n); d2[4] = 1;
    { ptest_mem q; vg_reader r2 = ptest_reader(&q, d2, DAT.n); CHECK(P->recognise(&r2) == 0); }
    /* FPDATRAW refuses the gzip archive's sides (flag 1) */
    CHECK(list_s(R, DAT.p, DAT.n, &IDX, &STR, &l, err) == VG_ERR && strstr(err, "flag")); ps_free_listing(&l);

    /* random damage to the sides and the .dat: refused or read, never a crash; whatever decodes is made again */
    int made = 1, listed = 0, refused = 0;
    for (int k = 0; k < 1500; ++k) {
        COPY(); memcpy(d2, DAT.p, DAT.n);
        size_t dn = DAT.n;
        for (int f = 0; f < 1 + k % 3; ++f) {
            uint64_t r = ps_rnd();
            if (r % 3 == 0) ix2.p[(r >> 8) % ix2.n] ^= (unsigned char)(1u << (r >> 40) % 8);
            else if (r % 3 == 1) st2.p[(r >> 8) % st2.n] ^= (unsigned char)(1u << (r >> 40) % 8);
            else d2[(r >> 8) % dn] ^= (unsigned char)(1u << (r >> 40) % 8);
        }
        if (k % 11 == 5) dn -= (size_t)(ps_rnd() % dn);
        if (list_s(P, d2, dn, &ix2, &st2, &l, err) == VG_OK) listed++; else refused++;
        if (k % 10 == 0) {
            ptest_buf c3, r3;
            if (decode_s(d2, dn, &ix2, &st2, &c3, &r3, err) == VG_OK) {
                ptest_mem q1, q2; vg_reader a1 = ptest_reader(&q1, c3.p, c3.n), a2 = ptest_reader(&q2, r3.p, r3.n);
                void *e2 = P->encoder_open_sides(&a1, &a2, s, err, sizeof err);
                unsigned char *o = malloc(dn ? dn : 1);
                if (!e2 || P->encode(e2, 0, o, dn, err, sizeof err) != VG_OK || memcmp(o, d2, dn)) made = 0;
                if (e2) P->encoder_close(e2);
                free(o);
            }
            free(c3.p); free(r3.p);
        }
        DONE();
    }
    CHECK(made);
    fprintf(stderr, "fpdat %d random damage: %d listed, %d refused (no crash)\n", ver, listed, refused);
    free(d2);
    free(co.p); free(rec.p);
}

/* ---- arc-fpdat (12-29): FPDAT 2 ------------------------------------------------------------------------------------ */

/* The 16 bytes of every resource of no bytes in Frostpunk's scenes.dat (the real file's first 16 bytes, macOS Depot
 * 323192, 2021-02-24): FPDAT's header and zlib 1.2.0 to 1.2.5.2's deflate of no bytes ended by Z_SYNC_FLUSH (an empty
 * block with the fixed codes, then the flush's empty stored block). zlib 1.2.3, 1.2.5, 1.2.5.1 and 1.2.5.2 make it at
 * level 6 (and at every level 1 to 9); zlib 1.2.6 and later make 00 00 00 FF FF. */
static const unsigned char REAL_EMPTY[16] = { 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xff, 0xff };

/* bits, least significant first, as deflate writes them */
typedef struct bw { ptest_buf *b; uint32_t acc; int n; } bw;
static void bw_put(bw *w, uint32_t v, int n) { for (int i = 0; i < n; ++i) { w->acc |= ((v >> i) & 1u) << w->n; if (++w->n == 8) { b_u8(w->b, w->acc); w->acc = 0; w->n = 0; } } }
static void bw_code(bw *w, uint32_t code, int n) { for (int i = n - 1; i >= 0; --i) bw_put(w, (code >> i) & 1u, 1); }   /* Huffman codes go most significant bit first */
static void bw_align(bw *w) { if (w->n) { b_u8(w->b, w->acc); w->acc = 0; w->n = 0; } }
/* ANOTHER ENCODER's member: `n` copies of the byte c as literals in one block with the fixed codes (no zlib, 7-Zip, Go or
 * Info-ZIP setting leaves a run unmatched), then a sync flush's empty stored block */
static void literal_member(ptest_buf *b, unsigned char c, size_t n)
{
    b_put(b, REAL_EMPTY, 10);
    bw w = { b, 0, 0 };
    bw_put(&w, 0, 1); bw_put(&w, 1, 2);                         /* not last, fixed codes */
    for (size_t i = 0; i < n; ++i) bw_code(&w, 0x30u + c, 8);   /* literals 0..143: 8 bits from 00110000 */
    bw_code(&w, 0, 7);                                           /* end of block */
    bw_put(&w, 0, 3); bw_align(&w);                              /* the stored block: 00 00 FF FF */
    b_u8(b, 0); b_u8(b, 0); b_u8(b, 0xff); b_u8(b, 0xff);
}
static size_t putv_t(unsigned char *p, uint64_t v) { size_t n = 0; while (v >= 0x80) { p[n++] = (unsigned char)(v | 0x80); v >>= 7; } p[n++] = (unsigned char)v; return n; }

typedef struct oe { const char *name; uint32_t hash; size_t n; uint64_t at, comp; unsigned char *p; } oe;
static int decode_px(const vg_plugin *X, const ptest_buf *d, const ptest_buf *ix, const ptest_buf *st, ptest_buf *co, ptest_buf *rec, char *err)
{
    ptest_mem m, a, b;
    vg_reader c = ptest_reader(&m, d->p, d->n), s[2] = { ptest_reader(&a, ix->p, ix->n), ptest_reader(&b, st ? st->p : NULL, st ? st->n : 0) };
    memset(co, 0, sizeof *co); memset(rec, 0, sizeof *rec);
    vg_writer cw = ptest_writer(co), rw = ptest_writer(rec);
    return X->decode_sides(&c, s, &cw, &rw, err, 256);
}
static uint64_t kept_of(const vg_plugin *X, const ptest_buf *rec) { ptest_mem m; vg_reader r = ptest_reader(&m, rec->p, rec->n); return X->record_kept(&r); }
/* the .dat made again from content + record through the sides forms: whole, in pieces, at random places */
static int remade(const vg_plugin *X, const ptest_buf *co, const ptest_buf *rec, const ptest_buf *ix, const ptest_buf *st, const ptest_buf *want, char *err)
{
    ptest_mem cm, rm, a, b;
    vg_reader cr = ptest_reader(&cm, co->p, co->n), rr = ptest_reader(&rm, rec->p, rec->n);
    vg_reader s[2] = { ptest_reader(&a, ix->p, ix->n), ptest_reader(&b, st ? st->p : NULL, st ? st->n : 0) };
    if (X->encoded_size_sides(&cr, &rr, s, err, 256) != want->n) return 0;
    void *e = X->encoder_open_sides(&cr, &rr, s, err, 256);
    if (!e) return 0;
    unsigned char *o = malloc(want->n);
    int ok = X->encode(e, 0, o, want->n, err, 256) == VG_OK && !memcmp(o, want->p, want->n);
    memset(o, 0, want->n);
    for (size_t at = 0; at < want->n && ok;) { size_t k = 1 + (size_t)(ps_rnd() % 40); if (k > want->n - at) k = want->n - at; ok = X->encode(e, at, o + at, k, err, 256) == VG_OK; at += k; }
    ok = ok && !memcmp(o, want->p, want->n);
    for (int i = 0; i < 300 && ok; ++i) { uint64_t at = ps_rnd() % want->n; size_t k = 1 + (size_t)(ps_rnd() % 64); if (k > want->n - at) k = (size_t)(want->n - at); ok = X->encode(e, at, o, k, err, 256) == VG_OK && !memcmp(o, want->p + at, k); }
    X->encoder_close(e);
    free(o);
    return ok;
}

/* FPDAT 2's own case: Frostpunk's scenes.dat in small. Resources of no bytes as the old zlib made them (REAL_EMPTY):
 * one at the .dat's start, an unnamed one between records, two back to back, one at the end, and a record sharing a
 * range with one of them; two resources with bytes (zlib, level 6, sync flush). FPDAT 1 keeps the empty ones as models
 * (its record_kept is not 0: the gap); FPDAT 2 rebuilds the .dat bit for bit from a record that keeps nothing, its
 * index the empty members' places (a known answer), every empty member the real file's 16 bytes. Refused by FPDAT 2:
 * another encoder's stream (literals where zlib matches), an empty member in a form no zlib makes, a .dat of empty
 * members only, a .dat cut short (the one message, in list and decode); and records whose index or trailer is
 * damaged. */
static void test_fpdat2_old_empty(void)
{
    oe R[7] = {
        { "empty/first.opt", 0x01000000, 0, 0, 0, NULL }, { "a.reslist", 0x02000000, 20000, 0, 0, NULL },
        { "empty/b.opt", 0x03000000, 0, 0, 0, NULL }, { "empty/c.opt", 0x04000000, 0, 0, 0, NULL },
        { "b.bin", 0x05000000, 7000, 0, 0, NULL }, { "empty/last.opt", 0x06000000, 0, 0, 0, NULL },
        { "empty/share.opt", 0x07000000, 0, 0, 0, NULL },
    };
    R[1].p = ps_bytes(R[1].n, 0); R[4].p = ps_bytes(R[4].n, 1);
    ptest_buf d = { 0 }, ix = { 0 }, st = { 0 };
    uint64_t orphan_at = 0;
    for (int i = 0; i < 6; ++i) {                    /* places: first, a, (orphan), b, c, b.bin, last */
        if (i == 2) { orphan_at = d.n; b_put(&d, REAL_EMPTY, 16); }
        R[i].at = d.n;
        if (R[i].n) open_member(&d, R[i].p, R[i].n); else b_put(&d, REAL_EMPTY, 16);
        R[i].comp = d.n - R[i].at;
    }
    R[6].at = R[2].at; R[6].comp = R[2].comp;
    put_head(&ix, 7); put_head(&st, 7);
    for (int i = 0; i < 7; ++i) {
        b_u32(&ix, R[i].hash); b_u64(&ix, R[i].comp); b_u64(&ix, R[i].n); b_u64(&ix, R[i].at); b_u8(&ix, 1);
        b_u32(&st, R[i].hash); b_u32(&st, (uint32_t)strlen(R[i].name)); b_put(&st, R[i].name, strlen(R[i].name));
    }
    char err[256] = "";
    ptest_buf c1, r1, c2, r2;
    const vg_plugin *P1 = &vg_plugin_fpdat, *P2 = &vg_plugin_fpdat2;
    CHECK(P2->nsides == 2 && P2->version == 2 && !strcmp(P2->name, "FPDAT") && vg_plugin_fpdath2.nsides == 1 && vg_plugin_fpdath2.version == 2);
    /* version 1: exact only through its fallback */
    CHECK(decode_px(P1, &d, &ix, &st, &c1, &r1, err) == VG_OK && kept_of(P1, &r1) > 0 && kept_of(P1, &r1) != UINT64_MAX);
    /* version 2 */
    int ok = decode_px(P2, &d, &ix, &st, &c2, &r2, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  fpdat 2 decode: %s\n", err); return; }
    CHECK(kept_of(P2, &r2) == 0);
    CHECK(c2.n == 27000 && c2.n == c1.n && !memcmp(c2.p, c1.p, c1.n) && !memcmp(c2.p, R[1].p, 20000) && !memcmp(c2.p + 20000, R[4].p, 7000));
    /* the record: GZIP 3's record of the .dat without its five empty members, the index, the trailer (a known answer) */
    CHECK(r2.n > 40 && !memcmp(r2.p + r2.n - 40, "VGFPDAT2", 8));
    {
        unsigned char want[64]; size_t wn = 0;
        /* each: its place minus the end of the one before, times two, plus its form (0: zlib before 1.2.6) */
        wn += putv_t(want + wn, 5);
        wn += putv_t(want + wn, 0);                                  /* empty/first.opt at 0 */
        wn += putv_t(want + wn, (orphan_at - 16) * 2);               /* the unnamed one after a.reslist */
        wn += putv_t(want + wn, 0); wn += putv_t(want + wn, 0);      /* b and c, back to back after it */
        wn += putv_t(want + wn, (R[5].at - (R[3].at + 16)) * 2);      /* last, after b.bin */
        uint64_t inner = 0, in = 0, dn = 0, cn = 0;
        for (int i = 7; i >= 0; --i) { dn = dn << 8 | r2.p[r2.n - 32 + i]; cn = cn << 8 | r2.p[r2.n - 24 + i]; inner = inner << 8 | r2.p[r2.n - 16 + i]; in = in << 8 | r2.p[r2.n - 8 + i]; }
        CHECK(dn == d.n && cn == 27000 && in == wn && inner + in + 40 == r2.n && !memcmp(r2.p + inner, want, wn));
        /* the inner record is GZIP 3's of the view, and keeps nothing */
        ptest_mem im; vg_reader ir = ptest_reader(&im, r2.p, inner);
        CHECK(inner >= 40 && !memcmp(r2.p + inner - 40, "VGGZIPR3", 8) && vg_plugin_gzip3.record_kept(&ir) == 0);
    }
    CHECK(remade(P2, &c2, &r2, &ix, &st, &d, err));
    /* every empty member made again is the real file's 16 bytes */
    {
        ptest_mem cm, rm, a, b;
        vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n), s[2] = { ptest_reader(&a, ix.p, ix.n), ptest_reader(&b, st.p, st.n) };
        void *e = P2->encoder_open_sides(&cr, &rr, s, err, sizeof err);
        unsigned char o[16];
        const uint64_t at[5] = { R[0].at, orphan_at, R[2].at, R[3].at, R[5].at };
        int all = e != NULL;
        for (int k = 0; k < 5 && all; ++k) all = P2->encode(e, at[k], o, 16, err, sizeof err) == VG_OK && !memcmp(o, REAL_EMPTY, 16);
        CHECK(all);
        if (e) P2->encoder_close(e);
    }
    /* the listing is version 1's */
    listing l;
    CHECK(list_s(P2, d.p, d.n, &ix, &st, &l, err) == VG_OK && ps_find(&l, "b.bin") && ps_find(&l, "b.bin")->at == 20000 && ps_find(&l, "empty/last.opt")->size == 0
          && ps_find(&l, "a.reslist")->at == 0);
    ps_free_listing(&l);
    /* FPDATH 2: the .idx alone, the same content and record */
    {
        ptest_buf c3, r3;
        CHECK(decode_px(&vg_plugin_fpdath2, &d, &ix, NULL, &c3, &r3, err) == VG_OK && c3.n == c2.n && !memcmp(c3.p, c2.p, c2.n) && r3.n == r2.n && !memcmp(r3.p, r2.p, r2.n));
        CHECK(remade(&vg_plugin_fpdath2, &c3, &r3, &ix, NULL, &d, err));
        free(c3.p); free(r3.p);
    }
    /* damaged records: refused, never wrong bytes */
    {
        ptest_mem cm, rm, a, b;
        vg_reader cr = ptest_reader(&cm, c2.p, c2.n), s[2] = { ptest_reader(&a, ix.p, ix.n), ptest_reader(&b, st.p, st.n) };
        unsigned char *q = malloc(r2.n);
        size_t ia = 0;                     /* the index's first byte (its count), from the trailer */
        for (int i = 7; i >= 0; --i) ia = ia << 8 | r2.p[r2.n - 16 + i];
        struct { size_t at; unsigned char v; const char *why; } dm[] = {
            { r2.n - 40, 'X', "trailer" }, { ia, 6, "count" }, { ia, 0x80, "varint" }, { r2.n - 8, 200, "index length" },
            { r2.n - 24, 1, "content size" },
        };
        for (size_t k = 0; k < sizeof dm / sizeof dm[0]; ++k) {
            memcpy(q, r2.p, r2.n); q[dm[k].at] = dm[k].v;
            vg_reader rr = ptest_reader(&rm, q, r2.n);
            const int refused = P2->encoded_size_sides(&cr, &rr, s, err, sizeof err) == UINT64_MAX && P2->encoder_open_sides(&cr, &rr, s, err, sizeof err) == NULL;
            if (!refused) fprintf(stderr, "  damaged %s not refused\n", dm[k].why);
            CHECK(refused);
        }
        /* the last place past the .dat (its varint's last byte made 0x7f: b.bin's member is over 127 bytes, so two bytes) */
        memcpy(q, r2.p, r2.n); q[r2.n - 40 - 1] = 0x7f;
        vg_reader rr = ptest_reader(&rm, q, r2.n);
        CHECK(P2->encoded_size_sides(&cr, &rr, s, err, sizeof err) == UINT64_MAX);
        CHECK(kept_of(P2, &(ptest_buf){ q, 10, 0 }) == UINT64_MAX);
        free(q);
    }
    /* CUT SHORT: the .dat 100 bytes short of its last record's end, refused in list and decode with the one message */
    {
        ptest_buf d2 = { d.p, d.n - 100, 0 }, c3, r3;
        char want[128];
        snprintf(want, sizeof want, "cut short: the format says %llu bytes, the file has %llu", (unsigned long long)d.n, (unsigned long long)(d.n - 100));
        CHECK(list_s(P2, d2.p, d2.n, &ix, &st, &l, err) == VG_ERR && !strcmp(err, want)); ps_free_listing(&l);
        CHECK(decode_px(P2, &d2, &ix, &st, &c3, &r3, err) == VG_ERR && !strcmp(err, want)); free(c3.p); free(r3.p);
        CHECK(list_h(&vg_plugin_fpdath2, d2.p, d2.n, &ix, &l, err) == VG_ERR && !strcmp(err, want)); ps_free_listing(&l);
        CHECK(decode_px(&vg_plugin_fpdath2, &d2, &ix, NULL, &c3, &r3, err) == VG_ERR && !strcmp(err, want)); free(c3.p); free(r3.p);
        /* version 1 says it in its own words */
        CHECK(list_s(P1, d2.p, d2.n, &ix, &st, &l, err) == VG_ERR && strstr(err, "not inside")); ps_free_listing(&l);
    }
    /* REFUSED: another encoder's stream (b.bin's member as literals in a fixed block: version 1 keeps it, version 2
     * refuses), an empty member in a form no zlib makes, a .dat of empty members only */
    {
        ptest_buf d2 = { 0 }, ix2 = { 0 };
        b_put(&d2, d.p, R[4].at);
        literal_member(&d2, 'a', 300);
        const uint64_t comp = d2.n - R[4].at;
        const uint64_t last = d2.n;
        b_put(&d2, REAL_EMPTY, 16);
        b_put(&ix2, ix.p, ix.n);
        unsigned char *e4 = ix2.p + 11 + 4 * 29;
        p32(e4 + 4, (uint32_t)comp); p32(e4 + 12, 300);
        p32(ix2.p + 11 + 5 * 29 + 20, (uint32_t)last);
        ptest_buf c3, r3;
        CHECK(decode_px(P1, &d2, &ix2, &st, &c3, &r3, err) == VG_OK && kept_of(P1, &r3) > 0); free(c3.p); free(r3.p);
        CHECK(decode_px(P2, &d2, &ix2, &st, &c3, &r3, err) == VG_ERR && strstr(err, "GZIP 3 refuses")); free(c3.p); free(r3.p);
        free(d2.p); free(ix2.p);
    }
    {
        /* last.opt's member as two empty blocks with the fixed codes, then the stored block: no zlib's */
        static const unsigned char TWO[17] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x08, 0x00, 0x00, 0x00, 0xff, 0xff };
        ptest_buf d2 = { 0 }, ix2 = { 0 };
        b_put(&d2, d.p, R[5].at); b_put(&d2, TWO, 17);
        b_put(&ix2, ix.p, ix.n);
        p32(ix2.p + 11 + 5 * 29 + 4, 17);
        ptest_buf c3, r3;
        CHECK(decode_px(P1, &d2, &ix2, &st, &c3, &r3, err) == VG_OK && kept_of(P1, &r3) > 0); free(c3.p); free(r3.p);
        CHECK(decode_px(P2, &d2, &ix2, &st, &c3, &r3, err) == VG_ERR && strstr(err, "GZIP 3 refuses")); free(c3.p); free(r3.p);
        free(d2.p); free(ix2.p);
    }
    {
        ptest_buf d2 = { 0 }, ix2 = { 0 }, st2 = { 0 };
        b_put(&d2, REAL_EMPTY, 16); b_put(&d2, REAL_EMPTY, 16);
        put_head(&ix2, 2); put_head(&st2, 2);
        for (int i = 0; i < 2; ++i) { b_u32(&ix2, 0x10u + (uint32_t)i); b_u64(&ix2, 16); b_u64(&ix2, 0); b_u64(&ix2, 16u * (unsigned)i); b_u8(&ix2, 1); b_u32(&st2, 0x10u + (uint32_t)i); b_u32(&st2, 1); b_u8(&st2, 'a' + (unsigned)i); }
        ptest_buf c3, r3;
        CHECK(decode_px(P2, &d2, &ix2, &st2, &c3, &r3, err) == VG_ERR && strstr(err, "empty members only")); free(c3.p); free(r3.p);
        free(d2.p); free(ix2.p); free(st2.p);
    }
    free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(d.p); free(ix.p); free(st.p); free(R[1].p); free(R[4].p);
}

/* An exact path of version 1 that Frostpunk never uses: a record that is a FINISHED gzip member (Z_FINISH, its CRC-32
 * and size after it) beside an open one. Version 1 rebuilds it exactly (GZIP 1: the family's unit, the trailer made
 * from the content), so version 2 must. */
static void test_fpdat2_inherited_finished(void)
{
    ptest_buf d = { 0 }, ix = { 0 }, st = { 0 };
    unsigned char *a = ps_bytes(12000, 0), *b = ps_bytes(5000, 0);
    open_member(&d, a, 12000);
    const uint64_t bat = d.n;
    b_put(&d, REAL_EMPTY, 10);
    z_stream z; memset(&z, 0, sizeof z); deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    unsigned char *o = malloc(8000);
    z.next_in = b; z.avail_in = 5000; z.next_out = o; z.avail_out = 8000; deflate(&z, Z_FINISH);
    b_put(&d, o, (size_t)(z.next_out - o)); deflateEnd(&z); free(o);
    b_u32(&d, (uint32_t)crc32(0, b, 5000)); b_u32(&d, 5000);
    put_head(&ix, 2); put_head(&st, 2);
    b_u32(&ix, 1); b_u64(&ix, bat); b_u64(&ix, 12000); b_u64(&ix, 0); b_u8(&ix, 1);
    b_u32(&ix, 2); b_u64(&ix, d.n - bat); b_u64(&ix, 5000); b_u64(&ix, bat); b_u8(&ix, 1);
    b_u32(&st, 1); b_u32(&st, 5); b_put(&st, "open1", 5); b_u32(&st, 2); b_u32(&st, 8); b_put(&st, "finished", 8);
    char err[256] = "";
    ptest_buf c1, r1, c2, r2;
    CHECK(decode_px(&vg_plugin_fpdat, &d, &ix, &st, &c1, &r1, err) == VG_OK && kept_of(&vg_plugin_fpdat, &r1) == 0);
    CHECK(remade(&vg_plugin_fpdat, &c1, &r1, &ix, &st, &d, err));
    int ok = decode_px(&vg_plugin_fpdat2, &d, &ix, &st, &c2, &r2, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  fpdat 2, finished member: %s\n", err);
    else CHECK(kept_of(&vg_plugin_fpdat2, &r2) == 0 && c2.n == c1.n && !memcmp(c2.p, c1.p, c1.n) && remade(&vg_plugin_fpdat2, &c2, &r2, &ix, &st, &d, err));
    free(c1.p); free(r1.p); free(c2.p); free(r2.p); free(d.p); free(ix.p); free(st.p); free(a); free(b);
}

static void test_raw(void)
{
    /* three stored Ogg resources (one shared by two records) and a leftover between them */
    ptest_buf d = { 0 }, ix = { 0 }, st = { 0 };
    const char *nm[4] = { "tutorial/09_hunters.ogv", "actions/guards/whistle_01.ogg", "actions/guards/whistle_02.ogg", "copy.ogg" };
    uint64_t at[4], n[4] = { 700, 333, 1200, 0 };
    for (int i = 0; i < 3; ++i) {
        if (i == 2) b_zeros(&d, 77);
        at[i] = d.n;
        b_put(&d, "OggS", 4);
        for (uint64_t k = 4; k < n[i]; ++k) b_u8(&d, (unsigned)(k * (i + 3)));
    }
    at[3] = at[1]; n[3] = n[1];
    const uint32_t h[4] = { 0x10, 0x20, 0x30, 0x40 };
    put_head(&ix, 4); put_head(&st, 4);
    for (int i = 0; i < 4; ++i) {
        b_u32(&ix, h[i]); b_u64(&ix, n[i]); b_u64(&ix, n[i]); b_u64(&ix, at[i]); b_u8(&ix, 0);
        b_u32(&st, h[i]); b_u32(&st, (uint32_t)strlen(nm[i])); b_put(&st, nm[i], strlen(nm[i]));
    }
    listing l;
    char err[256] = "";
    ptest_mem m;
    vg_reader c = ptest_reader(&m, d.p, d.n);
    CHECK(R->recognise(&c) == 1 && R->nsides == 2 && R->decode_sides == NULL && R->encoded_size_sides == NULL);
    CHECK(list_s(R, d.p, d.n, &ix, &st, &l, err) == VG_OK && l.n == 7 && l.order_ok && l.parents_ok);
    for (int i = 0; i < 4; ++i) { const lmember *x = ps_find(&l, nm[i]); CHECK(x && x->where == VG_IN_CONTAINER && x->at == at[i] && x->size == n[i]); }
    ps_free_listing(&l);
    CHECK(vg_plugin_fpdatrawh.nsides == 1 && list_h(&vg_plugin_fpdatrawh, d.p, d.n, &ix, &l, err) == VG_OK && l.n == 4 && ps_find(&l, "00000030") && ps_find(&l, "00000030")->at == at[2]);
    ps_free_listing(&l);
    /* a stored record whose bytes and size differ */
    p32(ix.p + 11 + 1 * 29 + 12, 334);
    CHECK(list_s(R, d.p, d.n, &ix, &st, &l, err) == VG_ERR && strstr(err, "stored record 1")); ps_free_listing(&l);
    p32(ix.p + 11 + 1 * 29 + 12, 333);
    /* a gzip record */
    ix.p[11 + 2 * 29 + 28] = 1;
    CHECK(list_s(R, d.p, d.n, &ix, &st, &l, err) == VG_ERR && strstr(err, "flag")); ps_free_listing(&l);
    ix.p[11 + 2 * 29 + 28] = 0;
    /* a record past the .dat's end */
    CHECK(list_s(R, d.p, d.n - 1, &ix, &st, &l, err) == VG_ERR && strstr(err, "not inside")); ps_free_listing(&l);
    d.p[0] = 'o';
    c = ptest_reader(&m, d.p, d.n);
    CHECK(R->recognise(&c) == 0);
    /* FPDAT does not take the stored archive (no gzip header; its records flag 0) */
    CHECK(P->recognise(&c) == 0 && list_s(P, d.p, d.n, &ix, &st, &l, err) == VG_ERR); ps_free_listing(&l);
    free(d.p); free(ix.p); free(st.p);
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    test_fpdat(1);
    test_fpdat(2);
    test_fpdat2_old_empty();
    test_fpdat2_inherited_finished();
    test_raw();
    return PTEST_DONE();
}

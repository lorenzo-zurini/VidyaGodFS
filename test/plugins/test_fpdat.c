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

static void test_fpdat(void)
{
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
    /* the content is GZIP 1's, record and all */
    ptest_buf gc, gr;
    CHECK(ps_decode(&vg_plugin_gzip, DAT.p, DAT.n, &gc, &gr, err) == VG_OK && gc.n == co.n && !memcmp(gc.p, co.p, co.n) && gr.n == rec.n && !memcmp(gr.p, rec.p, rec.n));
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
        const vg_plugin *H = &vg_plugin_fpdath;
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
    COPY(); p32(ix2.p + 11 + 2 * 29 + 20, (uint32_t)DAT.n - 10);  CHECK(list_s(P, DAT.p, DAT.n, &ix2, &st2, &l, err) == VG_ERR && strstr(err, "not inside")); DONE();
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
        CHECK(decode_s(g.p, g.n, &IDX, &STR, &c3, &r3, err) == VG_ERR && strstr(err, "GZIP's content"));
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
    fprintf(stderr, "fpdat random damage: %d listed, %d refused (no crash)\n", listed, refused);
    free(d2);
    free(co.p); free(rec.p);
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
    test_fpdat();
    test_raw();
    return PTEST_DONE();
}

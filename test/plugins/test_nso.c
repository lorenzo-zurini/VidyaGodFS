/* test_nso.c - the NSO plugin, version 1: NSO executables built here as Nintendo's tools lay them out (a 0x100-byte
 * header, a one-byte module name, text, rodata and data back to back): a segment LZ4 1.9.4's default compressor makes
 * (kept as no bytes), one another compressor made (lz4 r131's HC: kept as its ops), one stored, one of no bytes, one
 * whose block is broken (kept whole, zeros as its content), a header hash that is not its segment's (kept); members by
 * segment, round trips bit for bit whole, in odd pieces and at random places, the hashes never in the record. Foreign
 * and broken inputs refused, damage never a crash, a record's tables changed never a crash.
 *
 * Arguments (read only): real NSO files, each decoded and made again whole; per file its segments' kinds, the record's
 * size and the speeds.
 */
#include "pconsole.h"
#include "lz4x.h"
#include "sha256.h"

static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint32_t g32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t g64(const unsigned char *p) { return (uint64_t)g32(p) | (uint64_t)g32(p + 4) << 32; }

/* code-like bytes: words from a small vocabulary, some noise (LZ4 finds matches, not too many) */
static unsigned char *codey(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x9E37ull * (uint64_t)(seed + 3);
    for (size_t i = 0; i < n;) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        unsigned w = (unsigned)(s % 61), len = 4 + (unsigned)(s >> 20) % 9;
        for (unsigned k = 0; k < len && i < n; ++k, ++i) d[i] = (unsigned char)(w * 7 + k * (s >> 40 & 1 ? 3 : 1));
        if ((s >> 33) % 5 == 0 && i < n) d[i++] = (unsigned char)(s >> 48);
    }
    return d;
}

static void damaged_tables(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record);
enum { M_STORED = 0, M_V194 = 1, M_HC = 2, M_BROKEN = 3, M_R131 = 4 };
typedef struct segspec { const unsigned char *d; size_t dn; int mode; } segspec;

static ptest_buf make_nso_pad(const segspec sp[3], int bad_hash, unsigned pad)
{
    unsigned char h[0x100];
    memset(h, 0, sizeof h);
    memcpy(h, "NSO0", 4);
    uint32_t flags = 0;
    ptest_buf body = { 0 };
    uint32_t at = 0x101, mem = 0;
    lz4x *x = lz4x_new();
    for (int i = 0; i < 3; ++i) {
        const segspec *s = &sp[i];
        size_t cap = LZ4X_BOUND(s->dn) + 64, cn = s->dn;
        unsigned char *o = malloc(cap);
        if (s->mode == M_STORED) memcpy(o, s->d, s->dn);
        else if (s->mode == M_HC) cn = lz4x_r131_hc(x, s->d, s->dn, 9, o, cap);
        else if (s->mode == M_R131) cn = (size_t)lz4x_r131_fast(x, s->d, s->dn, o, cap);
        else cn = (size_t)lz4x_v194(x, s->d, s->dn, 0, o, cap);
        if (s->mode == M_BROKEN) { cn = cn > 8 ? cn - 5 : cn; }   /* the block cut short */
        if (s->mode != M_STORED) flags |= 1u << i | 8u << i;
        p32(h + 0x10 + 16 * i, at); p32(h + 0x14 + 16 * i, mem); p32(h + 0x18 + 16 * i, (uint32_t)s->dn);
        p32(h + 0x60 + 4 * i, (uint32_t)cn);
        vg_sha256_of(s->d, s->dn, h + 0xA0 + 32 * i);
        ptest_buf_write(&body, o, cn);
        for (unsigned z = 0; i < 2 && z < pad; ++z) ptest_buf_write(&body, "\xEE", 1);   /* bytes between segments */
        at += (uint32_t)cn + (i < 2 ? pad : 0); mem += (uint32_t)((s->dn + 0xFFF) & ~0xFFFu);
        free(o);
    }
    lz4x_free(x);
    p32(h + 12, flags);
    p32(h + 0x1C, 0x100); p32(h + 0x2C, 1); p32(h + 0x3C, 0x2000);
    for (int i = 0; i < 32; ++i) h[0x40 + i] = (unsigned char)(i * 37 + 11);   /* the module ID */
    if (bad_hash >= 0) h[0xA0 + 32 * bad_hash + 7] ^= 0x10;
    ptest_buf b = { 0 };
    ptest_buf_write(&b, h, 0x100);
    ptest_buf_write(&b, "", 1);
    ptest_buf_write(&b, body.p, body.n);
    free(body.p);
    return b;
}

static ptest_buf make_nso(const segspec sp[3], int bad_hash) { return make_nso_pad(sp, bad_hash, 0); }

typedef struct rseg { uint32_t idx, kind; uint64_t at, n, dn, pn; } rseg;
static uint32_t rec_hflags(const ptest_buf *r) { return r->n >= 32 ? g32(r->p + 24) : 0xFFFFFFFF; }
static rseg rec_seg(const ptest_buf *r, uint32_t idx)
{
    rseg x = { 9, 9, 0, 0, 0, 0 };
    for (int i = 0; i < 3 && r->n >= 32 + 120; ++i) {
        const unsigned char *q = r->p + 32 + 40 * i;
        if (g32(q) == idx) { rseg y = { idx, g32(q + 4), g64(q + 8), g64(q + 16), g64(q + 24), g64(q + 32) }; x = y; }
    }
    return x;
}

static void synthetic(void)
{
    unsigned char *t = codey(150000, 1), *ro = codey(40000, 2), *da = codey(9000, 3);
    char err[256];
    ptest_buf c, r;
    listing l;
    /* text by 1.9.4's default, rodata by r131's HC (ops), data stored */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_HC }, { da, 9000, M_STORED } };
        ptest_buf x = make_nso(sp, -1);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr) == 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.n == 3);
        int rt = round_trip("nso", x.p, x.n, NULL, &c, &r, 200);
        CHECK(rt);
        CHECK(member_is(&l, &c, "text", t, 150000) && member_is(&l, &c, "rodata", ro, 40000) && member_is(&l, &c, "data", da, 9000));
        CHECK(c.n == 199000 && rec_hflags(&r) == 7);
        rseg st = rec_seg(&r, 0), sr = rec_seg(&r, 1), sd = rec_seg(&r, 2);
        CHECK(st.kind == 1 && st.pn == 0);
        CHECK(sr.kind == 2 && sr.pn > 0 && sr.pn < sr.n);               /* the ops: under the block */
        CHECK(sd.kind == 0 && sd.pn == 0);
        CHECK(r.n == 32 + 120 + 0x101 + sr.pn);                         /* header (hashes as zeros) + name + ops only */
        for (int k = 0; k < 3; ++k) { int z = 1; for (int j = 0; j < 32; ++j) z &= r.p[152 + 0xA0 + 32 * k + j] == 0; CHECK(z); }
        fprintf(stderr, "  nso: %zu bytes, content %zu, record %zu (ops %llu)\n", x.n, c.n, r.n, (unsigned long long)sr.pn);
        if (rt) { damaged_tables(x.p, x.n, &c, &r); fuzz(x.p, x.n, NULL, 60); }
        free_listing(&l); free(c.p); free(r.p);
        /* foreign and broken: overlapping segments, a segment past the end, one inside the header, random bytes */
        unsigned char *y = malloc(x.n);
        memcpy(y, x.p, x.n);
        p32(y + 0x20, g32(y + 0x10) + 4);
        CHECK(do_decode(y, x.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "overlap")); free(c.p); free(r.p);
        memcpy(y, x.p, x.n);
        p32(y + 0x64, g32(y + 0x64) + 1);                     /* rodata runs into data */
        rr = ptest_reader(&m, y, x.n);
        CHECK(!P->recognise(&rr));
        memcpy(y, x.p, x.n);
        p32(y + 0x10, 0x80);
        CHECK(do_decode(y, x.n, NULL, &c, &r, err) == VG_ERR); free(c.p); free(r.p);
        memcpy(y, "NSO1", 4);
        rr = ptest_reader(&m, y, x.n);
        CHECK(!P->recognise(&rr));
        unsigned char *junk = codey(5000, 9);
        rr = ptest_reader(&m, junk, 5000);
        CHECK(!P->recognise(&rr));
        free(junk); free(y); free(x.p);
    }
    /* a header hash that is not its segment's: kept; a data segment of no bytes */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_V194 }, { da, 0, M_V194 } };
        ptest_buf x = make_nso(sp, 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && find_member(&l, "data") && find_member(&l, "data")->size == 0);
        CHECK(round_trip("a wrong hash", x.p, x.n, NULL, &c, &r, 60));
        CHECK(rec_hflags(&r) == 5);
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    /* bytes between the segments (not Nintendo's layout, any file's): kept, every segment in its place */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_HC }, { da, 9000, M_STORED } };
        ptest_buf x = make_nso_pad(sp, -1, 0x13);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        CHECK(round_trip("padded segments", x.p, x.n, NULL, &c, &r, 100));
        CHECK(member_is(&l, &c, "data", da, 9000) && member_is(&l, &c, "rodata", ro, 40000) && rec_hflags(&r) == 7);
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    /* a broken block: kept whole, zeros as its content */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_BROKEN }, { da, 9000, M_V194 } };
        ptest_buf x = make_nso(sp, -1);
        CHECK(round_trip("a broken block", x.p, x.n, NULL, &c, &r, 60));
        rseg sr = rec_seg(&r, 1);
        CHECK(sr.kind == 3 && sr.pn == sr.n && rec_hflags(&r) == 5);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        const lmember *rm = find_member(&l, "rodata");
        int zeros = rm && rm->size == 40000;
        for (size_t k = 0; zeros && k < 40000; ++k) zeros = c.p[rm->at + k] == 0;
        CHECK(zeros);
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    free(t); free(ro); free(da);
}


/* ---- version 2 (arc-smallclosed2): no ops, no raw; lz4 r131's default compressor too ---- */

/* lz4 r131's LZ4_compress_default (built from its release as a 64-bit program, the oracle) on 300 bytes of "abcd" with an
 * "X" every 37: the block it wrote (1.9.4's default writes another, of 251 bytes) */
static const char KA131[] =
        "f12b586162636462626363626164636464616261626164626461626161616263646361646363645863646162626362616461"
        "626261626262646363631400f102626461616362616164636358646463626128005164616364611500f11c62616162636162"
        "6363616464636163635862646464626363636163636461616363646364636161626164612000f10661616464615863616163"
        "62646462616164616364637300f10c6364626463626463636261636164626158646362626263616261638200616264626361"
        "63bb00f2076361646263646163616158636364646364626364646483007164646263646264cb00a163646463636461586163"
        "05013161616275002164638d00015a00045800506258636164";

static void ka_input(unsigned char in[300])
{
    unsigned s = 12345;
    for (int i = 0; i < 300; ++i) { s = s * 1103515245u + 12345u; in[i] = (unsigned char)"abcd"[(s >> 16) & 3]; if (i % 37 == 0) in[i] = 'X'; }
}

static uint64_t kept2(const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return P->record_kept(&rr);
}

static void version2(void)
{
    const vg_plugin *P1 = vg_plugin_find("NSO", 1), *P2 = vg_plugin_find("NSO", 2);
    CHECK(P2 != NULL);
    if (!P2) return;
    P = P2; PMAGIC = "VGNSO02";
    char err[256];
    ptest_buf c, r;
    listing l;
    /* the known answer */
    {
        unsigned char in[300], want[275], o[800];
        ka_input(in);
        for (int i = 0; i < 275; ++i) { unsigned v; sscanf(KA131 + 2 * i, "%2x", &v); want[i] = (unsigned char)v; }
        lz4x *x = lz4x_new();
        long m = lz4x_r131_fast(x, in, 300, o, sizeof o), m4 = lz4x_v194(x, in, 300, 0, o + 400, 400);
        lz4x_free(x);
        CHECK(m == 275 && memcmp(o, want, 275) == 0 && m4 == 251);
    }
    unsigned char *t = codey(150000, 1), *ro = codey(40000, 2), *da = codey(9000, 3), *sm = codey(30000, 4);
    /* text by 1.9.4's default, rodata (above 64 KiB: the 32-bit table) and data (below: the 16-bit table) by r131's */
    {
        unsigned char *big = codey(90000, 5);
        segspec sp[3] = { { t, 150000, M_V194 }, { big, 90000, M_R131 }, { sm, 30000, M_R131 } };
        ptest_buf x = make_nso(sp, -1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 3);
        int rt = round_trip("version 2: v194, r131, r131", x.p, x.n, NULL, &c, &r, 120);
        CHECK(rt);
        if (rt) {
            CHECK(member_is(&l, &c, "text", t, 150000) && member_is(&l, &c, "rodata", big, 90000) && member_is(&l, &c, "data", sm, 30000));
            rseg st = rec_seg(&r, 0), sr = rec_seg(&r, 1), sd = rec_seg(&r, 2);
            CHECK(st.kind == 1 && sr.kind == 4 && sd.kind == 4 && st.pn == 0 && sr.pn == 0 && sd.pn == 0);
            CHECK(r.n == 32 + 120 + 0x101 && kept2(&r) == 0 && memcmp(r.p, "VGNSO02", 8) == 0);
            fprintf(stderr, "  nso 2: %zu bytes, record %zu\n", x.n, r.n);
            damaged_tables(x.p, x.n, &c, &r);
            /* a kind changed to version 1's ops: refused, record_kept unreadable */
            unsigned char kk = r.p[32 + 40 + 4];
            r.p[32 + 40 + 4] = 2;
            CHECK(kept2(&r) == UINT64_MAX);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
            CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
            r.p[32 + 40 + 4] = 1;   /* r131's block called 1.9.4's: not made again */
            void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
            unsigned char *o = malloc(x.n);
            CHECK(!e || P2->encode(e, 0, o, x.n, err, sizeof err) != VG_OK);
            if (e) P2->encoder_close(e);
            free(o);
            r.p[32 + 40 + 4] = kk;
            /* an R131 segment with a payload (4 bytes more in the record): refused */
            {
                unsigned char *y = malloc(r.n + 4);
                memcpy(y, r.p, r.n); memset(y + r.n, 0x5A, 4);
                y[32 + 40 + 32] = 4;
                vg_reader yr = ptest_reader(&rm, y, r.n + 4);
                CHECK(P2->encoded_size(&cr, &yr, err, sizeof err) == UINT64_MAX && P2->record_kept(&yr) == UINT64_MAX);
                free(y);
            }
            free(c.p); free(r.p);
        }
        free_listing(&l);
        /* version 1 keeps r131's blocks as ops; its record is refused by version 2 and the other way round */
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_OK);
        P = P1;
        ptest_buf c1, r1;
        CHECK(do_decode(x.p, x.n, NULL, &c1, &r1, err) == VG_OK);
        CHECK(rec_seg(&r1, 1).kind == 2 && kept2(&r1) > 0);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P2->encoded_size(&cr, &rr1, err, sizeof err) == UINT64_MAX);
        vg_reader rr2 = ptest_reader(&rm, r.p, r.n);
        CHECK(P1->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX);
        P = P2;
        free(c.p); free(r.p); free(c1.p); free(r1.p); free(x.p); free(big);
    }
    /* version 1's exact cases carried: 1.9.4's blocks, a stored segment, a wrong hash, an empty segment, bytes between */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_V194 }, { da, 0, M_V194 } };
        ptest_buf x = make_nso(sp, 1);
        CHECK(round_trip("version 2: version 1's 1.9.4 blocks and a wrong hash", x.p, x.n, NULL, &c, &r, 60));
        CHECK(rec_hflags(&r) == 5 && rec_seg(&r, 0).kind == 1 && rec_seg(&r, 1).kind == 1 && kept2(&r) == 0);
        free(c.p); free(r.p); free(x.p);
        segspec sq[3] = { { t, 150000, M_V194 }, { ro, 40000, M_R131 }, { da, 9000, M_STORED } };
        x = make_nso_pad(sq, -1, 0x13);
        CHECK(round_trip("version 2: padded, stored", x.p, x.n, NULL, &c, &r, 60));
        CHECK(rec_seg(&r, 2).kind == 0 && rec_seg(&r, 1).kind == 4);
        free(c.p); free(r.p); free(x.p);
    }
    /* another compressor's block (r131's HC) and a broken block: REFUSED (version 1 keeps them) */
    {
        segspec sp[3] = { { t, 150000, M_V194 }, { ro, 40000, M_HC }, { da, 9000, M_STORED } };
        ptest_buf x = make_nso(sp, -1);
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "plugin gap"));
        free(c.p); free(r.p); free(x.p);
        segspec sb[3] = { { t, 150000, M_V194 }, { ro, 40000, M_BROKEN }, { da, 9000, M_V194 } };
        x = make_nso(sb, -1);
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        P = P1;
        CHECK(do_decode(x.p, x.n, NULL, &c, &r, err) == VG_OK);
        P = P2;
        free(c.p); free(r.p); free(x.p);
    }
    free(t); free(ro); free(da); free(sm);
    P = P1; PMAGIC = "VGNSO01";
}

/* every byte of a record's tables changed: refused or bytes, never a crash; the header's sizes never silently wrong */
static void damaged_tables(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record)
{
    unsigned char *r = malloc(record->n);
    int bad = 0;
    for (size_t i = 0; i < 152; ++i)
        for (int v = 0; v < 2; ++v) {
            memcpy(r, record->p, record->n);
            r[i] ^= v ? 0x80 : (unsigned char)(1 + rnd() % 254);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
            char err[256];
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            if (!e) continue;
            uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
            unsigned char *o = sz <= 4 * n ? malloc(sz ? sz : 1) : NULL;
            int ok = o && P->encode(e, 0, o, sz, err, sizeof err) == VG_OK;
            if (i < 24 && ok && (sz != n || memcmp(o, a, n) != 0)) bad++;
            free(o);
            P->encoder_close(e);
        }
    CHECK(bad == 0);
    /* ops changed: an error or other bytes, never a crash */
    rseg sr = rec_seg(record, 1);
    if (sr.kind == 2) {
        memcpy(r, record->p, record->n);
        r[record->n - 1] ^= 0x5A;
        r[record->n - sr.pn / 2] ^= 0x33;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
        char err[256];
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        unsigned char *o = malloc(n);
        CHECK(e != NULL);
        if (e) (void)P->encode(e, 0, o, n, err, sizeof err);
        P->encoder_close(e);
        free(o);
    }
    /* the content a byte short: refused */
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, content->p, content->n - 1), rr = ptest_reader(&rm, record->p, record->n);
    char err[256];
    CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    free(r);
}

static void real(const char *path)
{
    mapped f;
    if (map_file(path, &f)) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    ptest_buf c, r;
    char err[256] = "";
    double t0 = now();
    int ok = do_decode(f.p, f.n, NULL, &c, &r, err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", path, err); unmap_file(&f); return; }
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
    void *e = P->encoder_open(&cr, &rr, err, sizeof err);
    unsigned char *o = malloc(f.n);
    double t2 = now();
    int same = e && P->encode(e, 0, o, f.n, err, sizeof err) == VG_OK && memcmp(o, f.p, f.n) == 0;
    double t3 = now();
    CHECK(same);
    unsigned char h1[32], h2[32];
    vg_sha256_of(o, f.n, h1); vg_sha256_of(f.p, f.n, h2);
    CHECK(memcmp(h1, h2, 32) == 0);
    static const char *K[5] = { "stored", "v194", "ops", "RAW", "r131" };
    char kinds[160];
    int at = 0;
    for (uint32_t i = 0; i < 3; ++i) { rseg s = rec_seg(&r, i); at += snprintf(kinds + at, sizeof kinds - at, "%s%s %s%s", i ? ", " : "", i == 0 ? "text" : i == 1 ? "rodata" : "data", s.kind < 5 ? K[s.kind] : "?", s.kind == 2 ? "" : ""); if (s.kind == 2) at += snprintf(kinds + at, sizeof kinds - at, " (%llu B)", (unsigned long long)s.pn); }
    printf("REAL %s | %s | %zu bytes, content %zu | %s | hashes made %u/3 | record %zu (%.4f%%) | decode %.1f MB/s, rebuild %.1f MB/s\n", same ? "EXACT" : "DIFFERS", path, f.n,
           c.n, kinds, __builtin_popcount(rec_hflags(&r)), r.n, 100.0 * r.n / f.n, f.n / 1048576.0 / (t1 - t0 + 1e-9), f.n / 1048576.0 / (t3 - t2 + 1e-9));
    fflush(stdout);
    if (e) P->encoder_close(e);
    free(o); free(c.p); free(r.p);
    unmap_file(&f);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NSO", 1);
    PMAGIC = "VGNSO01";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && strcmp(P->name, "NSO") == 0);
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) real(argv[i]);
        P = vg_plugin_find("NSO", 2); PMAGIC = "VGNSO02";
        for (int i = 1; P && i < argc; ++i) real(argv[i]);
        return PTEST_DONE();
    }
    synthetic();
    version2();
    return PTEST_DONE();
}

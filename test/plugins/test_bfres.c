/* test_bfres.c - the BFRES and BNTX plugins, version 1, and BFRES version 2 (every resource a member): a BNTX of three textures (one of no bytes, one with mip levels),
 * a BFRES embedding it beside a shader archive and its buffers, a BFRES without buffers, both BFRES versions seen (0.2,
 * 0.5): members by name, the embedded BNTX's textures through the BNTX plugin over the BFRES's member, round trips bit
 * for bit, no member's bytes in the record; hostile files refused without a crash.
 *
 * BFRES 2: animation-only and model files of every resource kind, the string pool before or after the structures, a
 * resource with no bytes, the layouts it leaves to version 1's listing (a header's magic, the relocation table's, an
 * external file over a range, file version 0.9).
 *
 * Extra arguments are real BFRES (through version 2) or BNTX files (by their magic) to round-trip too (read only),
 * their numbers printed.
 */
#include "pconsole.h"

static uint64_t le64(const unsigned char *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = v << 8 | p[i];
    return v;
}
static void w(ptest_buf *b, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i) { unsigned char c = (unsigned char)(v >> (8 * i)); ptest_buf_write(b, &c, 1); }
}
static void put(ptest_buf *b, size_t at, uint64_t v, int n)
{
    for (int i = 0; i < n; ++i) b->p[at + i] = (unsigned char)(v >> (8 * i));
}
static void pad(ptest_buf *b, size_t to)
{
    while (b->n % to) { unsigned char z = 0; ptest_buf_write(b, &z, 1); }
}
static void zeros(ptest_buf *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) { unsigned char z = 0; ptest_buf_write(b, &z, 1); }
}
static size_t str(ptest_buf *b, const char *s)
{
    pad(b, 2);
    size_t at = b->n;
    w(b, strlen(s), 2);
    ptest_buf_write(b, s, strlen(s) + 1);
    return at;
}
/* a dictionary of n names (offsets of their strings) */
static size_t dict(ptest_buf *b, const size_t *names, int n)
{
    pad(b, 8);
    size_t at = b->n;
    ptest_buf_write(b, "_DIC", 4);
    w(b, (uint64_t)n, 4);
    w(b, 0xFFFFFFFFu, 4); w(b, 0, 4); w(b, 0, 8);   /* the root */
    for (int i = 0; i < n; ++i) { w(b, (uint64_t)i, 4); w(b, 0, 4); w(b, names[i], 8); }
    return at;
}

static void common_header(ptest_buf *b, const char *magic, uint32_t version)
{
    ptest_buf_write(b, magic, 8);
    w(b, version, 4);
    unsigned char bom[4] = { 0xFF, 0xFE, 0x0C, 0x40 };
    ptest_buf_write(b, bom, 4);
    w(b, 0, 4); w(b, 0, 2); w(b, 0, 2); w(b, 0, 4); w(b, 0, 4);
}

typedef struct tex { const char *name; const unsigned char *d; size_t n; int mips; } tex;

/* a BNTX of n textures; dup: the last texture shares the first one's image */
static ptest_buf make_bntx(const tex *t, int n, int dup)
{
    ptest_buf b = { 0 };
    common_header(&b, "BNTX\0\0\0\0", 0x00040000);
    ptest_buf_write(&b, "NX  ", 4);
    w(&b, (uint64_t)n, 4);
    size_t f_arr = b.n; w(&b, 0, 8);
    size_t f_brtd = b.n; w(&b, 0, 8);
    w(&b, 0, 8); w(&b, 0, 4);
    pad(&b, 8);
    put(&b, f_arr, b.n, 8);
    size_t arr = b.n;
    zeros(&b, 8 * (size_t)n);
    size_t brti[16], names[16], ptrs[16];
    for (int i = 0; i < n; ++i) {
        pad(&b, 8);
        brti[i] = b.n;
        put(&b, arr + 8 * (size_t)i, b.n, 8);
        ptest_buf_write(&b, "BRTI", 4);
        w(&b, 0xA0, 4); w(&b, 0xA0, 4); w(&b, 0, 4);
        zeros(&b, 0xA0 - 0x10);
        put(&b, brti[i] + 0x16, (uint64_t)t[i].mips, 2);
        put(&b, brti[i] + 0x50, t[i].n, 4);
    }
    for (int i = 0; i < n; ++i) { names[i] = str(&b, t[i].name); put(&b, brti[i] + 0x60, names[i], 8); }
    for (int i = 0; i < n; ++i) {
        pad(&b, 8);
        ptrs[i] = b.n;
        put(&b, brti[i] + 0x70, b.n, 8);
        zeros(&b, 8 * (size_t)(t[i].mips ? t[i].mips : 1));
    }
    pad(&b, 0x100);
    zeros(&b, 0xF0);
    size_t brtd = b.n;
    put(&b, f_brtd, brtd, 8);
    ptest_buf_write(&b, "BRTD", 4);
    w(&b, 0, 4);
    size_t f_bsz = b.n; w(&b, 0, 8);
    size_t first = 0;
    for (int i = 0; i < n; ++i) {
        pad(&b, 0x200);
        size_t at = b.n;
        if (dup && i == n - 1) at = first;
        else ptest_buf_write(&b, t[i].d, t[i].n);
        if (i == 0) first = at;
        for (int k = 0; k < t[i].mips; ++k) put(&b, ptrs[i] + 8 * (size_t)k, at + (t[i].n >> (2 * k)) * (k > 0), 8);
    }
    put(&b, f_bsz, b.n - brtd, 8);
    pad(&b, 0x1000);
    put(&b, 0x18, b.n, 4);   /* the relocation table */
    ptest_buf_write(&b, "_RLT", 4);
    zeros(&b, 0x3C);
    put(&b, 0x1C, b.n, 4);
    return b;
}

typedef struct ext { const char *name; const unsigned char *d; size_t n; } ext;

static ptest_buf make_bfres(const ext *e, int n, const unsigned char *buf, size_t bn, uint32_t version)
{
    ptest_buf b = { 0 };
    common_header(&b, "FRES    ", version);
    zeros(&b, 0xD0 - 0x20);
    put(&b, 0x0C, 0xFEFF, 2);
    size_t nm = str(&b, "Model");
    put(&b, 0x20, nm, 8);
    size_t names[8];
    for (int i = 0; i < n; ++i) names[i] = str(&b, e[i].name);
    if (n) {
        put(&b, 0xA0, dict(&b, names, n), 8);
        pad(&b, 8);
        put(&b, 0x98, b.n, 8);
    }
    size_t arr = b.n;
    zeros(&b, 16 * (size_t)n);
    put(&b, 0xC8, (uint64_t)n, 2);
    size_t binfo = 0;
    if (buf) {
        pad(&b, 8);
        binfo = b.n;
        put(&b, 0x90, binfo, 8);
        w(&b, 0x22, 4); w(&b, bn, 4); w(&b, 0, 8);
        pad(&b, 0x1000);
        put(&b, binfo + 8, b.n, 8);
        ptest_buf_write(&b, buf, bn);
        pad(&b, 0x1000);
        put(&b, 0x88, b.n, 8);
        zeros(&b, 0x140);
    }
    for (int i = 0; i < n; ++i) {
        pad(&b, 0x1000);
        put(&b, arr + 16 * (size_t)i, b.n, 8);
        put(&b, arr + 16 * (size_t)i + 8, e[i].n, 4);
        ptest_buf_write(&b, e[i].d, e[i].n);
    }
    pad(&b, 0x1000);
    put(&b, 0x18, b.n, 4);
    ptest_buf_write(&b, "_RLT", 4);
    zeros(&b, 0x2C);
    put(&b, 0x1C, b.n, 4);
    return b;
}

static unsigned char *sample(size_t n, int seed);

/* ---- version 2: resources ------------------------------------------------------------------------------------
 * A BFRES of resources, as NintendoWare's converter lays one out: the header arrays (a model "Body" when `model`, two
 * skeletal animations "Walk" and "Run", a material animation "Eye/Blink", a scene animation "Cam"), their
 * dictionaries, then each resource's own structures back to back in resource order (sample bytes; its header's own
 * pointers into them; a skeletal animation's +0x20, the skeleton it binds to, into the model's or the first
 * animation's block; the material animation's +0x40 into the string pool), then (model) the buffer info, the buffers
 * and an external file, the string pool, the relocation table naming every pointer (the skeletal animations' by one
 * entry of two structures, 4 pointers and 8 words skipped each). Variants: the string pool before the structures; the
 * second FSKA's magic broken; the table's magic broken; the external file from before the scene animation's
 * structures into them; file version 0.9; the scene animation's pointers all 0. rs[5][2]: each resource's range ([0]: model) as built */
typedef struct rvar { int model, pool_first, bad_magic, bad_rlt, over_ext, empty_scene; uint32_t version; } rvar;
static ptest_buf make_res_bfres(rvar v, const unsigned char *ext_d, size_t ext_n, const unsigned char *buf, size_t bn,
                                uint64_t rs[5][2])
{
    static const uint32_t HS[5] = { 120, 96, 96, 120, 104 };
    static const char *const MG[5] = { "FMDL", "FSKA", "FSKA", "FMAA", "FSCN" };
    static const char *const NM[5] = { "Body", "Walk", "Run", "Eye/Blink", "Cam" };
    static const size_t DN[5] = { 0x300, 0x520, 0x288, 0x180, 0xC4 };
    ptest_buf b = { 0 };
    common_header(&b, "FRES    ", v.version);
    zeros(&b, 0xD0 - 0x20);
    put(&b, 0x0C, 0xFEFF, 2);
    size_t hd[5] = { 0 };
    for (int i = v.model ? 0 : 1; i < 5; ++i) {
        pad(&b, 8);
        hd[i] = b.n;
        ptest_buf_write(&b, MG[i], 4);
        w(&b, HS[i], 4); w(&b, HS[i], 4); w(&b, 0, 4);
        zeros(&b, HS[i] - 16);
    }
    if (v.bad_magic) b.p[hd[2]] = 'X';
    if (v.model) { put(&b, 0x28, hd[0], 8); put(&b, 0xBC, 1, 2); }
    put(&b, 0x38, hd[1], 8); put(&b, 0xBE, 2, 2);
    put(&b, 0x48, hd[3], 8); put(&b, 0xC0, 1, 2);
    put(&b, 0x78, hd[4], 8); put(&b, 0xC6, 1, 2);
    const uint32_t dics[4] = { 0x30, 0x40, 0x50, 0x80 };
    for (int k = 0; k < 4; ++k) {
        if (k == 0 && !v.model) continue;
        pad(&b, 8);
        put(&b, dics[k], b.n, 8);
        ptest_buf_write(&b, "_DIC", 4);
        zeros(&b, 28);
    }
    size_t names[5], fname = 0, sp = 0, sn = 0;
    if (v.pool_first) {
        pad(&b, 8); sp = b.n;
        fname = str(&b, "Res");
        for (int i = 0; i < 5; ++i) names[i] = str(&b, NM[i]);
        pad(&b, 8); sn = b.n - sp;
    }
    for (int i = v.model ? 0 : 1; i < 5; ++i) {
        pad(&b, 8);
        const size_t st = b.n;
        unsigned char *d = sample(DN[i], 40 + i);
        ptest_buf_write(&b, d, DN[i]);
        free(d);
        rs[i][0] = st;
        if (i > (v.model ? 0 : 1)) rs[i - 1][1] = st;
        switch (i) {
        case 0: put(&b, hd[0] + 0x20, st, 8); put(&b, hd[0] + 0x28, st + 0x40, 8); put(&b, hd[0] + 0x30, st + 0x80, 8); break;
        case 1: case 2:
            put(&b, hd[i] + 0x28, st, 8); put(&b, hd[i] + 0x30, st + 0x20, 8); put(&b, hd[i] + 0x38, st + 0x100, 8);
            put(&b, hd[i] + 0x20, v.model ? rs[0][0] + 0x10 : (i == 2 ? rs[1][0] : 0), 8);
            break;
        case 3: put(&b, hd[3] + 0x28, st + 8, 8); put(&b, hd[3] + 0x30, st, 8); break;
        case 4:
            if (!v.empty_scene) { put(&b, hd[4] + 0x20, st, 8); put(&b, hd[4] + 0x30, st + 0x40, 8); }
            break;
        }
    }
    pad(&b, 8);
    rs[4][1] = b.n;
    if (v.empty_scene) rs[4][0] = rs[4][1] = 0;
    if (v.model) {
        size_t binfo = b.n;
        put(&b, 0x90, binfo, 8);
        w(&b, 0x22, 4); w(&b, bn, 4); w(&b, 0, 8);
        pad(&b, 0x1000);
        put(&b, binfo + 8, b.n, 8);
        ptest_buf_write(&b, buf, bn);
        pad(&b, 0x1000);
        put(&b, 0x88, b.n, 8);
        zeros(&b, 0x140);
        size_t en = str(&b, "TexInfo.txt");
        put(&b, 0xA0, dict(&b, &en, 1), 8);
        pad(&b, 8);
        put(&b, 0x98, b.n, 8);
        size_t arr = b.n;
        zeros(&b, 16);
        put(&b, 0xC8, 1, 2);
        pad(&b, 0x1000);
        put(&b, arr, v.over_ext ? rs[4][0] - 0x10 : b.n, 8);
        put(&b, arr + 8, ext_n, 4);
        if (!v.over_ext) ptest_buf_write(&b, ext_d, ext_n);
    }
    if (!v.pool_first) {
        pad(&b, 8); sp = b.n;
        fname = str(&b, "Res");
        for (int i = 0; i < 5; ++i) names[i] = str(&b, NM[i]);
        pad(&b, 8); sn = b.n - sp;
    }
    put(&b, 0x20, fname, 8);
    put(&b, 0xB0, sp, 8); put(&b, 0xB8, sn, 4);
    for (int i = v.model ? 0 : 1; i < 5; ++i) put(&b, hd[i] + 0x10, names[i], 8);
    put(&b, hd[3] + 0x40, names[3], 8);   /* a pointer of its own into the string pool: never its range's start */
    /* the relocation table */
    size_t ent[32][4], ne = 0;
#define ENT(at, sc, oc, pc) (ent[ne][0] = (at), ent[ne][1] = (sc), ent[ne][2] = (oc), ent[ne][3] = (pc), ++ne)
    ENT(0x20, 1, 1, 0);
    ENT(0x28, 1, 16, 0);
    ENT(0xB0, 1, 1, 0);
    for (int i = v.model ? 0 : 1; i < 5; ++i) ENT(hd[i] + 0x10, 1, 2, 0);
    if (v.model) ENT(hd[0] + 0x20, 1, 8, 0);
    ENT(hd[1] + 0x20, 2, 4, 8);
    ENT(hd[3] + 0x20, 1, 5, 0);
    ENT(hd[4] + 0x20, 1, 8, 0);
#undef ENT
    pad(&b, 8);
    size_t rl = b.n;
    put(&b, 0x18, rl, 4);
    ptest_buf_write(&b, v.bad_rlt ? "_RLX" : "_RLT", 4);
    w(&b, rl, 4); w(&b, 1, 4); w(&b, 0, 4);
    w(&b, 0, 8); w(&b, 0, 4); w(&b, rl, 4); w(&b, 0, 4); w(&b, ne, 4);
    for (size_t i = 0; i < ne; ++i) { w(&b, ent[i][0], 4); w(&b, ent[i][1], 2); w(&b, ent[i][2], 1); w(&b, ent[i][3], 1); }
    pad(&b, 8);
    put(&b, 0x1C, b.n, 4);
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0xABCDEFull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

static int is_magic(const char *path, const char *m)
{
    FILE *f = fopen(path, "rb");
    char h[8] = { 0 };
    int ok = f && fread(h, 1, 8, f) == 8 && memcmp(h, m, 8) == 0;
    if (f) fclose(f);
    return ok;
}

int main(int argc, char **argv)
{
    const vg_plugin *PB = vg_plugin_find("BFRES", 1), *PT = vg_plugin_find("BNTX", 1);
    CHECK(PB != NULL && PT != NULL);
    if (!PB || !PT) return PTEST_DONE();
    unsigned char *t1 = sample(0x2000, 1), *t2 = sample(0x5540, 2), *sh = sample(0x3333, 3), *vb = sample(0x1800, 4);
    const tex texs[] = { { "Gear_Alb", t1, 0x2000, 1 }, { "Gear/Nrm", t2, 0x5540, 3 }, { "Empty", t1, 0, 1 } };
    ptest_buf c, r, c2, r2;
    listing l, l2;
    char err[256];

    /* ---- BNTX ---- */
    P = PT; PMAGIC = "VGBNTX1";
    ptest_buf bn = make_bntx(texs, 3, 0);
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, bn.p, bn.n);
    CHECK(P->recognise(&rr));
    CHECK(do_list(bn.p, bn.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
    CHECK(round_trip("bntx", bn.p, bn.n, NULL, &c, &r, 150));
    CHECK(member_is(&l, &c, "Gear_Alb", t1, 0x2000));
    CHECK(member_is(&l, &c, "Gear%2FNrm", t2, 0x5540));
    CHECK(member_is(&l, &c, "Empty", t1, 0));
    CHECK(c.n == 0x2000 + 0x5540 && rec_stats(&r).stored == 2 && r.n < 600);
    damaged_records(bn.p, bn.n, &c, &r, NULL);
    fuzz(bn.p, bn.n, NULL, 120);
    free_listing(&l); free(c.p); free(r.p);
    {   /* two textures over the very same image: one piece, both members */
        const tex d2[] = { { "A", t1, 0x2000, 1 }, { "B", t1, 0x2000, 1 } };
        ptest_buf x = make_bntx(d2, 2, 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        CHECK(round_trip("bntx-shared", x.p, x.n, NULL, &c, &r, 40));
        CHECK(member_is(&l, &c, "A", t1, 0x2000) && member_is(&l, &c, "B", t1, 0x2000) && c.n == 0x2000);
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    {   /* hostile: a BRTI's magic; an image past the end; a name outside the file; images that overlap otherwise; a
         * byte order mark; a stated size past the container */
        ptest_buf y = { 0 };
        ptest_buf_write(&y, bn.p, bn.n);
        size_t brti0 = (size_t)le64(y.p + (size_t)le64(y.p + 0x28));
        y.p[brti0] = 'X';
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "BRTI"));
        free(c.p); free(r.p);
        memcpy(y.p, bn.p, bn.n);
        put(&y, brti0 + 0x50, y.n, 4);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "past the end"));
        free(c.p); free(r.p);
        memcpy(y.p, bn.p, bn.n);
        put(&y, brti0 + 0x60, y.n - 1, 8);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "name"));
        free(c.p); free(r.p);
        memcpy(y.p, bn.p, bn.n);
        size_t brti1 = (size_t)le64(y.p + (size_t)le64(y.p + 0x28) + 8), p0 = (size_t)le64(y.p + brti0 + 0x70), p1 = (size_t)le64(y.p + brti1 + 0x70);
        put(&y, p1, le64(y.p + p0) + 0x100, 8);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, bn.p, bn.n);
        y.p[12] = 0xFE; y.p[13] = 0xFF;
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr) && do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, bn.p, bn.n);
        put(&y, 0x1C, y.n + 1, 4);
        rr = ptest_reader(&m, y.p, y.n);
        CHECK(!P->recognise(&rr));
        free(y.p);
    }

    /* ---- BFRES: the BNTX embedded beside a shader archive, and the buffers; both versions seen ---- */
    P = PB; PMAGIC = "VGBFRS1";
    const ext exts[] = { { "Turbo_UBER.bfsha", sh, 0x3333 }, { "textures.bntx", bn.p, bn.n } };
    for (int v = 0; v < 2; ++v) {
        ptest_buf x = make_bfres(exts, 2, vb, 0x1800, v ? 0x00050003 : 0x00020000);
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
        CHECK(round_trip(v ? "bfres-0.5" : "bfres-0.2", x.p, x.n, NULL, &c, &r, 150));
        CHECK(member_is(&l, &c, "Turbo_UBER.bfsha", sh, 0x3333));
        CHECK(member_is(&l, &c, "textures.bntx", bn.p, bn.n));
        CHECK(member_is(&l, &c, "buffers", vb, 0x1800));
        CHECK(rec_stats(&r).stored == 3 && r.n < 700);
        /* the embedded BNTX's textures, from the BFRES's member */
        const lmember *bm = find_member(&l, "textures.bntx");
        P = PT; PMAGIC = "VGBNTX1";
        CHECK(bm && do_list(c.p + bm->at, bm->size, NULL, &l2, err) == VG_OK && l2.n == 3);
        CHECK(round_trip("bfres>bntx", c.p + bm->at, bm->size, NULL, &c2, &r2, 20));
        CHECK(member_is(&l2, &c2, "Gear_Alb", t1, 0x2000) && member_is(&l2, &c2, "Gear%2FNrm", t2, 0x5540));
        free_listing(&l2); free(c2.p); free(r2.p);
        P = PB; PMAGIC = "VGBFRS1";
        damaged_records(x.p, x.n, &c, &r, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(c.p); free(r.p);
        /* hostile: an external file past the end; its name outside the file; the dictionary shorter than the count;
         * the buffers past the end */
        ptest_buf y = { 0 };
        ptest_buf_write(&y, x.p, x.n);
        size_t arr = (size_t)le64(y.p + 0x98), dic = (size_t)le64(y.p + 0xA0), bi = (size_t)le64(y.p + 0x90);
        put(&y, arr + 16 + 8, y.n, 4);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "past the end"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        put(&y, dic + 8 + 16 + 8, y.n + 100, 8);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "name"));
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        put(&y, dic + 4, 1, 4);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        memcpy(y.p, x.p, x.n);
        put(&y, bi + 4, y.n, 4);
        CHECK(do_decode(y.p, y.n, NULL, &c, &r, err) == VG_ERR && strstr(err, "buffer"));
        free(c.p); free(r.p);
        free(y.p);
        free(x.p);
    }
    {   /* a texture-only BFRES (Breath of the Wild's ".Tex"): no buffers, one external file */
        ptest_buf x = make_bfres(exts + 1, 1, NULL, 0, 0x00050003);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("bfres-tex", x.p, x.n, NULL, &c, &r, 60));
        CHECK(member_is(&l, &c, "textures.bntx", bn.p, bn.n));
        free_listing(&l); free(c.p); free(r.p);
        /* an animation-only BFRES: no members, the whole file the record's */
        ptest_buf z = make_bfres(NULL, 0, NULL, 0, 0x00050003);
        CHECK(do_list(z.p, z.n, NULL, &l, err) == VG_OK && l.n == 0);
        CHECK(round_trip("bfres-anim", z.p, z.n, NULL, &c, &r, 30));
        free_listing(&l); free(c.p); free(r.p);
        rr = ptest_reader(&m, z.p, 0x40);
        CHECK(!P->recognise(&rr));
        free(z.p); free(x.p);
    }

    /* ---- BFRES 2: every resource a member; version 1 unchanged ---- */
    const vg_plugin *PB2 = vg_plugin_find("BFRES", 2);
    CHECK(PB2 != NULL);
    for (int model = 0; PB2 && model < 2; ++model)
        for (int pool_first = 0; pool_first < 2; ++pool_first) {
            uint64_t rs[5][2] = { { 0 } };
            rvar rv = { model, pool_first, 0, 0, 0, 0, 0x00050003 };
            ptest_buf x = make_res_bfres(rv, sh, 0x333, vb, 0x1800, rs);
            static const char *const PATHS[5] = { "Model/Body", "SkeletalAnim/Walk", "SkeletalAnim/Run", "MaterialAnim/Eye%2FBlink", "SceneAnim/Cam" };
            /* version 1: the external file and the buffers only (an animation-only file: nothing) */
            P = PB; PMAGIC = "VGBFRS1";
            CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == (size_t)(model ? 2 : 0));
            free_listing(&l);
            P = PB2; PMAGIC = "VGBFRS2";
            rr = ptest_reader(&m, x.p, x.n);
            CHECK(P->recognise(&rr));
            CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
            CHECK(round_trip(model ? "bfres2-model" : "bfres2-anim", x.p, x.n, NULL, &c, &r, 150));
            size_t files = 0, want_bytes = 0;
            for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
            CHECK(files == (size_t)(model ? 7 : 4));
            for (int i = model ? 0 : 1; i < 5; ++i) {
                CHECK(rs[i][1] > rs[i][0]);
                CHECK(member_is(&l, &c, PATHS[i], x.p + rs[i][0], (size_t)(rs[i][1] - rs[i][0])));
                want_bytes += (size_t)(rs[i][1] - rs[i][0]);
            }
            if (model) {
                CHECK(member_is(&l, &c, "TexInfo.txt", sh, 0x333) && member_is(&l, &c, "buffers", vb, 0x1800));
                want_bytes += 0x333 + 0x1800;
            }
            CHECK(c.n == want_bytes && rec_stats(&r).stored == (uint64_t)(model ? 7 : 4) && r.n < 1500);
            if (!model && !pool_first) { damaged_records(x.p, x.n, &c, &r, NULL); fuzz(x.p, x.n, NULL, 150); }
            free_listing(&l); free(c.p); free(r.p); free(x.p);
        }
    {   /* a resource whose own pointers are all 0: listed, no bytes */
        uint64_t rs[5][2] = { { 0 } };
        rvar rv = { 0, 0, 0, 0, 0, 1, 0x00050003 };
        ptest_buf x = make_res_bfres(rv, sh, 0x333, vb, 0x1800, rs);
        P = PB2; PMAGIC = "VGBFRS2";
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        CHECK(round_trip("bfres2-empty", x.p, x.n, NULL, &c, &r, 60));
        const lmember *e = find_member(&l, "SceneAnim/Cam");
        CHECK(e && e->size == 0 && find_member(&l, "MaterialAnim/Eye%2FBlink"));
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    {   /* not this layout: a header without its magic, the table's magic, an external file over a resource's range,
         * version 0.9: listed as version 1 lists them, and made again all the same */
        for (int k = 0; PB2 && k < 4; ++k) {
            uint64_t rs[5][2] = { { 0 } };
            rvar rv = { 1, 0, k == 0, k == 1, k == 2, 0, k == 3 ? 0x00090000 : 0x00050003 };
            ptest_buf x = make_res_bfres(rv, sh, 0x333, vb, 0x1800, rs);
            P = PB2; PMAGIC = "VGBFRS2";
            CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 2);
            CHECK(find_member(&l, "buffers") && find_member(&l, "TexInfo.txt") && !find_member(&l, "SkeletalAnim/Walk"));
            CHECK(round_trip("bfres2-v1-listing", x.p, x.n, NULL, &c, &r, 40));
            free_listing(&l); free(c.p); free(r.p); free(x.p);
        }
    }
    {   /* version 2 over version 1's files: the same members (external files, buffers; '/' in a name %2F) */
        const ext ex2[] = { { "Sub/Turbo_UBER.bfsha", sh, 0x3333 }, { "textures.bntx", bn.p, bn.n } };
        ptest_buf x = make_bfres(ex2, 2, vb, 0x1800, 0x00050003);
        P = PB2; PMAGIC = "VGBFRS2";
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 3);
        CHECK(round_trip("bfres2-ext", x.p, x.n, NULL, &c, &r, 60));
        CHECK(member_is(&l, &c, "Sub%2FTurbo_UBER.bfsha", sh, 0x3333) && member_is(&l, &c, "textures.bntx", bn.p, bn.n));
        free_listing(&l); free(c.p); free(r.p); free(x.p);
    }
    free(bn.p);
    free(t1); free(t2); free(sh); free(vb);

    for (int i = 1; i < argc; ++i) {
        if (is_magic(argv[i], "BNTX\0\0\0\0")) { P = PT; PMAGIC = "VGBNTX1"; }
        else if (PB2) { P = PB2; PMAGIC = "VGBFRS2"; }
        else { P = PB; PMAGIC = "VGBFRS1"; }
        real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}

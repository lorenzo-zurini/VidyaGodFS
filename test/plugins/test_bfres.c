/* test_bfres.c - the BFRES and BNTX plugins, version 1: a BNTX of three textures (one of no bytes, one with mip levels),
 * a BFRES embedding it beside a shader archive and its buffers, a BFRES without buffers, both BFRES versions seen (0.2,
 * 0.5): members by name, the embedded BNTX's textures through the BNTX plugin over the BFRES's member, round trips bit
 * for bit, no member's bytes in the record; hostile files refused without a crash.
 *
 * Extra arguments are real BFRES or BNTX files (by their magic) to round-trip too (read only), their numbers printed.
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
    free(bn.p);
    free(t1); free(t2); free(sh); free(vb);

    for (int i = 1; i < argc; ++i) {
        if (is_magic(argv[i], "BNTX\0\0\0\0")) { P = PT; PMAGIC = "VGBNTX1"; }
        else { P = PB; PMAGIC = "VGBFRS1"; }
        real_file(argv[i], NULL);
    }
    return PTEST_DONE();
}

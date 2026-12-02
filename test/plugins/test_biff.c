/* test_biff.c - the BIFF and BIFFKEY plugins, version 1 (listed only): a BIF made here (Infinity: file and tileset
 * entries; Aurora: 32-bit types) lists every resource at its bytes, named by index and type; with a KEY beside it the
 * resources take the KEY's resrefs (Infinity's 14-byte and Aurora's 22-byte resource entries), the KEY's BIF found by
 * its resources (preferring the one of the container's size), unnamed resources keep their index names; a KEY that
 * names no BIF that is this one is refused; an entry outside the file is not recognised; damaged BIFs never crash.
 * ERF (V1.0 and V1.1) lists its resources by resref and Aurora type.
 *
 * Extra arguments are real BIFs to list too (read only).
 */
#include "psimple.h"

static const vg_plugin *P, *PK, *PE;

typedef struct res { uint32_t loc, type; const unsigned char *d; size_t n; int tiles; } res;

/* a BIF: header, entries right after it, data after them */
static void make_bif(ptest_buf *b, const res *r, size_t n, int aurora)
{
    memset(b, 0, sizeof *b);
    size_t nf = 0, nt = 0;
    for (size_t i = 0; i < n; ++i) { if (r[i].tiles) ++nt; else ++nf; }
    b_put(b, "BIFFV1  ", 8);
    b_u32(b, (uint32_t)nf);
    b_u32(b, (uint32_t)nt);
    b_u32(b, 20);
    size_t at = 20 + 16 * nf + 20 * nt;
    for (int pass = 0; pass < 2; ++pass) {
        size_t a2 = at;
        for (size_t i = 0; i < n; ++i) {
            if ((r[i].tiles != 0) != pass) { a2 += r[i].n; continue; }
            b_u32(b, r[i].loc);
            b_u32(b, (uint32_t)a2);
            if (pass) { b_u32(b, (uint32_t)(r[i].n / 100)); b_u32(b, 100); b_u16(b, 0x3EB); b_u16(b, 0); }
            else if (aurora) { b_u32(b, (uint32_t)r[i].n); b_u32(b, r[i].type); }
            else { b_u32(b, (uint32_t)r[i].n); b_u16(b, r[i].type); b_u16(b, 0xABCD); }
            a2 += r[i].n;
        }
    }
    for (size_t i = 0; i < n; ++i) b_put(b, r[i].d, r[i].n);
}

typedef struct kres { const char *name; uint32_t type, loc; } kres;

/* a KEY: nb BIFs (sizes), resources; es 14 (Infinity) or 22 (Aurora) */
static void make_key(ptest_buf *b, const uint32_t *sizes, size_t nb, const kres *k, size_t nk, int es)
{
    memset(b, 0, sizeof *b);
    uint32_t hdr = es == 22 ? 64 : 24, bo = hdr, names = bo + 12 * (uint32_t)nb, ro = names + 16 * (uint32_t)nb;
    b_put(b, "KEY V1  ", 8);
    b_u32(b, (uint32_t)nb);
    b_u32(b, (uint32_t)nk);
    b_u32(b, bo);
    b_u32(b, ro);
    b_zeros(b, hdr - 24);
    for (size_t i = 0; i < nb; ++i) { b_u32(b, sizes[i]); b_u32(b, names + 16 * (uint32_t)i); b_u16(b, 16); b_u16(b, 1); }
    for (size_t i = 0; i < nb; ++i) { char nm[32]; snprintf(nm, sizeof nm, "data\\b%u.bif", (unsigned)(i % 100)); b_name(b, nm, 16); }
    for (size_t i = 0; i < nk; ++i) { b_name(b, k[i].name, es == 14 ? 8 : 16); b_u16(b, k[i].type); b_u32(b, k[i].loc); }
}

static int list_key(const unsigned char *a, size_t n, const unsigned char *k, size_t kn, listing *l, char *err)
{
    ptest_mem m, km;
    vg_reader r = ptest_reader(&m, a, n), kr = ptest_reader(&km, k, kn);
    memset(l, 0, sizeof *l);
    l->order_ok = l->parents_ok = 1;
    return PK->list_sides(&r, &kr, ps_collect, l, err, 256);
}

static void case_infinity(void)
{
    unsigned char *t = ps_bytes(6000, 0), *z = ps_bytes(3000, 1);
    res r[] = {
        { 0x00100000, 0x3F4, t, 1000, 0 },           /* 2da */
        { 0x00100001, 0x3ED, t + 1000, 500, 0 },     /* itm */
        { 0x00100002, 0x004, z, 0, 0 },              /* an empty wav */
        { 0x00100003, 0x123, z, 700, 0 },            /* a type none knows */
        { 0x00104000, 0x3EB, z + 700, 1200, 1 },     /* tileset 1: 12 tiles of 100 */
    };
    ptest_buf b;
    make_bif(&b, r, 5, 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_recognise(PK, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.n == 5);
    CHECK(ps_member_is(&L, "000000.2da", b.p, t, 1000));
    CHECK(ps_member_is(&L, "000001.itm", b.p, t + 1000, 500));
    CHECK(ps_member_is(&L, "000002.wav", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "000003.0123", b.p, z, 700));
    CHECK(ps_member_is(&L, "T0000.tis", b.p, z + 700, 1200));
    for (size_t i = 0; i < L.n; ++i) CHECK(L.m[i].where == VG_IN_CONTAINER);
    ps_free_listing(&L);
    /* the KEY: BIF 0 another, BIF 1 this one (its size stated wrongly: found by its resources), BIF 2 this one's size
     * but resources it does not hold */
    uint32_t sizes[] = { 12345, 999, (uint32_t)b.n };
    kres k[] = {
        { "OTHER", 0x3F4, 0x00000009 },
        { "ABCLASRQ", 0x3F4, 0x00100000 },
        { "SW1H01", 0x3ED, 0x00100001 },
        { "EMPTY", 0x004, 0x00100002 },
        { "AR0100", 0x3EB, 0x00104000 },
        { "NOTHERE", 0x3F4, 0x00200009 },
    };
    ptest_buf key;
    make_key(&key, sizes, 3, k, 6, 14);
    CHECK(list_key(b.p, b.n, key.p, key.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.n == 5);
    CHECK(ps_member_is(&L, "ABCLASRQ.2da", b.p, t, 1000));
    CHECK(ps_member_is(&L, "SW1H01.itm", b.p, t + 1000, 500));
    CHECK(ps_member_is(&L, "EMPTY.wav", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "000003.0123", b.p, z, 700));   /* the KEY does not name it */
    CHECK(ps_member_is(&L, "AR0100.tis", b.p, z + 700, 1200));
    ps_free_listing(&L);
    /* two BIFs whose resources it holds: the one of its size wins */
    uint32_t sizes2[] = { 5, (uint32_t)b.n };
    kres k2[] = { { "FIRST", 0x3F4, 0x00000000 }, { "SECOND", 0x3F4, 0x00100000 } };
    ptest_buf key2;
    make_key(&key2, sizes2, 2, k2, 2, 14);
    CHECK(list_key(b.p, b.n, key2.p, key2.n, &L, err) == VG_OK);
    CHECK(ps_find(&L, "SECOND.2da") && !ps_find(&L, "FIRST.2da"));
    ps_free_listing(&L);
    /* a KEY naming nothing here, a KEY that is not one */
    kres k3[] = { { "X", 0x3F4, 0x00000077 } };
    ptest_buf key3;
    make_key(&key3, sizes, 1, k3, 1, 14);
    CHECK(list_key(b.p, b.n, key3.p, key3.n, &L, err) == VG_ERR && strstr(err, "biffkey"));
    ps_free_listing(&L);
    key3.p[0] = 'k';
    CHECK(list_key(b.p, b.n, key3.p, key3.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, 20 + 16 * 4 + 20, 400);
    /* an entry outside the file */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    p32(x + 20 + 16 + 8, 100000);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "outside"));
    ps_free_listing(&L);
    memcpy(x, b.p, b.n);
    x[5] = '2';
    CHECK(ps_recognise(P, x, b.n) == 0);
    free(x);
    free(b.p);
    free(key.p);
    free(key2.p);
    free(key3.p);
    free(t);
    free(z);
}

static void case_aurora(void)
{
    unsigned char *t = ps_bytes(5000, 0);
    res r[] = {
        { 0x00000000, 2017, t, 300, 0 },     /* 2da */
        { 0x00000001, 2009, t + 300, 200, 0 },   /* nss */
        { 0x00000002, 2050, t + 500, 100, 0 },   /* btm (Infinity's ini) */
    };
    ptest_buf b;
    make_bif(&b, r, 3, 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(ps_member_is(&L, "000000.2da", b.p, t, 300));
    CHECK(ps_member_is(&L, "000001.nss", b.p, t + 300, 200));
    CHECK(ps_member_is(&L, "000002.btm", b.p, t + 500, 100));
    ps_free_listing(&L);
    uint32_t sizes[] = { (uint32_t)b.n };
    kres k[] = { { "nw_s0_fireball", 2009, 0x00000001 }, { "classes", 2017, 0x00000000 }, { "classes", 2050, 0x00000002 } };
    ptest_buf key;
    make_key(&key, sizes, 1, k, 3, 22);
    CHECK(list_key(b.p, b.n, key.p, key.n, &L, err) == VG_OK);
    CHECK(ps_member_is(&L, "nw_s0_fireball.nss", b.p, t + 300, 200));
    CHECK(ps_member_is(&L, "classes.2da", b.p, t, 300));
    CHECK(ps_member_is(&L, "classes.btm", b.p, t + 500, 100));
    ps_free_listing(&L);
    free(b.p);
    free(key.p);
    free(t);
}

/* an ERF: V1.0 (16-byte resrefs) or V1.1 (32) */
static void make_erf(ptest_buf *b, const char *magic, int v11, const char *const *names, const uint16_t *types, const unsigned char *const *d, const size_t *n, size_t ne)
{
    memset(b, 0, sizeof *b);
    int rl = v11 ? 32 : 16;
    size_t kl = 160, rlo = kl + (size_t)(rl + 8) * ne, at = rlo + 8 * ne;
    b_put(b, magic, 4);
    b_put(b, v11 ? "V1.1" : "V1.0", 4);
    b_u32(b, 0); b_u32(b, 0); b_u32(b, (uint32_t)ne); b_u32(b, 160); b_u32(b, (uint32_t)kl); b_u32(b, (uint32_t)rlo);
    b_zeros(b, 160 - 32);
    for (size_t i = 0; i < ne; ++i) { b_name(b, names[i], (size_t)rl); b_u32(b, (uint32_t)i); b_u16(b, types[i]); b_u16(b, 0); }
    for (size_t i = 0; i < ne; ++i) { b_u32(b, (uint32_t)at); b_u32(b, (uint32_t)n[i]); at += n[i]; }
    for (size_t i = 0; i < ne; ++i) b_put(b, d[i], n[i]);
}

static void case_erf(void)
{
    unsigned char *t = ps_bytes(4000, 0);
    const char *names[] = { "70_barghest", "70_barghest", "classes", "empty" };
    const uint16_t types[] = { 2002, 2022, 2017, 2010 };
    const unsigned char *d[] = { t, t + 1000, t + 1500, t };
    size_t n[] = { 1000, 500, 2000, 0 };
    for (int v = 0; v < 2; ++v) {
        ptest_buf b;
        make_erf(&b, v ? "MOD " : "HAK ", v, names, types, d, n, 4);
        CHECK(ps_recognise(PE, b.p, b.n) == 1 && ps_recognise(P, b.p, b.n) == 0);
        listing L;
        char err[256] = "";
        CHECK(ps_list(PE, b.p, b.n, &L, err) == VG_OK && L.n == 4);
        CHECK(ps_member_is(&L, "70_barghest.mdl", b.p, t, 1000));
        CHECK(ps_member_is(&L, "70_barghest.txi", b.p, t + 1000, 500));
        CHECK(ps_member_is(&L, "classes.2da", b.p, t + 1500, 2000));
        CHECK(ps_member_is(&L, "empty.ncs", b.p, NULL, 0));
        ps_free_listing(&L);
        ps_hostile_container(PE, b.p, b.n, 160 + 4 * 48, 300);
        p32(b.p + 160 + (size_t)(v ? 40 : 24) * 4 + 8 * 2, 0x7FFFFFF0u);   /* a resource outside the file */
        CHECK(ps_recognise(PE, b.p, b.n) == 0);
        free(b.p);
    }
    free(t);
}

static void real_bif(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    int ok = ps_list(P, a, n, &L, err) == VG_OK;
    CHECK(ok && L.order_ok);
    fprintf(stderr, "  %s: %zu resources %s\n", path, L.n, ok ? "" : err);
    ps_free_listing(&L);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("BIFF", 1);
    PK = vg_plugin_find("BIFFKEY", 1);
    PE = vg_plugin_find("ERF", 1);
    CHECK(P && PK && PE);
    if (!P || !PK || !PE) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && PK->nsides == 1 && PK->list_sides && !PK->decode_sides);
    fprintf(stderr, "an Infinity BIF\n");
    case_infinity();
    fprintf(stderr, "an Aurora BIF\n");
    case_aurora();
    fprintf(stderr, "Aurora ERFs\n");
    case_erf();
    for (int i = 1; i < argc; ++i) real_bif(argv[i]);
    return PTEST_DONE();
}

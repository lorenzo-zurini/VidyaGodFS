/* test_macrsrc.c - the MACRSRC plugin (a Mac resource fork after a Windows program's sections, listed): programs built
 * here with a fork of three types (one with a '/' in its code), named and unnamed resources, a negative id, two
 * references to the same data, and junk after the map as the real files have; the members are the program and every
 * resource's data as ranges of the container; a reference past the data area, a map past the file are not recognised;
 * hostile files never crash.
 *
 * Extra arguments are real programs to list (read only).
 */
#include "ppe.h"

static const vg_plugin *P;

static void b_be16(ptest_buf *b, unsigned v) { b_u8(b, (v >> 8) & 255); b_u8(b, v & 255); }
static void b_be32(ptest_buf *b, uint32_t v) { b_be16(b, v >> 16); b_be16(b, v & 0xffff); }

typedef struct res { const char *type; int id; const char *name; const unsigned char *d; size_t n; int alias; } res;

static size_t build(ptest_buf *a, const res *r, int nr, size_t *fork_at, uint32_t *data_at)
{
    size_t E = ppe_make(a, 2, 1500, NULL);
    *fork_at = E;
    /* the data area */
    ptest_buf d = { 0 };
    for (int i = 0; i < nr; ++i) {
        if (r[i].alias >= 0) { data_at[i] = data_at[r[i].alias]; continue; }
        data_at[i] = (uint32_t)d.n;
        b_be32(&d, (uint32_t)r[i].n); b_put(&d, r[i].d, r[i].n);
    }
    /* the map: types in order of first appearance; resources of a type consecutive in r */
    const char *types[8]; int nt = 0, first[8], cnt[8];
    for (int i = 0; i < nr; ++i) {
        if (nt && strcmp(types[nt - 1], r[i].type) == 0) { cnt[nt - 1]++; continue; }
        types[nt] = r[i].type; first[nt] = i; cnt[nt] = 1; nt++;
    }
    ptest_buf names = { 0 }, refs = { 0 }, m = { 0 };
    size_t tl_n = 2 + 8 * (size_t)nt;
    for (int t = 0; t < nt; ++t)
        for (int k = 0; k < cnt[t]; ++k) {
            const res *x = &r[first[t] + k];
            b_be16(&refs, (unsigned)(x->id & 0xffff));
            if (x->name) { b_be16(&refs, (unsigned)names.n); b_u8(&names, (unsigned)strlen(x->name)); b_put(&names, x->name, strlen(x->name)); }
            else b_be16(&refs, 0xffff);
            b_u8(&refs, 0); b_u8(&refs, data_at[first[t] + k] >> 16); b_be16(&refs, data_at[first[t] + k] & 0xffff); b_be32(&refs, 0);
        }
    b_zeros(&m, 16); b_zeros(&m, 8);
    b_be16(&m, 28); b_be16(&m, (unsigned)(28 + tl_n + refs.n));
    b_be16(&m, (unsigned)nt - 1);
    size_t ro = tl_n;
    for (int t = 0; t < nt; ++t) { b_put(&m, types[t], 4); b_be16(&m, (unsigned)cnt[t] - 1); b_be16(&m, (unsigned)ro); ro += 12 * (size_t)cnt[t]; }
    b_put(&m, refs.p, refs.n); b_put(&m, names.p, names.n);
    b_be32(a, 256); b_be32(a, (uint32_t)(256 + d.n)); b_be32(a, (uint32_t)d.n); b_be32(a, (uint32_t)m.n);
    b_zeros(a, 240);
    b_put(a, d.p, d.n);
    b_put(a, m.p, m.n);
    for (int i = 0; i < 77; ++i) b_u8(a, (unsigned)ps_rnd());   /* junk after the map */
    free(d.p); free(names.p); free(refs.p); free(m.p);
    return E;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MACRSRC", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    unsigned char *a1 = ps_bytes(3000, 1), *a2 = ps_bytes(10, 0), *a3 = ps_bytes(500, 0);
    res r[5] = { { "thng", 128, NULL, a1, 3000, -1 }, { "thng", -16000, "Video Codec", a2, 10, -1 },
                 { "STR#", 1, "names", a3, 500, -1 }, { "a/bc", 5, NULL, a2, 10, -1 }, { "a/bc", 6, NULL, a2, 10, 3 } };
    ptest_buf a;
    size_t F;
    uint32_t da[5];
    size_t E = build(&a, r, 5, &F, da);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(l.n == 3 + 5 + 1);
    CHECK(ps_member_is(&l, "thng/128", a.p, a1, 3000));
    CHECK(ps_member_is(&l, "thng/-16000 Video Codec", a.p, a2, 10));
    CHECK(ps_member_is(&l, "STR#/1 names", a.p, a3, 500));
    CHECK(ps_member_is(&l, "a%2Fbc/5", a.p, a2, 10));
    CHECK(ps_member_is(&l, "a%2Fbc/6", a.p, a2, 10));
    const lmember *x5 = ps_find(&l, "a%2Fbc/5"), *x6 = ps_find(&l, "a%2Fbc/6");
    CHECK(x5 && x6 && x5->at == x6->at);
    CHECK(ps_member_is(&l, "program.dll", a.p, a.p, E));
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 300);
    /* a reference past the data area */
    size_t ref0 = F + 256 + 0;
    (void)ref0;
    unsigned char save[4];
    memcpy(save, a.p + F + 4, 4);
    p32(a.p + F + 4, 0x7f000000);                            /* the map's offset past the file */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    memcpy(a.p + F + 4, save, 4);
    uint32_t moff = (uint32_t)a.p[F + 4] << 24 | (uint32_t)a.p[F + 5] << 16 | (uint32_t)a.p[F + 6] << 8 | a.p[F + 7];
    size_t refs_at = F + moff + 28 + 2 + 8 * 3;
    a.p[refs_at + 5] = 0x7f;                                 /* the first reference's data offset */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[refs_at + 5] = 0;
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    a.p[F + 256] = 0x7f;                                     /* the first resource's length past the data area */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    /* a data fork (a DLS bank) before the resource fork */
    {
        ptest_buf b;
        size_t Fb;
        build(&b, r, 3, &Fb, da);
        size_t Eb = Fb;
        unsigned char *dls = ps_bytes(5000, 1);
        memcpy(dls, "RIFF", 4); p32(dls + 4, 5000 - 8); memcpy(dls + 8, "DLS ", 4);
        ptest_buf x = { 0 };
        b_put(&x, b.p, Eb); b_put(&x, dls, 5000); b_put(&x, b.p + Eb, b.n - Eb);
        CHECK(ps_list(P, x.p, x.n, &l, err) == VG_OK && l.order_ok);
        CHECK(ps_member_is(&l, "datafork.dls", x.p, dls, 5000));
        CHECK(ps_member_is(&l, "thng/128", x.p, a1, 3000));
        ps_free_listing(&l);
        free(x.p); free(b.p); free(dls);
    }
    free(a1); free(a2); free(a3);
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *y = ptest_slurp(argv[i], &n);
        if (!y) continue;
        int ok = ps_list(P, y, n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok);
        fprintf(stderr, "  %s: %zu members %s\n", argv[i], ok ? l.n : 0, ok ? "" : err);
        if (ok) ps_free_listing(&l);
        free(y);
    }
    return PTEST_DONE();
}

/* test_isfile.c - the ISFILE plugin (InstallShield 3 launchers with their files as "FILE" resources, listed). Programs
 * built here: a "FILE" type with files (an IS3Z-looking ARCHIVE.Z, SETUP.EXE, an empty file, one named "stub.exe")
 * beside an icon; the members are each file by its resource's name and "stub.exe", every other byte (the length words
 * among them), so the members cover the file exactly, in path order. Not recognised: no "FILE" type, a length word that
 * is not the leaf's size less 4, a name in two languages, a name a path part cannot take. Hostile files never crash.
 *
 * Extra arguments are real programs to list (read only), their members printed.
 */
#include "psimple.h"

static const vg_plugin *P;

/* (psimple's order_ok also asks one extent a member; the stub here has several) */
static int sorted(const listing *l)
{
    for (size_t i = 1; i < l->n; ++i) if (strcmp(l->m[i - 1].path, l->m[i].path) >= 0) return 0;
    return 1;
}

#define TEXT_RVA 0x1000u
#define RSRC_RVA 0x2000u

static size_t make_pe(ptest_buf *b, const ptest_buf *rs, uint32_t rsrc_dir_n)
{
    memset(b, 0, sizeof *b);
    const size_t traw = 0x200, rraw = (rs->n + 0x1ff) & ~(size_t)0x1ff;
    b_u8(b, 'M'); b_u8(b, 'Z'); b_zeros(b, 58); b_u32(b, 64);
    b_put(b, "PE\0\0", 4);
    b_u16(b, 0x14c); b_u16(b, 2); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0); b_u16(b, 224); b_u16(b, 0x102);
    b_u16(b, 0x10b); b_zeros(b, 90); b_u32(b, 16);
    for (int i = 0; i < 16; ++i) {
        if (i == 2) { b_u32(b, RSRC_RVA); b_u32(b, rsrc_dir_n); }
        else { b_u32(b, 0); b_u32(b, 0); }
    }
    b_put(b, ".text\0\0\0", 8); b_u32(b, 0x100); b_u32(b, TEXT_RVA); b_u32(b, (uint32_t)traw); b_u32(b, 0x400); b_zeros(b, 16);
    b_put(b, ".rsrc\0\0\0", 8); b_u32(b, (uint32_t)rs->n); b_u32(b, RSRC_RVA); b_u32(b, (uint32_t)rraw); b_u32(b, (uint32_t)(0x400 + traw)); b_zeros(b, 16);
    b_zeros(b, 0x400 - b->n);
    for (size_t k = 0; k < traw; ++k) b_u8(b, (unsigned)"code"[k % 4] ^ (unsigned)(k >> 5));
    b_put(b, rs->p, rs->n); b_zeros(b, rraw - rs->n);
    return 0x400 + traw;
}

/* a resource tree of two types: an icon (type 3, id 1) and the named type `tname` with files (name, data, n; the
 * data written as u32 n + lendelta, then the bytes); lang2: the first file in a second language too */
typedef struct rf { const char *name; const unsigned char *d; size_t n; } rf;

static void put32(ptest_buf *b, size_t at, uint32_t v) { p32(b->p + at, v); }
static void name_at(ptest_buf *rs, size_t fix, const char *s)
{
    put32(rs, fix, 0x80000000u | (uint32_t)rs->n);
    size_t l = strlen(s);
    b_u16(rs, (unsigned)l);
    for (size_t k = 0; k < l; ++k) b_u16(rs, (unsigned char)s[k]);
}

static void make_rsrc(ptest_buf *rs, const char *tname, const rf *F, int n, int lendelta, int lang2, uint32_t *dir_n)
{
    memset(rs, 0, sizeof *rs);
    unsigned char icon[200];
    memset(icon, 0x22, sizeof icon);
    b_zeros(rs, 16); rs->p[12] = 1; rs->p[14] = 1;            /* root: one named type, one id type */
    size_t root = rs->n; b_zeros(rs, 16);
    /* the named type's directory */
    put32(rs, root + 4, 0x80000000u | (uint32_t)rs->n);
    size_t d1 = rs->n; b_zeros(rs, 16); rs->p[d1 + 12] = (unsigned char)n;
    size_t e1 = rs->n; b_zeros(rs, 8 * (size_t)n);
    size_t leafde[40]; int nleaf = 0;
    for (int k = 0; k < n; ++k) {
        put32(rs, e1 + 8 * k + 4, 0x80000000u | (uint32_t)rs->n);
        const int nl = (lang2 && k == 0) ? 2 : 1;
        size_t d2 = rs->n; b_zeros(rs, 16); rs->p[d2 + 14] = (unsigned char)nl;
        size_t e2 = rs->n; b_zeros(rs, 8 * (size_t)nl);
        for (int j = 0; j < nl; ++j) { put32(rs, e2 + 8 * j, 1033 + j); leafde[nleaf++] = e2 + 8 * j; }
    }
    /* the icon type */
    put32(rs, root + 8, 3); put32(rs, root + 12, 0x80000000u | (uint32_t)rs->n);
    size_t d3 = rs->n; b_zeros(rs, 16); rs->p[d3 + 14] = 1;
    size_t e3 = rs->n; b_zeros(rs, 8); put32(rs, e3, 1); put32(rs, e3 + 4, 0x80000000u | (uint32_t)rs->n);
    size_t d4 = rs->n; b_zeros(rs, 16); rs->p[d4 + 14] = 1;
    size_t e4 = rs->n; b_zeros(rs, 8); put32(rs, e4, 1033); leafde[nleaf++] = e4;
    /* data entries */
    size_t de[40];
    for (int i = 0; i < nleaf; ++i) { put32(rs, leafde[i] + 4, (uint32_t)rs->n); de[i] = rs->n; b_zeros(rs, 16); }
    name_at(rs, root, tname);
    for (int k = 0; k < n; ++k) name_at(rs, e1 + 8 * k, F[k].name);
    *dir_n = (uint32_t)rs->n;
    int li = 0;
    for (int k = 0; k < n; ++k) {
        const int nl = (lang2 && k == 0) ? 2 : 1;
        for (int j = 0; j < nl; ++j, ++li) {
            b_zeros(rs, ((rs->n + 3) & ~(size_t)3) - rs->n);
            put32(rs, de[li], RSRC_RVA + (uint32_t)rs->n); put32(rs, de[li] + 4, (uint32_t)(F[k].n + 4));
            b_u32(rs, (uint32_t)((int)F[k].n + lendelta));
            b_put(rs, F[k].d, F[k].n);
        }
    }
    b_zeros(rs, ((rs->n + 3) & ~(size_t)3) - rs->n);
    put32(rs, de[li], RSRC_RVA + (uint32_t)rs->n); put32(rs, de[li] + 4, sizeof icon);
    b_put(rs, icon, sizeof icon);
}

static void case_files(void)
{
    unsigned char *arc = ps_bytes(9000, 1), *ex = ps_bytes(3000, 1), *ins = ps_bytes(1200, 0), *sb = ps_bytes(50, 1);
    memcpy(arc, "\x13\x5d\x65\x8c", 4);
    rf F[5] = { { "ARCHIVE.Z", arc, 9000 }, { "SETUP.EXE", ex, 3000 }, { "SETUP.INS", ins, 1200 }, { "EMPTY.TXT", NULL, 0 }, { "stub.exe", sb, 50 } };
    ptest_buf rs, a;
    uint32_t dn;
    make_rsrc(&rs, "FILE", F, 5, 0, 0, &dn);
    make_pe(&a, &rs, dn);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    const int lr = ps_list(P, a.p, a.n, &l, err);
    CHECK(lr == VG_OK && sorted(&l) && l.n == 6);
    CHECK(ps_member_is(&l, "ARCHIVE.Z", a.p, arc, 9000));
    CHECK(ps_member_is(&l, "SETUP.EXE", a.p, ex, 3000));
    CHECK(ps_member_is(&l, "SETUP.INS", a.p, ins, 1200));
    CHECK(ps_member_is(&l, "EMPTY.TXT", a.p, NULL, 0));
    CHECK(ps_member_is(&l, "stub.exe~2", a.p, sb, 50));
    const lmember *st = ps_find(&l, "stub.exe");
    uint64_t tot = 0;
    for (size_t i = 0; i < l.n; ++i) tot += l.m[i].size;
    CHECK(st && st->nx >= 5 && tot == a.n);   /* the members cover the program exactly */
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, 0x800, 300);
    free(a.p); free(rs.p);
    /* a length word one off: not recognised */
    make_rsrc(&rs, "FILE", F, 3, 1, 0, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    /* another type name: not recognised */
    make_rsrc(&rs, "FILES", F, 3, 0, 0, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    /* a name in two languages: not recognised */
    make_rsrc(&rs, "FILE", F, 3, 0, 1, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    /* a name a path part cannot take */
    rf G[2] = { { "DATA\\X.Z", arc, 9000 }, { "SETUP.EXE", ex, 3000 } };
    make_rsrc(&rs, "FILE", G, 2, 0, 0, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    /* a file named "stub.exe~2" (the name a file "stub.exe" takes): not recognised */
    rf H[2] = { { "stub.exe~2", arc, 9000 }, { "SETUP.EXE", ex, 3000 } };
    make_rsrc(&rs, "FILE", H, 2, 0, 0, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    /* a single file */
    make_rsrc(&rs, "FILE", F + 1, 1, 0, 0, &dn); make_pe(&a, &rs, dn);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2 && ps_member_is(&l, "SETUP.EXE", a.p, ex, 3000));
    ps_free_listing(&l);
    free(a.p); free(rs.p);
    free(arc); free(ex); free(ins); free(sb);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ISFILE", 1);
    CHECK(P != NULL && P->nsides == 0 && P->list != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    case_files();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        listing l;
        char err[256] = "";
        int ok = ps_list(P, x, n, &l, err) == VG_OK;
        CHECK(ok && sorted(&l));
        fprintf(stderr, "  %s: %zu members%s%s\n", argv[i], ok ? l.n : 0, ok ? "" : ": ", ok ? "" : err);
        if (ok) {
            uint64_t tot = 0;
            for (size_t k = 0; k < l.n; ++k) { fprintf(stderr, "    %s %llu (%zu extents)\n", l.m[k].path, (unsigned long long)l.m[k].size, l.m[k].nx); tot += l.m[k].size; }
            CHECK(tot == n);
            ps_free_listing(&l);
        }
        free(x);
    }
    return PTEST_DONE();
}

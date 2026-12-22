/* test_peappend.c - the PEAPPEND plugin (programs carrying whole files, listed): a .NET single-file bundle (manifest
 * major 6 and major 1), Unreal Engine 3 redistributable parts (a signed program and a zip archive after "UDK" tags, then
 * the outer signature) and a Bink video with zeros after it are built here; the members are the files as ranges of the
 * container; a compressed bundle file, a part with no known file after its tag, a non-zero byte after the video are not
 * recognised; hostile files never crash.
 *
 * Extra arguments are real programs to list (read only).
 */
#include "ppe.h"

static const vg_plugin *P;
static const unsigned char NETSIG[32] = { 0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                                          0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae };

static void b_u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }
static void b_str(ptest_buf *b, const char *s) { b_u8(b, (unsigned)strlen(s)); b_put(b, s, strlen(s)); }

static void case_net(int major, int compressed)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 2, 3000, NULL);
    size_t sig = 0x400 + 100;                               /* in the first section */
    memcpy(a.p + sig, NETSIG, 32);
    unsigned char *d1 = ps_bytes(5000, 1), *d2 = ps_bytes(300, 0);
    size_t o1 = (a.n + 15) & ~(size_t)15;
    b_zeros(&a, o1 - a.n); b_put(&a, d1, 5000);
    size_t o2 = a.n; b_put(&a, d2, 300);
    size_t m = a.n;
    b_u32(&a, (uint32_t)major); b_u32(&a, 0); b_u32(&a, 2); b_str(&a, "abcDEF123456");
    if (major >= 2) { b_u64(&a, 0); b_u64(&a, 0); b_u64(&a, o2); b_u64(&a, 300); b_u64(&a, 0); }
    b_u64(&a, o1); b_u64(&a, 5000); if (major >= 6) b_u64(&a, compressed ? 4000 : 0); b_u8(&a, 1); b_str(&a, "lib\\Game.dll");
    b_u64(&a, o2); b_u64(&a, 300); if (major >= 6) b_u64(&a, 0); b_u8(&a, 4); b_str(&a, "Game.runtimeconfig.json");
    p32(a.p + sig - 8, (uint32_t)m); p32(a.p + sig - 4, 0);
    listing l;
    char err[256] = "";
    if (compressed) { CHECK(ps_recognise(P, a.p, a.n) == 0); free(a.p); free(d1); free(d2); return; }
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
    CHECK(ps_member_is(&l, "lib/Game.dll", a.p, d1, 5000));
    CHECK(ps_member_is(&l, "Game.runtimeconfig.json", a.p, d2, 300));
    CHECK(ps_member_is(&l, "apphost.exe", a.p, a.p, o1));
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    (void)E;
    free(a.p); free(d1); free(d2);
}

static void case_ue3(void)
{
    ptest_buf a, in;
    size_t E = ppe_make(&a, 2, 2000, NULL);
    size_t inner = ppe_make(&in, 1, 900, NULL);
    unsigned char *sigb = ps_bytes(300, 1);
    ppe_set_cert(&in, (uint32_t)inner, 300); b_put(&in, sigb, 300);
    b_put(&a, "UDKNativ", 8); size_t at1 = a.n; b_put(&a, in.p, in.n);
    /* a zip: one stored file, its central directory, its end record */
    b_put(&a, "UDKRedis", 8); size_t z = a.n;
    unsigned char lh[30] = { 'P', 'K', 3, 4, 20 };
    p32(lh + 18, 5); p32(lh + 22, 5); lh[26] = 1;
    b_put(&a, lh, 30); b_u8(&a, 'x'); b_put(&a, "hello", 5);
    size_t cd = a.n;
    unsigned char ch[46] = { 'P', 'K', 1, 2, 20, 0, 20 };
    p32(ch + 20, 5); p32(ch + 24, 5); ch[28] = 1;
    b_put(&a, ch, 46); b_u8(&a, 'x');
    unsigned char eo[22] = { 'P', 'K', 5, 6 };
    eo[8] = eo[10] = 1; p32(eo + 12, 47); p32(eo + 16, (uint32_t)(cd - z));
    b_put(&a, eo, 22);
    size_t zn = a.n - z;
    b_zeros(&a, (8 - a.n % 8) % 8);
    ppe_set_cert(&a, (uint32_t)a.n, 200);
    b_put(&a, sigb, 200);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3 && l.order_ok);
    CHECK(ps_member_is(&l, "UDKNativ.exe", a.p, in.p, in.n));
    CHECK(ps_member_is(&l, "UDKRedis.zip", a.p, a.p + z, zn));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    (void)at1;
    ps_hostile_container(P, a.p, a.n, a.n, 150);
    p32(a.p + z + 30 + 1 + 5 + 46 + 1 + 16, (uint32_t)(cd - z - 1));   /* the central directory's offset: no zip start there */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(in.p); free(sigb);
}

static void case_bink(void)
{
    ptest_buf a;
    size_t E = ppe_make(&a, 3, 1000, NULL);
    unsigned char *v = ps_bytes(20000, 1);
    memcpy(v, "BIKi", 4); p32(v + 4, 20000 - 8);
    b_put(&a, v, 20000); b_zeros(&a, 472);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    CHECK(ps_member_is(&l, "movie.bik", a.p, v, 20000));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    a.p[a.n - 3] = 1;
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
    /* a DLS sound bank in the same place */
    E = ppe_make(&a, 1, 800, NULL);
    memcpy(v, "RIFF", 4); p32(v + 4, 20000 - 8); memcpy(v + 8, "DLS ", 4);
    b_put(&a, v, 20000);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    CHECK(ps_member_is(&l, "data.dls", a.p, v, 20000));
    ps_free_listing(&l);
    free(a.p); free(v);
}

static void case_popcap(void)
{
    ptest_buf a, in;
    size_t E = ppe_make(&a, 2, 1500, NULL);
    size_t inner = ppe_make(&in, 2, 3000, NULL);
    unsigned char *sigb = ps_bytes(700, 1);
    ppe_set_cert(&in, (uint32_t)inner, 700); b_put(&in, sigb, 700);
    b_put(&a, "!popcapdrmprotect!", 18); b_zeros(&a, 400);
    b_put(&a, in.p, in.n);
    b_put(&a, "!popcapdrmprotend!", 18); b_zeros(&a, 4);
    ppe_set_cert(&a, (uint32_t)a.n, 500); b_put(&a, sigb, 500);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    CHECK(ps_member_is(&l, "game.exe", a.p, in.p, in.n));
    CHECK(ps_member_is(&l, "stub.exe", a.p, a.p, E));
    ps_free_listing(&l);
    ps_hostile_container(P, a.p, a.n, a.n, 100);
    a.p[E + 418 + in.n + 18 + 2] = 1;                        /* a byte after the end marker that is not zero */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[E + 418 + in.n + 18 + 2] = 0;
    a.p[E + 418 + in.n + 3] = 'X';                           /* the end marker */
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(in.p); free(sigb);
}

/* version 2: a stub whose RT_RCDATA resource begins a whole program that runs to the section's end (AMD's
 * amdcpusetup.exe), the resource's size field saying 32; then the stub's signature */
static void case_rcprog(void)
{
    const vg_plugin *P2 = vg_plugin_find("PEAPPEND", 2);
    CHECK(P2 != NULL);
    if (!P2) return;
    ptest_buf inner;
    ppe_make(&inner, 2, 900, NULL);
    for (int k = 0; k < 3000; ++k) b_u8(&inner, (unsigned)(k * 13 + 5));   /* (the inner program's own overlay) */
    /* the stub: .text, then .rsrc at RVA 0x2000 (raw 0x600): root -> type 10 -> id 101 -> lang 1033 -> data */
    ptest_buf a = { 0 };
    const size_t rsraw = 0x600, dat = 0x80, rsn = (dat + inner.n + 0x1ff) & ~(size_t)0x1ff;
    b_u8(&a, 'M'); b_u8(&a, 'Z'); b_zeros(&a, 58); b_u32(&a, 64);
    b_put(&a, "PE\0\0", 4);
    b_u16(&a, 0x14c); b_u16(&a, 2); b_u32(&a, 0); b_u32(&a, 0); b_u32(&a, 0); b_u16(&a, 224); b_u16(&a, 0x102);
    b_u16(&a, 0x10b); b_zeros(&a, 90); b_u32(&a, 16);
    for (int i = 0; i < 16; ++i) {
        if (i == 2) { b_u32(&a, 0x2000); b_u32(&a, 0x80); }
        else if (i == 4) { b_u32(&a, (uint32_t)(rsraw + rsn)); b_u32(&a, 64); }
        else { b_u32(&a, 0); b_u32(&a, 0); }
    }
    b_put(&a, ".text\0\0\0", 8); b_u32(&a, 0x100); b_u32(&a, 0x1000); b_u32(&a, 0x200); b_u32(&a, 0x400); b_zeros(&a, 16);
    b_put(&a, ".rsrc\0\0\0", 8); b_u32(&a, (uint32_t)(dat + 32)); b_u32(&a, 0x2000); b_u32(&a, (uint32_t)rsn); b_u32(&a, (uint32_t)rsraw); b_zeros(&a, 16);
    b_zeros(&a, 0x400 - a.n);
    for (int k = 0; k < 0x200; ++k) b_u8(&a, (unsigned)"stub"[k % 4]);
    size_t r0 = a.n;
    /* root at 0: 1 id entry (10) -> dir at 0x18; there 1 id entry (101) -> dir at 0x30; there 1 (1033) -> data entry at 0x48 */
    b_zeros(&a, 12); b_u16(&a, 0); b_u16(&a, 1); b_u32(&a, 10); b_u32(&a, 0x80000018u);
    b_zeros(&a, 12); b_u16(&a, 0); b_u16(&a, 1); b_u32(&a, 101); b_u32(&a, 0x80000030u);
    b_zeros(&a, 12); b_u16(&a, 0); b_u16(&a, 1); b_u32(&a, 1033); b_u32(&a, 0x48);
    b_u32(&a, (uint32_t)(0x2000 + dat)); b_u32(&a, 32); b_u32(&a, 0); b_u32(&a, 0);
    b_zeros(&a, r0 + dat - a.n);
    b_put(&a, inner.p, inner.n);
    b_zeros(&a, r0 + rsn - a.n);
    b_put(&a, "SIGNATURE-BYTES-SIGNATURE-BYTES-SIGNATURE-BYTES-SIGNATURE-BYTES!", 64);
    CHECK(ps_recognise(P, a.p, a.n) == 0 && ps_recognise(P2, a.p, a.n) == 1);
    listing l; char err[256] = "";
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    const lmember *m = ps_find(&l, "program.exe");
    CHECK(m && m->at == r0 + dat && m->size == rsn - dat && memcmp(a.p + m->at, inner.p, inner.n) == 0);
    CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == r0 + dat);
    ps_free_listing(&l);
    ps_hostile_container(P2, a.p, a.n, a.n, 150);
    /* MZ but no PE header behind it, then no MZ at all: not this kind */
    a.p[r0 + dat + 64] = 'Q';
    CHECK(ps_recognise(P2, a.p, a.n) == 0);
    a.p[r0 + dat + 64] = 'P';
    a.p[r0 + dat] = 'X';
    CHECK(ps_recognise(P2, a.p, a.n) == 0);
    free(a.p); free(inner.p);
}

/* version 3 (arc-rulings): the same stub, its resource NAMED "HELPER_EXE" and (sized) its size field the inner program's
 * size (Inno Setup's setup.e32): version 3 lists it at that size by its name, version 2 still to the section's end; not
 * sized (32, AMD's case), version 3 lists as version 2 */
static void case_rcprog3(int sized)
{
    const vg_plugin *P2 = vg_plugin_find("PEAPPEND", 2), *P3 = vg_plugin_find("PEAPPEND", 3);
    CHECK(P2 != NULL && P3 != NULL);
    if (!P2 || !P3) return;
    ptest_buf inner;
    ppe_make(&inner, 2, 900, NULL);
    for (int k = 0; k < 3000; ++k) b_u8(&inner, (unsigned)(k * 13 + 5));   /* (the inner program's own overlay) */
    /* the stub: .text, then .rsrc at RVA 0x2000 (raw 0x600): root -> type 10 -> id 101 -> lang 1033 -> data */
    ptest_buf a = { 0 };
    const size_t rsraw = 0x600, dat = 0x80, rsn = (dat + inner.n + 0x1ff) & ~(size_t)0x1ff;
    b_u8(&a, 'M'); b_u8(&a, 'Z'); b_zeros(&a, 58); b_u32(&a, 64);
    b_put(&a, "PE\0\0", 4);
    b_u16(&a, 0x14c); b_u16(&a, 2); b_u32(&a, 0); b_u32(&a, 0); b_u32(&a, 0); b_u16(&a, 224); b_u16(&a, 0x102);
    b_u16(&a, 0x10b); b_zeros(&a, 90); b_u32(&a, 16);
    for (int i = 0; i < 16; ++i) {
        if (i == 2) { b_u32(&a, 0x2000); b_u32(&a, 0x80); }
        else if (i == 4) { b_u32(&a, (uint32_t)(rsraw + rsn)); b_u32(&a, 64); }
        else { b_u32(&a, 0); b_u32(&a, 0); }
    }
    b_put(&a, ".text\0\0\0", 8); b_u32(&a, 0x100); b_u32(&a, 0x1000); b_u32(&a, 0x200); b_u32(&a, 0x400); b_zeros(&a, 16);
    b_put(&a, ".rsrc\0\0\0", 8); b_u32(&a, (uint32_t)(dat + 32)); b_u32(&a, 0x2000); b_u32(&a, (uint32_t)rsn); b_u32(&a, (uint32_t)rsraw); b_zeros(&a, 16);
    b_zeros(&a, 0x400 - a.n);
    for (int k = 0; k < 0x200; ++k) b_u8(&a, (unsigned)"stub"[k % 4]);
    size_t r0 = a.n;
    /* root at 0: 1 id entry (10) -> dir at 0x18; there 1 id entry (101) -> dir at 0x30; there 1 (1033) -> data entry at 0x48 */
    b_zeros(&a, 12); b_u16(&a, 0); b_u16(&a, 1); b_u32(&a, 10); b_u32(&a, 0x80000018u);
    b_zeros(&a, 12); b_u16(&a, 1); b_u16(&a, 0); b_u32(&a, 0x80000058u); b_u32(&a, 0x80000030u);
    b_zeros(&a, 12); b_u16(&a, 0); b_u16(&a, 1); b_u32(&a, 1033); b_u32(&a, 0x48);
    b_u32(&a, (uint32_t)(0x2000 + dat)); b_u32(&a, sized ? (uint32_t)inner.n : 32u); b_u32(&a, 0); b_u32(&a, 0);
    b_u16(&a, 10); for (const char *q = "HELPER_EXE"; *q; ++q) b_u16(&a, (unsigned)*q);
    b_zeros(&a, r0 + dat - a.n);
    b_put(&a, inner.p, inner.n);
    b_zeros(&a, r0 + rsn - a.n);
    b_put(&a, "SIGNATURE-BYTES-SIGNATURE-BYTES-SIGNATURE-BYTES-SIGNATURE-BYTES!", 64);
    CHECK(ps_recognise(P, a.p, a.n) == 0 && ps_recognise(P2, a.p, a.n) == 1 && ps_recognise(P3, a.p, a.n) == 1);
    listing l; char err[256] = "";
    CHECK(ps_list(P2, a.p, a.n, &l, err) == VG_OK && l.n == 2 && ps_find(&l, "program.exe") && ps_find(&l, "program.exe")->size == rsn - dat);
    ps_free_listing(&l);
    CHECK(ps_list(P3, a.p, a.n, &l, err) == VG_OK && l.n == 2);
    const lmember *m = ps_find(&l, sized ? "HELPER_EXE.exe" : "program.exe");
    CHECK(m && m->at == r0 + dat && m->size == (sized ? inner.n : rsn - dat) && memcmp(a.p + m->at, inner.p, inner.n) == 0);
    CHECK(ps_find(&l, "stub.exe") && ps_find(&l, "stub.exe")->size == r0 + dat);
    ps_free_listing(&l);
    if (sized) {
        /* a size short of the program's own sections: not sized by its resource, so to the section's end */
        size_t at = r0 + 0x48 + 4;
        a.p[at] = 0x20; a.p[at + 1] = 0; a.p[at + 2] = 0; a.p[at + 3] = 0;
        CHECK(ps_list(P3, a.p, a.n, &l, err) == VG_OK && ps_find(&l, "program.exe") && !ps_find(&l, "HELPER_EXE.exe"));
        ps_free_listing(&l);
        a.p[at] = (unsigned char)inner.n; a.p[at + 1] = (unsigned char)(inner.n >> 8); a.p[at + 2] = (unsigned char)(inner.n >> 16);
        ps_hostile_container(P3, a.p, a.n, a.n, 150);
    }
    /* MZ but no PE header behind it, then no MZ at all: not this kind */
    a.p[r0 + dat + 64] = 'Q';
    CHECK(ps_recognise(P2, a.p, a.n) == 0 && ps_recognise(P3, a.p, a.n) == 0);
    a.p[r0 + dat + 64] = 'P';
    a.p[r0 + dat] = 'X';
    CHECK(ps_recognise(P2, a.p, a.n) == 0 && ps_recognise(P3, a.p, a.n) == 0);
    free(a.p); free(inner.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PEAPPEND", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    case_net(6, 0);
    case_net(1, 0);
    case_rcprog();
    case_rcprog3(1);
    case_rcprog3(0);
    case_net(2, 0);
    case_net(6, 1);
    case_ue3();
    case_bink();
    case_popcap();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *x = ptest_slurp(argv[i], &n);
        if (!x) continue;
        listing l;
        char err[256] = "";
        int ok = ps_list(P, x, n, &l, err) == VG_OK;
        CHECK(ok && l.order_ok);
        fprintf(stderr, "  %s: %zu members %s\n", argv[i], ok ? l.n : 0, ok ? "" : err);
        if (ok) ps_free_listing(&l);
        free(x);
    }
    return PTEST_DONE();
}

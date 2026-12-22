/* test_petite.c - the PETITE plugin and the petlz codec. Programs are built here: a PE with a ".petite" section, a stub
 * holding Petite 2's first-stage code shape (its "mov eax, <stub>", the table's "lea edx, [eax + disp]", the decoder's
 * constants and literal loop), a table of blocks, and the blocks' streams written by a greedy Petite LZ encoder of our own
 * (literals XOR-ed with the bytes still to make; new offsets past both bounds; the last offset again; a block of 50000
 * bytes or more with 8 offset bits). Each decodes and is made again bit for bit; its members are the blocks. A stream the
 * ops do not make is kept; another stub's constants are not recognised; damage never crashes.
 *
 * Extra arguments are real packed programs: each is decoded and made again bit for bit. */
#include "ppe.h"
#include "petlz.h"

static const vg_plugin *P;

/* ---- a Petite LZ writer ---- */
typedef struct pw { ptest_buf o; size_t wat; uint32_t w; int wn; } pw;
static void pw_bit(pw *e, unsigned b)
{
    if (e->wn == 0) { e->wat = e->o.n; b_u32(&e->o, 0); e->w = 0; }
    e->w = e->w << 1 | (b & 1u);
    if (++e->wn == 32) { p32(e->o.p + e->wat, e->w); e->wn = 0; }
}
static void pw_gamma(pw *e, uint32_t g)
{
    int k = 31;
    while (!(g >> k)) k--;
    for (int i = k - 1; i >= 0; --i) { pw_bit(e, g >> i); pw_bit(e, i != 0); }
}
static void pw_encode(ptest_buf *out, const unsigned char *d, size_t n)
{
    pw e;
    memset(&e, 0, sizeof e);
    unsigned nb = n < 50000 ? 5 : 8;
    uint32_t t1 = n < 50000 ? 0x3A0 : 0x500, t2 = n < 50000 ? 0x3FA0 : 0x7D00, last = 1;
    b_u8(&e.o, d[0] ^ (unsigned)(n & 0xff));
    for (size_t p = 1; p < n;) {
        size_t best = 0, bo = 0;
        for (size_t off = 1; off <= p && off <= 0x9000; ++off) {
            size_t l = 0;
            while (p + l < n && d[p + l - off] == d[p + l] && l < 400) l++;
            if (l > best || (l == best && l && off == last)) { best = l; bo = off; }
        }
        uint32_t extra = bo == last ? 0 : 1 + (bo > t1) + (bo > t2);
        if (best < extra + 1 || best == 0) { pw_bit(&e, 0); b_u8(&e.o, d[p] ^ (unsigned)((n - p) & 0xff)); p++; continue; }
        pw_bit(&e, 1);
        if (bo == last) pw_gamma(&e, 2);
        else {
            uint32_t v = (uint32_t)bo - 1;
            pw_gamma(&e, (v >> nb) + 3);
            for (int i = (int)nb - 1; i >= 0; --i) pw_bit(&e, v >> i);
            last = (uint32_t)bo;
        }
        uint32_t len = (uint32_t)best - extra;
        if (len >= 1 && len <= 3) { pw_bit(&e, len >> 1); pw_bit(&e, len & 1); }
        else { pw_bit(&e, 0); pw_bit(&e, 0); pw_gamma(&e, len - 2); }
        p += best;
    }
    if (e.wn) { p32(e.o.p + e.wat, e.w << (32 - e.wn)); }
    *out = e.o;
}

/* ---- a packed program ---- */
static unsigned char B1[3000], B2[60000], B3[700];
static const unsigned char CONSTS[] = { 0x81, 0xFB, 0x50, 0xC3, 0x00, 0x00, 0x73, 0x0E, 0x6A, 0x05, 0x68, 0x60, 0xC0, 0xFF, 0xFF, 0x68, 0x60,
                                        0xFC, 0xFF, 0xFF, 0xEB, 0x0C, 0x6A, 0x08, 0x68, 0x00, 0x83, 0xFF, 0xFF, 0x68, 0x00, 0xFB, 0xFF, 0xFF };
static const unsigned char LITLOOP[] = { 0x6A, 0xFF, 0x33, 0xD2, 0x33, 0xC9, 0xA4, 0x30, 0x5F, 0xFF, 0x4B, 0x7E };

/* sections: 0 data (RVA 0x1000, raw 0x400: the streams), 1 ".petite" (RVA 0x40000, raw 0), 2 the stub (RVA 0x41000) */
static void make(ptest_buf *a, int damage)
{
    ptest_buf s[3];
    pw_encode(&s[0], B1, sizeof B1); pw_encode(&s[1], B2, sizeof B2); pw_encode(&s[2], B3, sizeof B3);
    if (damage == 2) s[1].p[s[1].n / 2] ^= 0x10;   /* a stream the ops still make (bytes change, not the parse) or refused */
    memset(a, 0, sizeof *a);
    ptest_buf data = { 0 };
    uint32_t src[3];
    for (int i = 0; i < 3; ++i) { src[i] = 0x1000 + (uint32_t)data.n; b_put(&data, s[i].p, s[i].n); while (data.n % 4) b_u8(&data, 0); }
    while (data.n % 0x200) b_u8(&data, 0);
    ptest_buf stub = { 0 };
    b_u8(&stub, 0xB8); b_u32(&stub, 0x10041000);   /* mov eax, the stub's address */
    b_put(&stub, "\x60\x50", 2);
    b_u8(&stub, 0x8D); b_u8(&stub, 0x90); b_u32(&stub, 0x200); b_put(&stub, "\x8B\x0A\x85\xC9", 4);
    b_put(&stub, damage == 1 ? (const unsigned char *)"\x81\xFB\x40\x9C\x00\x00" : CONSTS, damage == 1 ? 6 : sizeof CONSTS);
    b_put(&stub, LITLOOP, sizeof LITLOOP);
    while (stub.n < 0x200) b_u8(&stub, 0x90);
    const unsigned char *bd[3] = { B1, B2, B3 };
    const uint32_t dst[3] = { 0x1000, 0x2000, 0x40000 }, sz[3] = { sizeof B1, sizeof B2, sizeof B3 };
    (void)bd;
    for (int i = 0; i < 3; ++i) { b_u32(&stub, src[i]); b_u32(&stub, sz[i]); b_u32(&stub, dst[i]); b_u32(&stub, 0x1234); b_u32(&stub, (uint32_t)(s[i].n + 3) / 4); }
    b_zeros(&stub, 20);
    while (stub.n % 0x200) b_u8(&stub, 0);
    /* the PE: three sections */
    b_u8(a, 'M'); b_u8(a, 'Z'); b_zeros(a, 58); b_u32(a, 64);
    b_put(a, "PE\0\0", 4);
    b_u16(a, 0x14c); b_u16(a, 3); b_u32(a, 0); b_u32(a, 0); b_u32(a, 0); b_u16(a, 224); b_u16(a, 0x2102);
    b_u16(a, 0x10b); b_zeros(a, 14); b_u32(a, 0x41000); b_zeros(a, 8); b_u32(a, 0x10000000); b_zeros(a, 60); b_u32(a, 16); b_zeros(a, 128);
    const char *nm[3] = { "", ".petite", "" };
    uint32_t va[3] = { 0x1000, 0x40000, 0x41000 }, vs[3] = { 0x3F000, 0x1000, 0x1000 }, rs[3] = { (uint32_t)data.n, 0, (uint32_t)stub.n },
             rp[3] = { 0x400, 0, (uint32_t)(0x400 + data.n) };
    for (int i = 0; i < 3; ++i) {
        char n8[8] = { 0 }; memcpy(n8, nm[i], strlen(nm[i]));
        b_put(a, n8, 8); b_u32(a, vs[i]); b_u32(a, va[i]); b_u32(a, rs[i]); b_u32(a, rp[i]); b_zeros(a, 12); b_u32(a, 0xE0000060);
    }
    while (a->n < 0x400) b_u8(a, 0);
    b_put(a, data.p, data.n);
    b_put(a, stub.p, stub.n);
    for (int i = 0; i < 3; ++i) free(s[i].p);
    free(data.p); free(stub.p);
}

static void cases(void)
{
    for (size_t i = 0; i < sizeof B1; ++i) B1[i] = (unsigned char)("Pitch shift, tempo: "[i % 20] ^ (i % 97 == 0));
    for (size_t i = 0; i < sizeof B2; ++i) B2[i] = (unsigned char)(i < 20000 ? ps_rnd() & 0x1f : i < 40000 ? B2[i - 0x4000 - (i % 3)] : B2[i - 0x900 + (i % 5)]);
    for (size_t i = 0; i < sizeof B3; ++i) B3[i] = (unsigned char)(i % 3 ? 0x90 : 0xE8);
    /* the codec; a block of exactly 50000 bytes takes 8 offset bits */
    for (size_t n50 = 49999; n50 <= 50000; ++n50) {
        ptest_buf s;
        pw_encode(&s, B2 + 5000, n50);
        unsigned char *d = malloc(n50);
        size_t used;
        CHECK(petlz_decode(s.p, s.n, d, n50, &used, NULL, NULL) == 0 && memcmp(d, B2 + 5000, n50) == 0);
        free(d); free(s.p);
    }
    {
        ptest_buf s;
        pw_encode(&s, B2, sizeof B2);
        unsigned char *d = malloc(sizeof B2), *ops = malloc(s.n), *back = malloc(s.n);
        size_t used, on;
        CHECK(petlz_decode(s.p, s.n, d, sizeof B2, &used, ops, &on) == 0 && used <= s.n && memcmp(d, B2, sizeof B2) == 0);
        CHECK(petlz_rebuild(ops, on, B2, sizeof B2, back, used) == 0 && memcmp(back, s.p, used) == 0);
        CHECK(petlz_rebuild(ops, on - 1, B2, sizeof B2, back, used) != 0 && petlz_rebuild(ops, on, B2, sizeof B2 - 1, back, used) != 0);
        unsigned char *o2 = malloc(on + 4);
        memcpy(o2, ops, on); memset(o2 + on, 0, 4);
        CHECK(petlz_rebuild(o2, on + 4, B2, sizeof B2, back, used) != 0);   /* (an op word left over) */
        free(o2);
        unsigned char *b2 = malloc(sizeof B2);
        memcpy(b2, B2, sizeof B2); b2[sizeof B2 - 1] ^= 1;
        if (petlz_rebuild(ops, on, b2, sizeof B2, back, used) == 0) CHECK(memcmp(back, s.p, used) != 0);
        CHECK(petlz_decode(s.p, used - 1, d, sizeof B2, &used, NULL, NULL) != 0);
        free(d); free(ops); free(back); free(b2); free(s.p);
    }
    ptest_buf a, c, r;
    make(&a, 0);
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    if (ps_round_trip(P, "Petite 2", a.p, a.n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 3);
        CHECK(ps_member_is(&l, "rva_00001000.bin", c.p, B1, sizeof B1) && ps_member_is(&l, "rva_00002000.bin", c.p, B2, sizeof B2) &&
              ps_member_is(&l, "rva_00040000.bin", c.p, B3, sizeof B3));
        fprintf(stderr, "  Petite 2: %zu bytes, record %zu\n", a.n, r.n);
        ps_hostile_record(P, &c, &r, a.n, r.n, 100);
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, a.n, 200);
    free(a.p);
    make(&a, 1);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 40)) {
        listing l; char err[256] = "";
        CHECK(ps_list(P, a, n, &l, err) == VG_OK && l.order_ok);
        fprintf(stderr, "%s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%):", path, n, l.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        for (size_t i = 0; i < l.n; ++i) fprintf(stderr, " [%s %llu]", l.m[i].path, (unsigned long long)l.m[i].size);
        fprintf(stderr, "\n");
        ps_free_listing(&l);
        free(c.p); free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PETITE", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc == 1) cases();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}

/* test_rtpatch.c - the RTPATCH plugin (src/plugins/rtpatch.c): Pocket Soft's RTPatch patch files.
 *
 * Synthetic files of the three versions: 700 (a folder table, a changed file whose option word asks for the two numbers
 * of EXTRA mode, one of them two bytes long, an added file and a deleted one, the header's record count), 900 (C bit 4's
 * zero word, a type-5 record with H bit 11's word and two changed patches, the second checked by the version before it)
 * and 602 (two registry check items, C bit 2's word, a type-5 record of one added patch and a changed file after it).
 * Names and ranges. Refused or not recognised: another version, the record count off by one, a byte after the end record,
 * patch data without its B5 9C mark or past the end, an unknown record type, an unknown patch kind, a type-5 body one byte
 * longer than its patches, a registry item of another kind, an 8.3 name without its NUL, a string without its NUL, X's low
 * bits. Random damage: refused or listed, never a crash, and never recognised but refused by list.
 * Real files as arguments: each listed, with its count of members. */
#include "ptest.h"

extern const vg_plugin vg_plugin_rtpatch;
static const vg_plugin *P = &vg_plugin_rtpatch;

typedef struct bb { unsigned char b[4096]; size_t n; } bb;
static void b8(bb *B, unsigned v) { B->b[B->n++] = (unsigned char)v; }
static void b16(bb *B, unsigned v) { b8(B, v & 0xFF); b8(B, v >> 8 & 0xFF); }
static void b32(bb *B, uint32_t v) { b16(B, v & 0xFFFF); b16(B, v >> 16); }
static void bz(bb *B, size_t n) { memset(B->b + B->n, 0, n); B->n += n; }
static void bstr(bb *B, const char *s) { size_t l = strlen(s); b8(B, (unsigned)l + 1); memcpy(B->b + B->n, s, l + 1); B->n += l + 1; }
static void bentry(bb *B, const char *n83, uint32_t size, const char *lng)
{
    size_t at = B->n;
    bz(B, 24);
    memcpy(B->b + at, n83, strlen(n83));
    B->b[at + 16] = (unsigned char)size; B->b[at + 17] = (unsigned char)(size >> 8);
    for (int i = 0; i < 10; ++i) b8(B, 0x40 + (unsigned)i);   /* (the check) */
    for (int i = 0; i < 8; ++i) b8(B, 0x70 + (unsigned)i);    /* (the times) */
    bstr(B, lng);
}
static size_t bpay(bb *B, size_t L) { size_t at = B->n; b8(B, 0xB5); b8(B, 0x9C); for (size_t i = 2; i < L; ++i) b8(B, (unsigned)(i * 7 + 1)); return at; }

typedef struct mem { char path[64]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n, files; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE) return VG_OK;
    L->files++;
    if (L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

/* version 700 */
static bb V7;
static size_t V7_VER, V7_NREC, V7_PAY_A, V7_PAY_B, V7_HEAD_C, V7_ENT_B, V7_LEN_B;
static void make7(void)
{
    bb *B = &V7;
    memset(B, 0, sizeof *B);
    b8(B, 'K'); b8(B, '*'); V7_VER = B->n; b16(B, 700); b16(B, 0x92F4); b32(B, 0x00010000); b16(B, 0x0030);
    bz(B, 12); b16(B, 0); b32(B, 0x00040000); V7_NREC = B->n; b16(B, 3); b16(B, 0); b32(B, 0x0A230034);
    b16(B, 2); bstr(B, "mods"); bstr(B, "mods\\sub");
    /* a changed file: options with bit 7 (two numbers in EXTRA mode, the second two bytes long) */
    b16(B, 0x4446); b16(B, 0x01B0); bstr(B, "mods\\a.dat"); b8(B, 0x02); b8(B, 0x41); b8(B, 0x05); bz(B, 10);
    b16(B, 9); b8(B, 1); b8(B, 1); b32(B, 49); b32(B, 20);
    bentry(B, "A.DAT", 300, "a.dat"); bentry(B, "A.DAT", 310, "a.dat");
    V7_PAY_A = bpay(B, 20);
    /* an added file */
    b16(B, 0x2444); bstr(B, "new.exe");   /* (no option word: H bit 1 is clear) */ bz(B, 10);
    b8(B, 1); b32(B, 7); V7_LEN_B = B->n; b32(B, 7); V7_ENT_B = B->n; bentry(B, "NEW.EXE", 7, "new.exe");
    V7_PAY_B = bpay(B, 7);
    /* a deleted file */
    V7_HEAD_C = B->n;
    b16(B, 0x3446); b16(B, 0x0038); bstr(B, "old.dll"); bz(B, 10); b8(B, 1); bentry(B, "OLD.DLL", 9, "old.dll");
    b16(B, 0x1000);
}

/* version 900 */
static bb V9;
static size_t V9_B, V9_KIND2, V9_PAY0, V9_PAY1, V9_X;
static void make9(void)
{
    bb *B = &V9;
    memset(B, 0, sizeof *B);
    b8(B, 'K'); b8(B, '*'); b16(B, 900); b16(B, 0x93E4); V9_X = B->n; b32(B, 0x00010000); b16(B, 0x0030);
    bz(B, 12); b16(B, 0x1011); b16(B, 0); b32(B, 0x00040000); b16(B, 1); b16(B, 0); b32(B, 0xFFFFFFFFu);
    b16(B, 1); bstr(B, "English");
    b16(B, 0x5806); b16(B, 0x8388); b16(B, 0); bstr(B, "English\\x.cfg"); b8(B, 0); b8(B, 0);
    V9_B = B->n; b32(B, 0); b16(B, 2); bz(B, 10);
    const size_t body = B->n;
    b16(B, 0x2C4); b16(B, 9); b8(B, 1); b8(B, 1); b32(B, 12); b32(B, 30);
    bentry(B, "X.CFG", 20, "x.cfg"); bentry(B, "X.CFG", 23, "x.cfg");
    V9_PAY0 = bpay(B, 30);
    V9_KIND2 = B->n; b16(B, 0x2C4); b16(B, 9); b8(B, 1); b32(B, 12); b32(B, 5);
    for (int i = 0; i < 10; ++i) b8(B, 0x40 + (unsigned)i);
    bentry(B, "X.CFG", 24, "x.cfg");
    V9_PAY1 = bpay(B, 5);
    const uint32_t L = (uint32_t)(B->n - body);
    B->b[V9_B] = (unsigned char)L; B->b[V9_B + 1] = (unsigned char)(L >> 8);
    b16(B, 0x1000);
}

/* version 602 */
static bb V6;
static size_t V6_REG2, V6_PAY0, V6_PAY1, V6_ENT;
static void reg(bb *B, const char *k, const char *n, const char *v)
{
    b8(B, 4);
    b8(B, (unsigned)strlen(k)); b8(B, (unsigned)strlen(k)); memcpy(B->b + B->n, k, strlen(k)); B->n += strlen(k);
    b8(B, (unsigned)strlen(n)); b8(B, (unsigned)strlen(n)); memcpy(B->b + B->n, n, strlen(n)); B->n += strlen(n);
    b8(B, 2);
    b8(B, (unsigned)strlen(v)); b8(B, (unsigned)strlen(v)); memcpy(B->b + B->n, v, strlen(v)); B->n += strlen(v);
}
static void make6(void)
{
    bb *B = &V6;
    memset(B, 0, sizeof *B);
    b8(B, 'K'); b8(B, '*'); b16(B, 602); b16(B, 0x93E4); b32(B, 0x00010000); b16(B, 0x0030);
    bz(B, 12); b16(B, 0x0014); b32(B, 0x12); b32(B, 0x098A620A);
    b8(B, 0); b8(B, 2); b16(B, 0x3443);
    reg(B, "SOFTWARE\\Game", "Version", "4.0b");
    V6_REG2 = B->n; reg(B, "SOFTWARE\\Game", "Tag", "Game");
    b16(B, 1); bstr(B, "Resource");
    b16(B, 0x5006); b16(B, 0x0030); bstr(B, "MW4.ICD");
    const size_t bat = B->n; b32(B, 0); b16(B, 1); bz(B, 10);
    const size_t body = B->n;
    b16(B, 0x2C2); b8(B, 1); b32(B, 40); b32(B, 40); bentry(B, "MW4.ICD", 40, "MW4.ICD");
    V6_PAY0 = bpay(B, 40);
    const uint32_t L = (uint32_t)(B->n - body);
    B->b[bat] = (unsigned char)L;
    b16(B, 0x4444); bstr(B, "Resource\\m.dat"); bz(B, 10);
    b16(B, 9); b8(B, 1); b8(B, 1); b32(B, 5); b32(B, 3);
    V6_ENT = B->n; bentry(B, "M.DAT", 5, "m.dat"); bentry(B, "M.DAT", 6, "m.dat");
    V6_PAY1 = bpay(B, 3);
    b16(B, 0x1000);
}

static int damaged(const bb *B, size_t at, unsigned v, size_t n) { bb x = *B; x.b[at] = (unsigned char)v; return recog(x.b, n ? n : B->n); }

int main(int argc, char **argv)
{
    char err[256] = "";
    lst L;
    const mem *m;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            const int r = recog(a, n), ok = r && list(a, n, &L, err, sizeof err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %zu members %s\n", argv[i], ok ? "listed" : "REFUSED", L.files, ok ? "" : err);
            free(a);
        }
        return PTEST_DONE();
    }
    make7(); make9(); make6();
    /* 700 */
    CHECK(recog(V7.b, V7.n) == 1 && list(V7.b, V7.n, &L, err, sizeof err) == VG_OK && L.files == 2);
    CHECK((m = find(&L, "mods/a.dat.diff")) && m->at == V7_PAY_A && m->size == 20);
    CHECK((m = find(&L, "new.exe.new")) && m->at == V7_PAY_B && m->size == 7);
    CHECK(recog(V7.b, V7.n + 1) == 0 && recog(V7.b, V7.n - 1) == 0);
    CHECK(damaged(&V7, V7_VER, 800 & 0xFF, 0) == 0);
    CHECK(damaged(&V7, V7_NREC, 4, 0) == 0 && damaged(&V7, V7_NREC, 2, 0) == 0);
    CHECK(damaged(&V7, V7_PAY_B, 0xB4, 0) == 0 && damaged(&V7, V7_PAY_A + 1, 0x9D, 0) == 0);
    CHECK(damaged(&V7, V7_HEAD_C + 1, 0x74, 0) == 0);              /* (type 7) */
    CHECK(damaged(&V7, V7_LEN_B, 200, 0) == 0);                    /* (past the end) */
    {
        bb x = V7; memset(x.b + V7_ENT_B, 'N', 13);                 /* (an 8.3 name without its NUL) */
        CHECK(recog(x.b, x.n) == 0 && list(x.b, x.n, &L, err, sizeof err) == VG_ERR && strstr(err, "record"));
        x = V7; x.b[V7_ENT_B + 34 + 8 + 8] = 'x';                   /* (the long name's NUL) */
        CHECK(recog(x.b, x.n) == 0);
        x = V7; x.b[V7_NREC] = 4;
        CHECK(list(x.b, x.n, &L, err, sizeof err) == VG_ERR && strstr(err, "as many"));
    }
    /* 900 */
    CHECK(recog(V9.b, V9.n) == 1 && list(V9.b, V9.n, &L, err, sizeof err) == VG_OK && L.files == 2);
    CHECK((m = find(&L, "English/x.cfg.1.diff")) && m->at == V9_PAY0 && m->size == 30);
    CHECK((m = find(&L, "English/x.cfg.2.diff")) && m->at == V9_PAY1 && m->size == 5);
    CHECK(damaged(&V9, V9_KIND2, 0xC3, 0) == 0);
    CHECK(damaged(&V9, V9_B, V9.b[V9_B] + 1, 0) == 0);
    CHECK(damaged(&V9, V9_X, 0x01, 0) == 0);                        /* (X's low bits) */
    /* 602 */
    CHECK(recog(V6.b, V6.n) == 1 && list(V6.b, V6.n, &L, err, sizeof err) == VG_OK && L.files == 2);
    CHECK((m = find(&L, "MW4.ICD.new")) && m->at == V6_PAY0 && m->size == 40);
    CHECK((m = find(&L, "Resource/m.dat.diff")) && m->at == V6_PAY1 && m->size == 3);
    CHECK(damaged(&V6, V6_REG2, 3, 0) == 0);
    CHECK(damaged(&V6, V6_REG2 + 1, 12, 0) == 0);                   /* (the two lengths differ) */
    CHECK(damaged(&V6, V6_ENT + 12, 'Z', 0) == 1);                  /* (a NUL before byte 13 is enough) */
    /* random damage */
    const bb *S[3] = { &V7, &V9, &V6 };
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0, no = 0;
    for (int it = 0; it < 6000; it++) {
        const bb *B = S[it % 3];
        bb x = *B;
        for (int j = 0; j < 1 + it % 3; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x.b[(s >> 8) % B->n] ^= (unsigned char)(1u << (s % 8)); }
        if (recog(x.b, x.n)) { if (list(x.b, x.n, &L, err, sizeof err) == VG_OK) ok++; else bad++; } else no++;
    }
    fprintf(stderr, "random damage: %d listed, %d refused, %d not recognised (no crash)\n", ok, bad, no);
    CHECK(bad == 0 && no > 1000);   /* (many bytes are names, checks and times no walk reads) */
    return PTEST_DONE();
}

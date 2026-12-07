/* test_godotpck.c - the GODOTPCK plugin, version 1 (listed only): Godot resource packs made here in every pack format
 * (1: Godot 3; 2: the files' base, offsets from it; 3 and 4: the directory after the files) list every file at its bytes
 * by its path ("res://" taken off, NUL padding, folders, a duplicate ~2, an empty file); an encrypted directory and a file
 * past the end are refused; what is not a pack is not recognised; damaged ones never crash it.
 *
 * Extra arguments are real packs (or path:offset:size ranges) to list too (read only).
 */
#include "plist.h"

static const vg_plugin *P;

static uint64_t rd64le(const unsigned char *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = v << 8 | p[i]; return v; }

static void b_u64(ptest_buf *b, uint64_t v) { b_u32(b, (uint32_t)v); b_u32(b, (uint32_t)(v >> 32)); }

typedef struct gf { const char *path; const unsigned char *d; size_t n; } gf;

/* a pack of format v: header, files (each padded to 16), directory (where the format puts it) */
static void make(ptest_buf *b, uint32_t v, int rel, const gf *F, size_t n)
{
    memset(b, 0, sizeof *b);
    b_put(b, "GDPC", 4); b_u32(b, v); b_u32(b, 4); b_u32(b, 3); b_u32(b, 1);
    size_t fl_at = 0, base_at = 0, dir_at = 0;
    if (v >= 2) { fl_at = b->n; b_u32(b, rel ? 2 : 0); base_at = b->n; b_u64(b, 0); }
    if (v >= 3) { dir_at = b->n; b_u64(b, 0); }
    b_zeros(b, 64);
    ptest_buf dir = { 0 };
    b_u32(&dir, (uint32_t)n);
    size_t dirpos = b->n;
    /* versions 1 and 2: the directory before the files; its size is known before their offsets are: two passes */
    size_t dsz = 4;
    for (size_t i = 0; i < n; ++i) dsz += 4 + ((strlen(F[i].path) + 4) & ~(size_t)3) + 32 + (v >= 2 ? 4 : 0);
    size_t data = v <= 2 ? dirpos + dsz : dirpos;
    while (data % 16) data++;
    size_t base = rel ? data : 0, at = data;
    ptest_buf files = { 0 };
    for (size_t i = 0; i < n; ++i) {
        size_t pl = (strlen(F[i].path) + 4) & ~(size_t)3;
        b_u32(&dir, (uint32_t)pl); b_put(&dir, F[i].path, strlen(F[i].path)); b_zeros(&dir, pl - strlen(F[i].path));
        b_u64(&dir, at - base); b_u64(&dir, F[i].n); b_zeros(&dir, 16);
        if (v >= 2) b_u32(&dir, 0);
        b_put(&files, F[i].d, F[i].n);
        at += F[i].n;
        while (at % 16) { b_u8(&files, 0); at++; }
    }
    if (v >= 2) { for (int k = 0; k < 8; ++k) b->p[base_at + k] = (unsigned char)((uint64_t)base >> (8 * k)); }
    (void)fl_at;
    if (v <= 2) { b_put(b, dir.p, dir.n); while (b->n < data) b_u8(b, 0); b_put(b, files.p, files.n); }
    else {
        while (b->n < data) b_u8(b, 0);
        b_put(b, files.p, files.n);
        for (int k = 0; k < 8; ++k) b->p[dir_at + k] = (unsigned char)((uint64_t)b->n >> (8 * k));
        b_put(b, dir.p, dir.n);
    }
    free(dir.p); free(files.p);
}

static void case_pack(uint32_t v, int rel)
{
    unsigned char *t = ps_bytes(9000, 0), *r = ps_bytes(5000, 1);
    gf F[] = { { "res://.godot/exported/Main.scn", t, 3001 }, { "vfx/smoke.tga.import", r, 77 }, { "empty.cfg", NULL, 0 },
               { "res://vfx/smoke.tga.import", t + 3001, 500 }, { "project.binary", r + 77, 4923 } };
    ptest_buf b;
    make(&b, v, rel, F, 5);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
    CHECK(L.order_ok && L.parents_ok);
    CHECK(ps_member_is(&L, ".godot/exported/Main.scn", b.p, t, 3001));
    CHECK(ps_member_is(&L, "vfx/smoke.tga.import", b.p, r, 77));
    CHECK(ps_member_is(&L, "empty.cfg", b.p, NULL, 0));
    CHECK(ps_member_is(&L, "vfx/smoke.tga.import~2", b.p, t + 3001, 500));
    CHECK(ps_member_is(&L, "project.binary", b.p, r + 77, 4923));
    ps_free_listing(&L);
    ps_hostile_container(P, b.p, b.n, b.n, 300);
    unsigned char *x = malloc(b.n);
    if (v >= 2) {
        memcpy(x, b.p, b.n); x[20] |= 1;   /* the directory encrypted */
        CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "encrypted"));
        ps_free_listing(&L);
    }
    /* the first file's size past the end */
    size_t dir = v >= 3 ? (size_t)rd64le(b.p + 32) : (v == 2 ? 96 : 84);
    size_t pl0 = (strlen(F[0].path) + 4) & ~(size_t)3;
    memcpy(x, b.p, b.n); x[dir + 4 + 4 + pl0 + 8 + 3] = 0x10;
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR && strstr(err, "past"));
    ps_free_listing(&L);
    /* more files than the directory holds */
    memcpy(x, b.p, b.n); x[dir + 3] = 0x10;
    CHECK(ps_list(P, x, b.n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    /* not packs: another magic, format 5, a directory place past the end */
    memcpy(x, b.p, b.n); x[0] = 'g';
    CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); x[4] = 5;
    CHECK(ps_recognise(P, x, b.n) == 0);
    if (v >= 3) { memcpy(x, b.p, b.n); x[39] = 1; CHECK(ps_recognise(P, x, b.n) == 0); }
    CHECK(ps_recognise(P, b.p, 39) == 0);
    free(x); free(b.p); free(t); free(r);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GODOTPCK", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    for (uint32_t v = 1; v <= 4; ++v) {
        fprintf(stderr, "pack format %u\n", v);
        case_pack(v, 0);
        if (v >= 2) case_pack(v, 1);
    }
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}

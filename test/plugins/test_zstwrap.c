/* test_zstwrap.c - the ZSTWRAP plugin (src/plugins/zstwrap.c): a head, then zstd frames to the end.
 *
 * Frames written by hand (raw and RLE blocks; single segment or with a window byte; 0 to 8-byte content size fields; a
 * dictionary ID field; a checksum; a skippable frame between two frames) after heads of 1, 32 and 4095 bytes: one member
 * "data.zst" from the first frame to the end. Not recognised: a frame or a skippable frame at byte 0 (a zstd file: the
 * ZSTD plugin's, even when a later frame would follow a "head"), a head of 4096
 * bytes, bytes after the last frame, a file cut inside a frame, a frame whose reserved bit is set, a block of the reserved
 * type, a compressed block over 128 KiB. Random damage: refused or listed, never a crash. Extra arguments: real files,
 * listed (each must be recognised; its member printed). */
#include "ptest.h"

extern const vg_plugin vg_plugin_zstwrap;
static const vg_plugin *P = &vg_plugin_zstwrap;

typedef struct one { char path[64]; uint64_t size, at; size_t nx; int n; } one;
static int on_member(void *u, const vg_member *m)
{
    one *o = u;
    o->n++;
    snprintf(o->path, sizeof o->path, "%s", m->path);
    o->size = m->size; o->nx = m->nextents; o->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static int list(const unsigned char *a, size_t n, one *o, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(o, 0, sizeof *o);
    return P->list(&r, on_member, o, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char B[1 << 20];
static size_t bn;
static void put(const void *p, size_t n) { memcpy(B + bn, p, n); bn += n; }
static void u8(unsigned v) { B[bn++] = (unsigned char)v; }
static void block(unsigned last, unsigned type, uint32_t size, int fill)
{
    const uint32_t h = (size << 3) | (type << 1) | last;
    u8(h & 255); u8((h >> 8) & 255); u8(h >> 16);
    const uint32_t take = type == 1 ? 1 : size;
    for (uint32_t k = 0; k < take; ++k) u8((unsigned)(fill + k * 7));
}
/* a frame: descriptor d (its fields as asked), the window byte unless single segment, dictionary ID, content size,
 * raw and RLE blocks, the checksum when d says */
static void frame(unsigned d, int fill)
{
    put("\x28\xB5\x2F\xFD", 4);
    u8(d);
    const unsigned fcs_flag = d >> 6, single = (d >> 5) & 1, did = d & 3;
    if (!single) u8(0x58);
    static const unsigned DID[4] = { 0, 1, 2, 4 };
    for (unsigned k = 0; k < DID[did]; ++k) u8(0x11);
    const unsigned fcs = fcs_flag == 0 ? (single ? 1 : 0) : fcs_flag == 1 ? 2 : fcs_flag == 2 ? 4 : 8;
    for (unsigned k = 0; k < fcs; ++k) u8(k == 0 ? 0x40 : 0);
    block(0, 1, 500, fill);           /* RLE */
    block(1, 0, 300, fill + 1);       /* raw, last */
    if ((d >> 2) & 1) put("\x01\x02\x03\x04", 4);
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            one o;
            char err[256] = "";
            int ok = recog(a, n) == 1 && list(a, n, &o, err, sizeof err) == VG_OK && o.n == 1;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %llu bytes at %llu %s\n", argv[i], o.path, (unsigned long long)o.size, (unsigned long long)o.at, ok ? "" : err);
            free(a);
        }
        return PTEST_DONE();
    }
    one o;
    char err[256] = "";
    const unsigned descs[] = { 0x20, 0x24, 0x00, 0x60, 0xA4, 0xE1, 0x42, 0x23 };
    const size_t heads[] = { 1, 32, 4095 };
    for (size_t h = 0; h < 3; ++h)
        for (size_t k = 0; k < sizeof descs / sizeof descs[0]; ++k) {
            bn = 0;
            for (size_t j = 0; j < heads[h]; ++j) u8(j == 0 ? 'A' : (unsigned)(j * 3) & 0x7F);
            frame(descs[k], (int)k);
            CHECK(recog(B, bn) == 1);
            CHECK(list(B, bn, &o, err, sizeof err) == VG_OK && o.n == 1 && !strcmp(o.path, "data.zst") && o.at == heads[h]
                  && o.size == bn - heads[h] && o.nx == 1);
        }
    /* two frames with a skippable frame between them */
    bn = 0;
    put("AUPC\x02\0\0\0", 8);
    frame(0x24, 1);
    put("\x5A\x2A\x4D\x18\x05\0\0\0" "abcde", 13);
    frame(0x60, 2);
    const size_t good = bn;
    CHECK(recog(B, bn) == 1 && list(B, bn, &o, err, sizeof err) == VG_OK && o.at == 8 && o.size == good - 8);
    /* not this plugin's: a frame at 0; bytes after; cut; a head of 4096 */
    { unsigned char *f = malloc(good); memcpy(f, B + 8, good - 8); CHECK(recog(f, good - 8) == 0); free(f); }
    {   /* (a file that begins with a skippable frame: a zstd file too) */
        unsigned char *f = malloc(good); memcpy(f, "\x50\x2A\x4D\x18\x04\0\0\0", 8); memcpy(f + 8, B + 8, good - 8);
        CHECK(recog(f, good) == 0); free(f);
    }
    B[bn++] = 0;
    CHECK(recog(B, bn) == 0 && list(B, bn, &o, err, sizeof err) == VG_ERR && strstr(err, "do not walk"));
    bn = good;
    CHECK(recog(B, good - 1) == 0 && recog(B, good - 13 - 1) == 0);
    bn = 0;
    for (size_t j = 0; j < 4096; ++j) u8('h');
    frame(0x20, 3);
    CHECK(recog(B, bn) == 0 && list(B, bn, &o, err, sizeof err) == VG_ERR && strstr(err, "no zstd frame"));
    /* a reserved bit; a block of the reserved type; a compressed block over 128 KiB */
    bn = 0; put("HEAD", 4); frame(0x28, 4);                 CHECK(recog(B, bn) == 0);
    bn = 0; put("HEAD", 4); put("\x28\xB5\x2F\xFD\x20\x40", 6); block(1, 3, 10, 0);   CHECK(recog(B, bn) == 0);
    bn = 0; put("HEAD", 4); put("\x28\xB5\x2F\xFD\x20\x40", 6); block(1, 2, (128u << 10) + 1, 0);   CHECK(recog(B, bn) == 0);
    bn = 0; put("HEAD", 4); put("\x28\xB5\x2F\xFD\x20\x40", 6); block(1, 2, 128u << 10, 0);         CHECK(recog(B, bn) == 1);
    /* random damage */
    bn = 0; put("AUPC\x02\0\0\0", 8); frame(0x24, 1); put("\x5A\x2A\x4D\x18\x05\0\0\0" "abcde", 13); frame(0x60, 2);
    const size_t n = bn;
    unsigned char *x = malloc(n);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, B, n);
        for (int j = 0; j < 1 + it % 4; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[(s >> 8) % 64] ^= (unsigned char)(1u << (s % 8)); }
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        size_t xn = it % 7 == 0 ? (size_t)(s % n) : n;
        if (recog(x, xn)) { if (list(x, xn, &o, err, sizeof err) == VG_OK) ok++; else bad++; }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    CHECK(bad == 0);
    free(x);
    return PTEST_DONE();
}

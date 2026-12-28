/* zstwrap.c - the ZSTWRAP format plugin, version 1 (vgplugin.h): a head, then zstd frames to the file's end: the
 * shader and pipeline caches of the Nintendo Switch recompilations (Luigi's Mansion's pipelines.bin: a 32-byte "AUPC"
 * head, version 2, an entry count, the decoded size, a hash; then one zstd frame of 12,227,051 bytes). The compression
 * wrapper's stream becomes a member, which the ZSTD plugin decodes (as XZWRAP does for a head before an .xz stream). A
 * listed-only format: the head stays in the container, so there is no decode, no encoder and no record. It reads no side
 * inputs.
 *
 * THE WALK. The head is the bytes before the first zstd frame magic (28 B5 2F FD) found at 1 to ZSW_SCAN - 1 (a file
 * that begins with a frame or a skippable frame is the ZSTD plugin's own file, never this one's). From there, frames back to back to the file's exact end: each a zstd frame (its
 * header descriptor: reserved bit 0; the window byte unless single segment; the dictionary ID field; the content size
 * field; then blocks, each a 3-byte header (last, type raw / RLE / compressed, size; type 3 is reserved), its bytes (one
 * for RLE), up to the last block; then the 4-byte checksum when the descriptor says so) or a skippable frame (50..5F 2A
 * 4D 18, a 32-bit size, that many bytes). A compressed block's size is at most 128 KiB.
 *
 * MEMBERS: "data.zst": from the first frame to the end (the ZSTD plugin's file).
 *
 * RECORD: none (listed only; layout ZSTWRAP/1 names this listing, which never changes within this version).
 *
 * Recognised: a head of 1 to ZSW_SCAN - 1 bytes and frames that walk exactly to the end, at most ZSW_MAX_FRAMES. Each
 * frame's blocks are read through, so recognising reads every block header of the file.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZSW_SCAN 4096u
#define ZSW_MAX_FRAMES 65536u
#define ZSW_BLOCK_MAX (128u << 10)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "zstwrap: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the end of the frame at `at` (a zstd frame or a skippable one), or 0 when no whole frame is there */
static uint64_t frame_end(const vg_reader *c, uint64_t at)
{
    unsigned char h[18];
    if (c->size - at < 8 || c->read(c->ctx, at, h, 8) != VG_OK) return 0;
    const uint32_t magic = rd32(h);
    if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) {
        const uint64_t n = 8ull + rd32(h + 4);
        return n <= c->size - at ? at + n : 0;
    }
    if (magic != 0xFD2FB528u) return 0;
    const unsigned d = h[4];
    if (d & 0x08) return 0;                                       /* (the reserved bit) */
    const unsigned fcs_flag = d >> 6, single = (d >> 5) & 1, cksum = (d >> 2) & 1, did_flag = d & 3;
    static const unsigned DID[4] = { 0, 1, 2, 4 };
    const unsigned fcs = fcs_flag == 0 ? (single ? 1 : 0) : fcs_flag == 1 ? 2 : fcs_flag == 2 ? 4 : 8;
    uint64_t p = at + 5 + (single ? 0 : 1) + DID[did_flag] + fcs;
    for (;;) {
        unsigned char b[3];
        if (p > c->size || c->size - p < 3 || c->read(c->ctx, p, b, 3) != VG_OK) return 0;
        const uint32_t bh = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16;
        const unsigned last = bh & 1, type = (bh >> 1) & 3;
        const uint64_t bs = bh >> 3;
        if (type == 3) return 0;
        if (type == 2 && bs > ZSW_BLOCK_MAX) return 0;
        const uint64_t take = type == 1 ? 1 : bs;
        p += 3;
        if (take > c->size - p) return 0;
        p += take;
        if (last) break;
    }
    if (cksum) { if (c->size - p < 4) return 0; p += 4; }
    return p;
}

/* where the first frame begins (the head's size) when frames from there walk to the exact end; 0 when not */
static uint64_t walk(const vg_reader *c, char *err, size_t errlen)
{
    unsigned char h[ZSW_SCAN + 3];
    if (c->size < 1 + 8) { seterr(err, errlen, "too small"); return 0; }
    const size_t hn = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (c->read(c->ctx, 0, h, hn) != VG_OK) { seterr(err, errlen, "does not read"); return 0; }
    if (memcmp(h, "\x28\xB5\x2F\xFD", 4) == 0 || ((rd32(h) & 0xFFFFFFF0u) == 0x184D2A50u)) {
        seterr(err, errlen, "a zstd file from byte 0 (the ZSTD plugin's)");
        return 0;
    }
    for (size_t at = 1; at + 4 <= hn; ++at) {
        if (memcmp(h + at, "\x28\xB5\x2F\xFD", 4) != 0) continue;
        uint64_t p = at;
        unsigned k = 0;
        while (p < c->size && k < ZSW_MAX_FRAMES) {
            const uint64_t e = frame_end(c, p);
            if (!e) break;
            p = e;
            ++k;
        }
        if (p == c->size && k) return at;
        seterr(err, errlen, "the zstd frames from %zu do not walk to the end", at);
        return 0;
    }
    seterr(err, errlen, "no zstd frame after a head of 1 to %u bytes", ZSW_SCAN - 1);
    return 0;
}

static int zstwrap_recognise(const vg_reader *c) { return walk(c, NULL, 0) != 0; }

static int zstwrap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const uint64_t at = walk(c, err, errlen);
    if (!at) return VG_ERR;
    vg_extent x = { at, c->size - at };
    vg_member m = { "data.zst", c->size - at, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
    const int r = fn(user, &m);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_zstwrap = {
    VG_PLUGIN_ABI,
    "ZSTWRAP",
    1,
    "a head of up to 4095 bytes, then zstd frames to the end (Switch recompilations' \"AUPC\" pipeline caches): the "
    "frames as data.zst, listed",
    zstwrap_recognise,
    zstwrap_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

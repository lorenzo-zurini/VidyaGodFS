/* dunilv.c - the DUNILV format plugin, version 1 (vgplugin.h): Far Cry 2's (Dunia) interleaved streamed sounds, the sound
 * data of a DUNSND object (its member "data.raw") that holds several Ogg Vorbis streams cut into blocks. It is a
 * listed-only format: every stream is the container's ranges in block order (a member of many extents), so there is no
 * decode, no encoder and no record (layout DUNILV/1 names this listing). It reads no side inputs.
 *
 * THE FORMAT (little-endian, read from sound.dat's three such sounds: 3d09a66d, 70c10766, f65575c8). A header of 84
 * bytes: the format word 0x00100009, 0, the stream count S, the block count after the first block B, the block head's
 * size (8 + 4 S), the first block's size, the other blocks' size, S stream sizes (each stream's bytes after the first
 * block), then zeros to byte 84 (S at most 10). Then blocks back to back to exactly the end, each a head (a type word, the NEXT block's
 * size, then S piece sizes) and the S pieces in stream order. The first block's type and next-size words are 0; every
 * other block's type is 3, and its next-size word is the size of the block after it (head and pieces), 0 for the last
 * (the first block's next-size word is 0 although a block follows).
 * Stream k is its pieces in block order: a whole Ogg Vorbis file in all three real sounds.
 *
 * MEMBERS: "<k>.ogg" (k from 0) when stream k's first piece starts "OggS", else "<k>.raw", each the extents of its
 * pieces (an empty piece adds none).
 *
 * Recognised: the format word, 1 to 10 streams, the head size 8 + 4 S, and a block walk that reaches the end exactly
 * with B + 1 blocks, every head as above and every stream's bytes after the first block its stated size.
 */
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ILV_HDR 84u
#define ILV_MAXS 10u   /* (members "0.ogg" to "9.ogg": in path order as they are numbered) */

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* walks the blocks; with ex non-NULL (S arrays of room nblk extents each, n[k] counts) records every piece. 0: not one */
static int ilv_walk(const vg_reader *c, unsigned *S_out, uint64_t *nblk_out, vg_extent **ex, size_t *n)
{
    unsigned char h[ILV_HDR], bh[8 + 4 * ILV_MAXS];
    if (c->size < ILV_HDR || c->read(c->ctx, 0, h, ILV_HDR) != VG_OK || le32(h) != 0x00100009u || le32(h + 4) != 0) return 0;
    unsigned S = le32(h + 8);
    if (S < 1 || S > ILV_MAXS || le32(h + 16) != 8 + 4 * S) return 0;
    for (unsigned i = 28 + 4 * S; i < ILV_HDR; ++i) if (h[i]) return 0;
    const uint64_t B = le32(h + 12), hs = 8 + 4 * (uint64_t)S;
    if (B + 1 > (c->size - ILV_HDR) / hs) return 0;
    uint64_t pos = ILV_HDR, after[ILV_MAXS] = { 0 }, blk = 0, prev_next = 0;
    while (pos < c->size) {
        if (c->size - pos < hs || c->read(c->ctx, pos, bh, (size_t)hs) != VG_OK) return 0;
        uint64_t sum = 0;
        for (unsigned k = 0; k < S; ++k) sum += le32(bh + 8 + 4 * k);
        if (sum > c->size - pos - hs) return 0;
        if (blk == 0 ? (le32(bh) != 0 || le32(bh + 4) != 0) : (le32(bh) != 3 || (blk >= 2 && prev_next != hs + sum))) return 0;
        prev_next = le32(bh + 4);
        uint64_t at = pos + hs;
        for (unsigned k = 0; k < S; ++k) {
            uint64_t m = le32(bh + 8 + 4 * k);
            if (blk) after[k] += m;
            if (ex && m) { ex[k][n[k]].at = at; ex[k][n[k]].n = m; ++n[k]; }
            at += m;
        }
        pos = at;
        if (++blk > B + 1) return 0;
    }
    if (blk != B + 1 || prev_next != 0) return 0;   /* (the walk never passes the end: it stops at it) */
    for (unsigned k = 0; k < S; ++k) if (after[k] != le32(h + 28 + 4 * k)) return 0;
    *S_out = S;
    *nblk_out = blk;
    return 1;
}

static int dunilv_recognise(const vg_reader *c)
{
    unsigned S;
    uint64_t nb;
    return ilv_walk(c, &S, &nb, NULL, NULL);
}

static int dunilv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned S;
    uint64_t nb;
    if (!ilv_walk(c, &S, &nb, NULL, NULL)) { seterr(err, errlen, "dunilv: not a Far Cry 2 interleaved sound"); return VG_ERR; }
    if (nb * S > VG_MAX_EXTENTS) { seterr(err, errlen, "dunilv: too many pieces"); return VG_ERR; }
    vg_extent *ex[ILV_MAXS] = { 0 };
    size_t n[ILV_MAXS] = { 0 };
    int rc = VG_ERR;
    for (unsigned k = 0; k < S; ++k)
        if (!(ex[k] = malloc((size_t)nb * sizeof *ex[k]))) { seterr(err, errlen, "dunilv: out of memory"); goto done; }
    if (!ilv_walk(c, &S, &nb, ex, n)) { seterr(err, errlen, "dunilv: the container changed under the listing"); goto done; }
    rc = VG_OK;
    for (unsigned k = 0; k < S && rc == VG_OK; ++k) {
        unsigned char m[4] = { 0 };
        int ogg = n[k] && ex[k][0].n >= 4 && c->read(c->ctx, ex[k][0].at, m, 4) == VG_OK && memcmp(m, "OggS", 4) == 0;
        char path[16];
        snprintf(path, sizeof path, "%u.%s", k, ogg ? "ogg" : "raw");
        uint64_t size = 0;
        for (size_t i = 0; i < n[k]; ++i) size += ex[k][i].n;
        vg_member mb = { path, size, VG_FILE, VG_IN_CONTAINER, NULL, n[k], ex[k] };
        int r = fn(user, &mb);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "dunilv: the listing was refused"); rc = VG_ERR; }
    }
done:
    for (unsigned k = 0; k < S && k < ILV_MAXS; ++k) free(ex[k]);
    return rc;
}

const vg_plugin vg_plugin_dunilv = {
    VG_PLUGIN_ABI, "DUNILV", 1,
    "Far Cry 2 (Dunia) interleaved streamed sound (a DUNSND object's data, 0x00100009): each stream's pieces, an Ogg Vorbis file each",
    dunilv_recognise, dunilv_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* gitpack.c - the GITPACK format plugin, version 1 (vgplugin.h): git's packfiles (.git/objects/pack/pack-*.pack: the
 * proton-wine runner's protonfixes checkout). Over the shared engine (vgseg.h): each object's data is one zlib stream
 * (the zlib family, as zlib makes it again: git packs at level 6, or 1 for objects that were loose; else its tokens).
 * It reads no side inputs (the .idx beside a pack is its own file, an index of this one).
 *
 * THE FORMAT (git's Documentation/gitformat-pack): "PACK", the version (2 or 3) and the number of objects (32-bit
 * big-endian each); then every object: a header (its type in bits 4-6 of the first byte: 1 commit, 2 tree, 3 blob,
 * 4 tag, 6 a delta against an object an offset back, 7 a delta against an object named by its hash; its inflated size
 * in the first byte's low 4 bits and 7 more bits per following byte while bit 7 is set), for type 6 that offset (git's
 * own varint), for type 7 the base's 20-byte SHA-1; then the object's data (a delta: its instructions) as one zlib
 * stream; at the end the pack's SHA-1 (20 bytes; 32 for a SHA-256 repository). An object's data has no stated stored
 * size: where it ends is where its zlib stream ends, so list inflates every stream (into nothing) to find the next
 * object. A stream that does not inflate to its stated size refuses the pack.
 *
 * MEMBERS: every object, "<its offset in 8 or more lowercase hexadecimal digits>.<commit|tree|blob|tag|ofs-delta|
 * ref-delta>", its bytes the inflated data (a delta object's are its delta instructions, not the object it makes: the
 * deltas are not resolved). Everything else (the head, every object's header and base, the trailing hash) is kept in
 * the record.
 * Recognised: "PACK", a version of 2 or 3, and an object count each object of which takes at least 3 bytes of the rest.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'G', 'I', 'T', 'P', 'K', '1' };
#define WHO "gitpack"
#define GP_CHUNK (64u << 10)

static int gp_head(const vg_reader *c, uint32_t *n)
{
    unsigned char h[12];
    if (c->size < 12 + 20 || rd(c, 0, h, 12) != VG_OK || memcmp(h, "PACK", 4) != 0) return 0;
    const uint32_t v = be32(h + 4);
    *n = be32(h + 8);
    return (v == 2 || v == 3) && (uint64_t)*n * 3 <= c->size - 12 - 20;
}

static const char *const TYPE[8] = { NULL, "commit", "tree", "blob", "tag", NULL, "ofs-delta", "ref-delta" };

/* the zlib stream at `at`: its length in *len, checked to inflate to exactly `want` bytes. VG_OK or VG_ERR. */
static int stream_len(const vg_reader *c, uint64_t at, uint64_t want, unsigned char *in, unsigned char *out, uint64_t *len,
                      char *err, size_t errlen)
{
    z_stream s;
    memset(&s, 0, sizeof s);
    if (inflateInit(&s) != Z_OK) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    uint64_t p = at, made = 0;
    int r = Z_OK;
    while (r != Z_STREAM_END) {
        if (s.avail_in == 0) {
            if (p >= c->size) break;
            size_t k = c->size - p < GP_CHUNK ? (size_t)(c->size - p) : GP_CHUNK;
            if (rd(c, p, in, k) != VG_OK) break;
            p += k;
            s.next_in = in;
            s.avail_in = (uInt)k;
        }
        s.next_out = out;
        s.avail_out = GP_CHUNK;
        r = inflate(&s, Z_NO_FLUSH);
        made += GP_CHUNK - s.avail_out;
        if ((r != Z_OK && r != Z_STREAM_END) || made > want) break;
    }
    const uint64_t used = p - at - s.avail_in;
    inflateEnd(&s);
    if (r != Z_STREAM_END || made != want) {
        seterr(err, errlen, WHO ": the object at %llu does not inflate to its %llu bytes", (unsigned long long)at, (unsigned long long)want);
        return VG_ERR;
    }
    *len = used;
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint32_t n;
    if (!gp_head(c, &n)) { seterr(err, errlen, WHO ": not a git pack (\"PACK\", version 2 or 3, its objects)"); return VG_ERR; }
    if (n > VG_MAX_MEMBERS) { seterr(err, errlen, WHO ": %u objects", n); return VG_ERR; }
    unsigned char *in = malloc(GP_CHUNK), *out = malloc(GP_CHUNK);
    int rc = VG_ERR;
    if (!in || !out) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    uint64_t p = 12;
    for (uint32_t i = 0; i < n; i++) {
        unsigned char h[32];
        const uint64_t at = p;
        size_t k = c->size - p < sizeof h ? (size_t)(c->size - p) : sizeof h, q = 0;
        if (k == 0 || rd(c, p, h, k) != VG_OK) goto cut;
        unsigned b = h[q++];
        const unsigned type = (b >> 4) & 7;
        uint64_t size = b & 15;
        unsigned sh = 4;
        while (b & 0x80) {
            if (q >= k || sh > 57) goto cut;
            b = h[q++];
            size |= (uint64_t)(b & 0x7f) << sh;
            sh += 7;
        }
        if (!TYPE[type]) { seterr(err, errlen, WHO ": object %u at %llu of type %u", i, (unsigned long long)at, type); goto done; }
        if (type == 6) {
            unsigned nb = 0;
            do {
                if (q >= k || ++nb > 9) goto cut;
                b = h[q++];
            } while (b & 0x80);
        } else if (type == 7) {
            if (k - q < 20) goto cut;
            q += 20;
        }
        if (size > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": object %u of %llu bytes", i, (unsigned long long)size); goto done; }
        p += q;
        uint64_t len;
        if (stream_len(c, p, size, in, out, &len, err, errlen) != VG_OK) goto done;
        char name[40];
        const int nn = snprintf(name, sizeof name, "%08llx.%s", (unsigned long long)at, TYPE[type]);
        vgs_add_file(P, name, (size_t)nn);
        vgs_add_piece(P, p, len, size, VGS_ZLIB);
        p += len;
    }
    if (c->size - p != 20 && c->size - p != 32) { seterr(err, errlen, WHO ": %llu bytes after the last object, not a hash", (unsigned long long)(c->size - p)); goto done; }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": an object's header runs past the pack's end");
done:
    free(in);
    free(out);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int gp_recognise(const vg_reader *c)
{
    uint32_t n;
    return gp_head(c, &n);
}

VGS_PLUGIN_CALLS(gp, parse, MAGIC, WHO, VGARC_FLAT)

const vg_plugin vg_plugin_gitpack = {
    VG_PLUGIN_ABI, "GITPACK", 1,
    "git packfile (\"PACK\" 2/3): every object's zlib stream made again by the zlib family, objects listed by offset and type",
    gp_recognise, gp_list, gp_decode, gp_encoded_size, gp_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = gp_record_kept
};

/* jj2.c - the JJ2 format plugin, version 1 (vgplugin.h): Jazz Jackrabbit 2's own data files, each a few zlib streams
 * after a header. Over the shared engine (vgseg.h): every stream is made again by the zlib family (or kept as its
 * tokens). It reads no side inputs.
 *
 * THE FORMATS (little-endian), as Jazz Jackrabbit 2 (1.20-1.24, JJ2+) reads them:
 *   TILESET (.j2t) and LEVEL (.j2l): 180 bytes of copyright text, "TILE" or "LEVL", 4 bytes (a signature, or a level's
 *     password hash and hidden flag), a 32-byte title, a 16-bit version, the file's length, a CRC-32 of the streams
 *     (32-bit each), then 4 pairs of a stream's stored and decoded length (32-bit each), then the 4 zlib streams back to
 *     back to the file's end. MEMBERS "stream1" … "stream4" (a tileset: its info, its images, its alpha masks, its
 *     clipping masks; a level: its info, its events, its dictionary, its layers).
 *   ANIMATIONS (.j2a, "ALIB"): "ALIB", a signature (0x00BEBA00), the header's length, a 16-bit version and 16 bits
 *     more, the file's length, a CRC-32, the number of sets and an offset per set; at each set "ANIM", the number of
 *     animations and of samples (a byte each), the number of frames (16-bit), the samples before it (32-bit), 4 pairs of
 *     stored and decoded lengths, and its 4 zlib streams. MEMBERS "setNNN/stream1" … "setNNN/stream4" (its animation
 *     info, frame info, image data, sound samples).
 *   MUSIC (.j2b, "MUSE"): "MUSE", a signature, the file's length, a CRC-32, the stream's stored and decoded lengths
 *     (32-bit each), then one zlib stream: the module. MEMBER "module".
 *   DATA (.j2d, "PLIB"): "PLIB", a signature (0xBEBAADDE), a version (0x100), the file's length, a CRC-32, the file
 *     table's stored and decoded lengths (32-bit each), the file table as a zlib stream (52 bytes a file: its name in 32
 *     bytes, NUL-ended, a 32-bit field, its offset from the table's end, a CRC-32, its stored and decoded lengths), then
 *     the files, each a zlib stream. MEMBERS "table" (the decoded table) and "files/<name>" (a later one of the same
 *     name "~2").
 * Everything outside the streams (the headers and any padding) is kept in the record. A stream of no bytes is an empty
 * member. RECORD LAYOUT JJ2/1 = vgseg.h's record with magic "VGJJ2V1\0".
 * VERSION 2 (arc-smallclosed2, 12-29; NO FALLBACK, USER 12-28): every stream made again exactly by the zlib family or
 * REFUSED (no tokens kept), the family's search also trying zlib 1.0's engines and zlib 1.1's (zfamily.h engine 4: the
 * cap, the block truncation, and no strings carried from one deflate() call to the next). Jazz Jackrabbit 2 deflated its
 * streams at level 9 in pieces of 16384 bytes, each ended by a Z_SYNC_FLUSH (the empty stored blocks every 16 KiB), with
 * zlib 1.1 (zlib 1.1.3 and 1.1.4, built and run as oracles, make them; zlib 1.2 and later insert the two strings a call
 * leaves at its input's end when the next call comes, and choose other matches there). Version 1's exact paths (every
 * setting of the family's system-zlib engine) are carried: the same search, more engines. RECORD LAYOUT JJ2/2 =
 * vgseg.h's record with magic "VGJJ2V2\0", its zlib units the family's only (record_kept 0). Seeking: a stream decodes
 * from its start (the family's checkpoints inside a long one).
 * VERSION 3 (arc-zipmakers2, 12-30; NO FALLBACK): version 2's exact paths (the family's search with its system-zlib,
 * zlib 1.0 and zlib 1.1 engines, the same order) and zfamily.h's engine 5 after them: zlib 1.1's decisions with the block
 * truncation tried every 8192 symbols (TRUNCATE_BLOCK with the tally as a function, as zlib's .NET and Java ports keep it).
 * A community tileset (the GOG build's FreeDesertPlatformer.j2t) has an images stream in blocks of 8192 and 16383 symbols,
 * no 16 KiB pieces: zlib 1.1.4 built so (an oracle) makes it at level 9, memLevel 8, and so does engine 5. RECORD LAYOUT
 * JJ2/3 = vgseg.h's record with magic "VGJJ2V3\0", its zlib units the family's only (record_kept 0); only version 3
 * closes it. Seeking as version 2.
 * Recognised: the magic at its place and the streams' stored lengths reaching exactly the file's end (TILE, LEVL,
 * MUSE), lying inside the file (ALIB), or a PLIB whose table inflates to its stated size.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'J', 'J', '2', 'V', '1', 0 };
static const char MAGIC2[8] = { 'V', 'G', 'J', 'J', '2', 'V', '2', 0 };
static const char MAGIC3[8] = { 'V', 'G', 'J', 'J', '2', 'V', '3', 0 };   /* (arc-zipmakers2) */
#define WHO "jj2"
#define JJ2_SETS_MAX 4096u
#define JJ2_TABLE_MAX (52u * 65536u)

static int streams4(vgs_parse *P, const unsigned char *sz, uint64_t at, uint64_t size, const char *prefix, char *err, size_t errlen)
{
    for (int k = 0; k < 4; ++k) {
        const uint64_t cn = le32(sz + 8 * k), dn = le32(sz + 8 * k + 4);
        if (cn > size || at > size - cn) { seterr(err, errlen, WHO ": stream %d runs past the end", k + 1); return VG_ERR; }
        if (dn > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": stream %d of %llu bytes", k + 1, (unsigned long long)dn); return VG_ERR; }
        char name[48];
        const int nl = snprintf(name, sizeof name, "%sstream%d", prefix, k + 1);
        vgs_add_file(P, name, (size_t)nl);
        vgs_add_piece(P, at, cn, cn ? dn : 0, VGS_ZLIB);
        at += cn;
    }
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[262];
    const size_t hn = c->size < 262 ? (size_t)c->size : 262;
    if (hn < 24 || rd(c, 0, h, hn) != VG_OK) { seterr(err, errlen, WHO ": not a Jazz Jackrabbit 2 data file"); return VG_ERR; }
    if (hn == 262 && (!memcmp(h + 180, "TILE", 4) || !memcmp(h + 180, "LEVL", 4))) {
        uint64_t sum = 262;
        for (int k = 0; k < 4; ++k) sum += le32(h + 230 + 8 * k);
        if (sum != c->size) { seterr(err, errlen, WHO ": its streams do not reach the file's end exactly"); return VG_ERR; }
        if (streams4(P, h + 230, 262, c->size, "", err, errlen) != VG_OK) goto bad;
    } else if (!memcmp(h, "MUSE", 4)) {
        const uint64_t cn = le32(h + 16), dn = le32(h + 20);
        if (24 + cn != c->size || dn > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": its stream does not reach the file's end exactly"); return VG_ERR; }
        vgs_add_file(P, "module", 6);
        vgs_add_piece(P, 24, cn, cn ? dn : 0, VGS_ZLIB);
    } else if (!memcmp(h, "ALIB", 4) && hn >= 28) {
        const uint32_t hl = le32(h + 8), ns = le32(h + 24);
        if (ns > JJ2_SETS_MAX || hl < 28 || hl > c->size || 28ull + 4ull * ns > hl) { seterr(err, errlen, WHO ": an ALIB header that does not add up"); return VG_ERR; }
        unsigned char *t = malloc(4u * ns + 1);
        if (!t || rd(c, 28, t, 4u * ns) != VG_OK) { free(t); seterr(err, errlen, WHO ": the set table does not read"); return VG_ERR; }
        for (uint32_t s = 0; s < ns; ++s) {
            const uint64_t at = le32(t + 4 * s);
            unsigned char a[44];
            if (at > c->size || rd(c, at, a, 44) != VG_OK || memcmp(a, "ANIM", 4) != 0) { free(t); seterr(err, errlen, WHO ": set %u is not an ANIM", s); goto bad; }
            char prefix[16];
            snprintf(prefix, sizeof prefix, "set%03u/", s);
            if (streams4(P, a + 12, at + 44, c->size, prefix, err, errlen) != VG_OK) { free(t); goto bad; }
        }
        free(t);
    } else if (!memcmp(h, "PLIB", 4) && hn >= 28) {
        const uint32_t cs = le32(h + 20), us = le32(h + 24);
        if (le32(h + 4) != 0xBEBAADDEu || le32(h + 12) != c->size || cs > c->size - 28 || us % 52 || us > JJ2_TABLE_MAX) {
            seterr(err, errlen, WHO ": a PLIB header that does not add up");
            return VG_ERR;
        }
        unsigned char *z = malloc(cs ? cs : 1), *t = malloc(us ? us : 1);
        uLongf tn = us;
        if (!z || !t || rd(c, 28, z, cs) != VG_OK || uncompress(t, &tn, z, cs) != Z_OK || tn != us) {
            free(z); free(t);
            seterr(err, errlen, WHO ": the PLIB file table does not inflate to its stated size");
            return VG_ERR;
        }
        free(z);
        vgs_add_file(P, "table", 5);
        vgs_add_piece(P, 28, cs, us, VGS_ZLIB);
        const uint64_t base = 28ull + cs;
        for (uint32_t k = 0; k < us / 52; ++k) {
            const unsigned char *e = t + 52 * (size_t)k;
            const uint64_t off = le32(e + 36), cn = le32(e + 44), dn = le32(e + 48);
            if (off > c->size - base || cn > c->size - base - off || dn > VGS_PIECE_MAX) { free(t); seterr(err, errlen, WHO ": PLIB file %u lies outside the data", k); goto bad; }
            size_t nl = 0;
            while (nl < 32 && e[nl]) ++nl;
            char name[40];
            memcpy(name, "files/", 6);
            memcpy(name + 6, e, nl);
            vgs_add_file(P, name, 6 + nl);
            vgs_add_piece(P, base + off, cn, cn ? dn : 0, VGS_ZLIB);
        }
        free(t);
    } else {
        seterr(err, errlen, WHO ": not a Jazz Jackrabbit 2 data file (TILE, LEVL, ALIB, MUSE or PLIB)");
        return VG_ERR;
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto bad; }
    return VG_OK;
bad:
    vgs_parse_free(P);
    return VG_ERR;
}

static int jj_recognise(const vg_reader *c)
{
    vgs_parse P;
    if (parse(c, &P, NULL, 0) != VG_OK) return 0;
    vgs_parse_free(&P);
    return 1;
}

VGS_PLUGIN_CALLS(jj, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_jj2 = {
    VG_PLUGIN_ABI, "JJ2", 1,
    "Jazz Jackrabbit 2 data (.j2t, .j2l, .j2a, .j2b, .j2d): the zlib streams after their headers, made again by the zlib family",
    jj_recognise, jj_list, jj_decode, jj_encoded_size, jj_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = jj_record_kept
};

/* ---- version 2 (arc-smallclosed2): the zlib family only, with zlib 1.1's engine ---- */
VGS_ENCODERS(jj2v2, MAGIC2, WHO)

static int jj2v2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    /* lzmodel 4: exact only (the family, else refused); 16: the family's old engines too (vgseg's bit 4) */
    int rc = vgs_decode_parsed_m(c, &P, MAGIC2, WHO, 4 | 16, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

const vg_plugin vg_plugin_jj22 = {
    VG_PLUGIN_ABI, "JJ2", 2,
    "Jazz Jackrabbit 2 data (.j2t, .j2l, .j2a, .j2b, .j2d): the zlib streams after their headers, made again by the zlib "
    "family (zlib 1.1's engine too); any other stream refused",
    jj_recognise, jj_list, jj2v2_decode, jj2v2_encoded_size, jj2v2_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = jj2v2_record_kept
};

/* ---- version 3 (arc-zipmakers2): version 2's family search plus zlib 1.1's engine with the 8192-symbol truncation ---- */
VGS_ENCODERS(jj2v3, MAGIC3, WHO)

static int jj2v3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    /* lzmodel 4: exact only; 16: the family's old engines (version 2's); 128: engine 5 too (vgseg's bit 7) */
    int rc = vgs_decode_parsed_m(c, &P, MAGIC3, WHO, 4 | 16 | 128, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

const vg_plugin vg_plugin_jj23 = {
    VG_PLUGIN_ABI, "JJ2", 3,
    "Jazz Jackrabbit 2 data (.j2t, .j2l, .j2a, .j2b, .j2d): the zlib streams after their headers, made again by the zlib "
    "family (zlib 1.0's and 1.1's engines too, and zlib 1.1 with the block truncation every 8192 symbols); any other "
    "stream refused",
    jj_recognise, jj_list, jj2v3_decode, jj2v3_encoded_size, jj2v3_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = jj2v3_record_kept
};

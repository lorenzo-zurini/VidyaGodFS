/* rolbig.c - the ROLBIG format plugin, versions 1 and 2 (vgplugin.h): Big Huge Games' .big archives of Rise of Nations: Rise of
 * Legends (BIGS/art.big, data.big, interface.big, strings.big, …, and BIGS/patch8/ in patch 2.5). Over the shared engine
 * (vgseg.h): each file is one zlib stream (the zlib family, as zlib makes it again; or its tokens). It reads no side
 * inputs.
 *
 * THE FORMAT, as read from the 21 archives of patch 2.5 (no published description; little-endian; a STRING is its
 * length in UTF-16 code units (32-bit), then those code units, no NUL):
 *   HEAD     11 (32-bit), 1 (a byte), the tool's string ("WAR-BUILDER"), then the KIND (32-bit):
 *            0  an archive of files: the number of files and the same number again (32-bit each);
 *            1  one object compiled from one source (game_constants.big, gametextablemgr.big, ui_render_manager.big):
 *               4 (32-bit), FF FF 00, the source's path (a string: ".\data\rules.xml"), its time and 1 and 1 (32-bit
 *               each); one file follows.
 *   then FF FF 00, and per file an ENTRY: its path (a string: ".\data\ammo.xml", ".\art\…"), two 32-bit words (0 in
 *   every archive seen), the offset of its data in the archive, its decoded size, a 32-bit word (0), its time (a
 *   time_t; -1 for an object), its type (a string: "bxml", "fxo", "string_lookup", the object's name, or empty), and two
 *   bytes (flags: 00 00, 01 01, 04 01, 08 01 seen).
 *   DATA     per file at its offset: its compressed size (32-bit), then its zlib stream (RFC 1950) of that many bytes;
 *            the files' data back to back after the last entry, to the archive's end.
 * Kinds other than 0 and 1, and a kind-0 archive whose two counts differ, are layouts not seen and are refused.
 *
 * VERSION 2 (arc-audit, 12-22) reads the head in general: the word after the tool's string is the number of SOURCES
 * (S), not a kind. S = 0 is version 1's kind 0 (the two counts follow at once); S >= 1 is followed by a 32-bit word
 * (4 for one source, 32 in the cache below: not interpreted, kept in the record), FF FF 00, S sources (a path string
 * and its time each), and then the two counts (equal), FF FF 00 and the entries as above. Version 1's kind 1 is S = 1
 * with counts 1 and 1. One archive version 1 refuses is Rise of Legends' eye candy cache in Disk4C~1.cab
 * (_0E0598E095144F8B916E5AB42AA3DA96, 4,421,917 bytes): S = 21 source XML files (.\art\terrain\tilesets\tilesets.xml,
 * .\data\eyecandy\*.xml, .\audio\audio.xml, ... with their 2006 times), then 14 objects of type
 * "game_eye_candy_dish" (default, desert, dark_glass, ..., "E3 demo"), each one zlib stream (level 6) of 2,651,522
 * bytes. And Disk4C~1.cab's _D1A4B666888D4CA29A6E2924053FBF7C (111,505 bytes): S = 2 (.\audio\audio.xml and
 * .\audio\audio_tracks.xml, the word 4), one object "GameSounds" (the census's probe had taken it for a ZLIBWRAP file).
 * All 44 ROLBIG archives of the four Rise of Legends cabinets list and are made again bit for bit under version 2; version 1
 * refuses these two. Every file version 1 lists, version 2 lists the same way.
 *
 * RECORD: layout ROLBIG/1 (the shared engine's, vgseg.h, magic "VGROLBG1") for both versions: the head, the sources and
 * the entries are its gaps.
 *
 * MEMBERS: every file by its path ('\' separating folders, "." parts dropped: "data/ammo.xml"), its bytes the inflated
 * stream (Rise of Legends' compiled "bxml" and the others: binary, their own formats). A file whose data does not begin
 * with a zlib header is STORED (its bytes as they are) when its compressed size is its decoded size, else refused; so is
 * one whose compressed size is its decoded size and whose stream does not inflate to it within them (multiplayer_
 * data.big's texture_cache.xml: 49 bytes of a stream cut short: list inflates such a file, up to 16 MiB, to see it). Any
 * other zlib stream that does not inflate to its decoded size is kept RAW by the engine (zeros for its bytes). Everything else (the head, the entries, every
 * compressed size) is kept in the record.
 * Recognised: the head's 11 and 1, a tool string of 1 to 256 units, a kind of 0 or 1 and the FF FF 00 where it belongs.
 */
#include "vgsegplug.h"

#include <zlib.h>

static const char MAGIC[8] = { 'V', 'G', 'R', 'O', 'L', 'B', 'G', '1' };
#define WHO "rolbig"
#define RB_TOOL_MAX 256u
#define RB_PATH_MAX 2048u
#define RB_HEAD_PEEK 1200u
#define RB_SAME_MAX (16u << 20)   /* a file whose compressed size is its decoded size: inflated to see it is whole, up to this */
#define RB_SOURCES_MAX 65536u     /* (version 2) at most this many sources in the head */

/* (version 2) the head read in general: S sources (0: none), then the two counts and FF FF 00. 1, or 0 when not one */
static int head2(const vg_reader *c, uint64_t *first, uint64_t *n, char *err, size_t errlen)
{
    unsigned char h[16];
    if (c->size < 24 || rd(c, 0, h, 9) != VG_OK) { seterr(err, errlen, WHO ": too small"); return 0; }
    if (le32(h) != 11 || h[4] != 1) { seterr(err, errlen, WHO ": not a Rise of Legends .big (its 11 and 1)"); return 0; }
    const uint32_t tl = le32(h + 5);
    if (tl == 0 || tl > RB_TOOL_MAX) { seterr(err, errlen, WHO ": a tool string of %u units", tl); return 0; }
    uint64_t p = 9 + 2 * (uint64_t)tl;
    if (p + 4 > c->size || rd(c, p, h, 4) != VG_OK) goto cut;
    const uint32_t ns = le32(h);
    p += 4;
    if (ns > RB_SOURCES_MAX) { seterr(err, errlen, WHO ": %u sources: a layout not seen", ns); return 0; }
    if (ns) {
        if (p + 7 > c->size || rd(c, p, h, 7) != VG_OK) goto cut;
        if (memcmp(h + 4, "\xff\xff\x00", 3) != 0) goto marker;
        p += 7;
        for (uint32_t i = 0; i < ns; ++i) {
            if (p + 4 > c->size || rd(c, p, h, 4) != VG_OK) goto cut;
            const uint32_t sl = le32(h);
            if (sl > RB_PATH_MAX) { seterr(err, errlen, WHO ": source %u's path of %u units", i, sl); return 0; }
            p += 4 + 2 * (uint64_t)sl + 4;
        }
    }
    if (p + 11 > c->size || rd(c, p, h, 11) != VG_OK) goto cut;
    *n = le32(h);
    if (le32(h + 4) != *n) { seterr(err, errlen, WHO ": two file counts that differ (%u, %u): a layout not seen", le32(h), le32(h + 4)); return 0; }
    if (memcmp(h + 8, "\xff\xff\x00", 3) != 0) goto marker;
    *first = p + 11;
    return 1;
marker:
    seterr(err, errlen, WHO ": no FF FF 00 where it belongs");
    return 0;
cut:
    seterr(err, errlen, WHO ": the head is cut short");
    return 0;
}

/* the head: where the files' entries begin (just past FF FF 00) and how many there are. 1, or 0 when not one (why in
 * err when err is given) */
static int head(const vg_reader *c, uint64_t *first, uint64_t *n, char *err, size_t errlen)
{
    unsigned char h[RB_HEAD_PEEK];
    size_t k = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (k < 24 || rd(c, 0, h, k) != VG_OK) { seterr(err, errlen, WHO ": too small"); return 0; }
    if (le32(h) != 11 || h[4] != 1) { seterr(err, errlen, WHO ": not a Rise of Legends .big (its 11 and 1)"); return 0; }
    const uint32_t tl = le32(h + 5);
    size_t p = 9 + 2 * (size_t)tl;
    if (tl == 0 || tl > RB_TOOL_MAX || p + 4 > k) { seterr(err, errlen, WHO ": a tool string of %u units", tl); return 0; }
    const uint32_t kind = le32(h + p);
    p += 4;
    if (kind == 0) {
        if (p + 11 > k) goto cut;
        *n = le32(h + p);
        if (le32(h + p + 4) != *n) { seterr(err, errlen, WHO ": two file counts that differ (%u, %u): a layout not seen", le32(h + p), le32(h + p + 4)); return 0; }
        p += 8;
    } else if (kind == 1) {
        if (p + 11 > k) goto cut;
        if (memcmp(h + p + 4, "\xff\xff\x00", 3) != 0) goto marker;
        p += 7;
        const uint32_t sl = le32(h + p);
        if (sl > RB_PATH_MAX || p + 4 + 2 * (size_t)sl + 12 + 3 > k) goto cut;
        p += 4 + 2 * (size_t)sl + 12;
        *n = 1;
    } else { seterr(err, errlen, WHO ": kind %u: a layout not seen", kind); return 0; }
    if (memcmp(h + p, "\xff\xff\x00", 3) != 0) goto marker;
    *first = p + 3;
    return 1;
marker:
    seterr(err, errlen, WHO ": no FF FF 00 where it belongs");
    return 0;
cut:
    seterr(err, errlen, WHO ": the head is cut short");
    return 0;
}

/* whether the zlib stream at [at, at + n) inflates to exactly want bytes within its n (1, 0; -1 out of memory): asked only
 * of a file whose compressed size is its decoded size, which is STORED when it does not (a stream cut short) */
static int whole_stream(const vg_reader *c, uint64_t at, uint64_t n, uint64_t want)
{
    unsigned char *in = malloc(n ? (size_t)n : 1), *out = malloc((size_t)want + 1);
    int r = -1;
    if (in && out) {
        r = 0;
        z_stream s;
        memset(&s, 0, sizeof s);
        if (rd(c, at, in, (size_t)n) == VG_OK && inflateInit(&s) == Z_OK) {
            s.next_in = in; s.avail_in = (uInt)n; s.next_out = out; s.avail_out = (uInt)want + 1;
            r = inflate(&s, Z_FINISH) == Z_STREAM_END && s.total_out == want && s.avail_in == 0;
            inflateEnd(&s);
        }
    }
    free(in);
    free(out);
    return r;
}

static int parse_v(const vg_reader *c, vgs_parse *P, char *err, size_t errlen, int v2)
{
    memset(P, 0, sizeof *P);
    uint64_t p, n;
    if (!(v2 ? head2(c, &p, &n, err, errlen) : head(c, &p, &n, err, errlen))) return VG_ERR;
    if (n > VG_MAX_MEMBERS || n > c->size / 34) { seterr(err, errlen, WHO ": %llu files do not fit", (unsigned long long)n); return VG_ERR; }
    unsigned char *u = malloc(2 * RB_PATH_MAX), *name = malloc(3 * RB_PATH_MAX);
    if (!u || !name) { free(u); free(name); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char b[28];
    for (uint64_t i = 0; i < n; i++) {
        if (rd(c, p, b, 4) != VG_OK) goto cut;
        const uint32_t nl = le32(b);
        if (nl > RB_PATH_MAX) { seterr(err, errlen, WHO ": file %llu's path of %u units", (unsigned long long)i, nl); goto done; }
        if (rd(c, p + 4, u, 2 * (size_t)nl) != VG_OK || rd(c, p + 4 + 2 * (uint64_t)nl, b, 28) != VG_OK) goto cut;
        const size_t namen = vgs_utf16_to_utf8(u, nl, 0, (char *)name);
        const uint64_t off = le32(b + 8), us = le32(b + 12);
        const uint32_t tl = le32(b + 24);
        if (tl > RB_PATH_MAX) { seterr(err, errlen, WHO ": file %llu's type of %u units", (unsigned long long)i, tl); goto done; }
        p += 4 + 2 * (uint64_t)nl + 28 + 2 * (uint64_t)tl + 2;
        if (p > c->size) goto cut;
        /* its data: the compressed size, then the stream */
        unsigned char d[6];
        if (off < 4 || rd(c, off, d, 6) != VG_OK) { seterr(err, errlen, WHO ": file %llu's data at %llu is outside the archive", (unsigned long long)i, (unsigned long long)off); goto done; }
        const uint64_t cs = le32(d);
        if (cs > c->size - off - 4 || us > VGS_PIECE_MAX) { seterr(err, errlen, WHO ": file %llu's %llu bytes run past the archive's end", (unsigned long long)i, (unsigned long long)cs); goto done; }
        int zhead = cs >= 2 && (d[4] & 0x0f) == 8 && (d[4] >> 4) <= 7 && ((unsigned)d[4] << 8 | d[5]) % 31 == 0;
        if (zhead && cs == us && cs <= RB_SAME_MAX) {
            const int whole = whole_stream(c, off + 4, cs, us);
            if (whole < 0) { seterr(err, errlen, WHO ": out of memory"); goto done; }
            zhead = whole;
        }
        if (!zhead && cs != us) { seterr(err, errlen, WHO ": file %llu is neither a zlib stream nor stored", (unsigned long long)i); goto done; }
        vgs_add_file(P, name, namen);
        vgs_add_piece(P, off + 4, cs, zhead ? us : cs, zhead ? VGS_ZLIB : VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
    goto done;
cut:
    seterr(err, errlen, WHO ": the entries run past the archive's end");
done:
    free(u);
    free(name);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_v(c, P, err, errlen, 0); }
static int parse2(const vg_reader *c, vgs_parse *P, char *err, size_t errlen) { return parse_v(c, P, err, errlen, 1); }

static int rb_recognise(const vg_reader *c)
{
    uint64_t p, n;
    return head(c, &p, &n, NULL, 0);
}

static int rb2_recognise(const vg_reader *c)
{
    uint64_t p, n;
    return head2(c, &p, &n, NULL, 0);
}

VGS_PLUGIN_CALLS(rb, parse, MAGIC, WHO, 0)
VGS_PLUGIN_CALLS(rb2, parse2, MAGIC, WHO, 0)

const vg_plugin vg_plugin_rolbig = {
    VG_PLUGIN_ABI, "ROLBIG", 1,
    "Rise of Nations: Rise of Legends .big (\"WAR-BUILDER\": UTF-16 paths, each file a zlib stream made again by the zlib family)",
    rb_recognise, rb_list, rb_decode, rb_encoded_size, rb_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rb_record_kept
};

/* VERSION 2: the head read in general (any number of sources before the files): Rise of Legends' eye candy cache. The
 * record layout stays ROLBIG/1 (magic "VGROLBG1"). */
const vg_plugin vg_plugin_rolbig2 = {
    VG_PLUGIN_ABI, "ROLBIG", 2,
    "Rise of Nations: Rise of Legends .big: as version 1, and a head listing any number of source files (the eye candy "
    "cache)",
    rb2_recognise, rb2_list, rb2_decode, rb2_encoded_size, rb2_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rb2_record_kept
};

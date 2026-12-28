/* zstd.c - the ZSTD and ZSTDDICT format plugins, versions 1, 2 and 3 (vgplugin.h): zstd files (.zst, .zs: one frame or
 * several, skippable frames among them), their content the decoded bytes of all their frames as one file ("data").
 *
 * VERSION 2 (ZSTD 2 and ZSTDDICT 2, arc-goozstd, 12-28) MAKES EVERY FRAME AGAIN EXACTLY OR REFUSES THE FILE (USER 12-28:
 * "we should remove the fallback so it doesnt happen again, and consider such a case a plugin gap"). Its record holds
 * parameters and layout alone: per frame the exact path that made it (the encoder, its level, the mode, the frame's flags)
 * and the CRCs that check it; the bytes that are not frames (skippable frames, what follows the last frame) as layout. No
 * model, no kept frame bytes, no corrections: a frame no exact path makes bit for bit refuses the whole file (decode fails,
 * naming the frame: a plugin gap, for a new version). Its exact paths are version 1's MADE ones (below: the level-19
 * encoders adapted from 1.4.5, 1.3.7 and 1.5.7, STREAM or ONCE, with the frame's flags and the window rule; ZSTDDICT 2 with
 * the dictionary attached or loaded), and one more, tried first: zstd 1.5.2's level 9 in one call (ZSTD_compress2), for
 * frames that give their content size and need no dictionary: World of Goo 2's .image frames (behind a 36-byte head that
 * ZSTWRAP keeps). That game links a libzstd that calls itself 1.5.3 (zstd's development branch between 1.5.2 and 1.5.4;
 * level 9 makes the same bytes in both releases). The encoder is zstd152/zs152.c, with 1.5.2's lazy strategies and row
 * match finder adapted into it. Such a frame no longer than its window (single segment) is made by the streaming encoder,
 * its last piece fed with the end (the same bytes, in bounded memory); a longer one is made in memory (at most ONCE_MAX
 * bytes of content), as ZSTD_compress2's one pass gives other bytes than the streaming calls once the window turns.
 * RECORD, LAYOUT 2: layout 1's (below) with the trailer "VGZSREC2", every unit a made unit (kind 1), its libzstd 0 to 3
 * (3: 1.5.2, at level 9 alone, never ONCE, the content size in the header, no dictionary; the others at level 19). Version 2
 * closes layout 2 alone; ZSTD 1 and ZSTDDICT 1 write and close layout 1 alone, as they always did.
 *
 * VERSION 3 (ZSTD 3 and ZSTDDICT 3, arc-zstdlevels, 12-28) makes ordinary zstd frames again: every level 1 to 19 of five
 * libzstd releases whose compressors are adapted whole (every strategy: fast, dfast, greedy, lazy, lazy2, btlazy2, btopt,
 * btultra, btultra2), 1.5.7 (zstd157/zs157.c), 1.5.5 (zstd155/zs155.c), 1.5.2 (zstd152/zs152.c), 1.4.8 (zstd148/zs148.c)
 * and 1.4.5 (zstd145/zs145.c), each by three paths: STREAM (the streaming calls, pieces with the end after them or,
 * ENDLAST, with the last of them: the zstd command line), CALL (ZSTD_compress2: the whole content at once; the zstd 1.5.5
 * command line run with -T1 or --single-thread makes these bytes too, checked on systemd's afl-corrupted-journals.tar.zst)
 * and ONCE (ZSTD_compress, ZSTD_compressCCtx, ZSTD_compress_usingDict: one pass, the dictionary loaded afresh). Other
 * releases' frames are made where their bytes are one of these releases' (checked with the real libraries on a 3 MB source
 * tarball: 1.4.2 to 1.4.4 make 1.4.5's at every level, 1.4.7 and 1.4.9 make 1.4.8's, 1.5.1 makes 1.5.2's, 1.5.4 makes
 * 1.5.5's or 1.5.2's, 1.5.6 makes 1.5.5's up to level 12, 1.5.0 makes 1.4.8's at levels 1 and 3). It keeps every exact
 * path of version 2 (USER 12-28: every new version carries all exact paths), tried first in version 2's order, and refuses
 * a frame no path makes (a plugin gap), as version 2 does. Levels 20 to 22 and the negative levels are not tried (no frame
 * in the library needs them; the encoders keep them), nor 1.3.7 at levels other than 19. What made the library's frames
 * (arc-zstdlevels' census, zstdlevels.md): systemd's test files (level 19 of 1.5.2, 1.5.5 and 1.4.8, the zstd command
 * line), OpenRCT2's .park files (1.5.7 level 7, ZSTD_compress2 without the content size), Blender's .blend files (1.5.7
 * level 3, one call per frame), Luigi's Mansion Recompiled's pipeline cache (1.5.7 level 19 by ZSTD_compress2), and version
 * 2's own (Tears of the Kingdom, World of Goo 2).
 *   THE SEARCH, before any encoder runs: the header's window (a frame that states one is tried only by the candidates
 * whose window it is), a single-segment frame only by candidates whose window holds its content, and one candidate per
 * release, path and set of compression parameters for this content (levels that come to the same parameters make the same
 * bytes). Each candidate then runs until its first byte that differs: a streamed one is fed a block at a time over the
 * first MiB, a one-call one is given room for its first block and a block more (it writes that block and stops), so a
 * wrong candidate costs about one block of encoding. At worst a frame costs one run per candidate left (CAND_MAX at most:
 * 7 of version 2's paths and up to 5 releases x 19 levels x 3 paths, 4 for a content of whole blocks) and one whole run for
 * the path that makes it. The file's last made path is tried first, then its release and level by the other paths, so a
 * file of many frames by one encoder pays the search once.
 *   RECORD, LAYOUT 3: layout 2's index with the trailer "VGZSREC3": per made unit the RELEASE (10307 1.3.7, 10405 1.4.5,
 * 10408 1.4.8, 10502 1.5.2, 10505 1.5.5, 10507 1.5.7) in place of layout 2's libzstd number, the flags (layout 2's, and bit 5
 * CALL, bit 6 ENDLAST; neither ONCE nor CALL: STREAM), the level and the segment CRCs. A new layout because layout 2's
 * readers allow neither these releases nor these levels. 1.3.7 at level 19 alone, STREAM or ONCE; the others at levels 1
 * to 19 by any path. Version 3 closes layout 3 alone.
 *
 *   ZSTD      frames that need no dictionary. It reads no side inputs.
 *   ZSTDDICT  frames made with a dictionary. SIDE INPUT 1 (nsides = 1) is the dictionary: a zstd dictionary (magic
 *             37 A4 30 EC, its ID, its entropy tables and content) or raw content, the bytes libzstd was given. The record
 *             names it by its ID, size and CRC-32 (never copies it) and refuses another. A frame whose header names a
 *             dictionary is decoded with it (its ID must be the side's); a frame that names none, without it first, then
 *             with it.
 *
 * THE FORMAT. A frame is the magic 28 B5 2F FD, a header (its descriptor byte: content size field, single segment, checksum,
 * dictionary ID field; the window, the dictionary ID, the content size), BLOCKS (a 3-byte header: last, type raw/RLE/
 * compressed, size; then its bytes, one for RLE) and, when the descriptor says so, a 4-byte checksum. A skippable frame is
 * a magic 50..5F 2A 4D 18, a 4-byte size and that many bytes. Bytes after the last frame that are not one are kept.
 *
 * Every byte that is not a zstd frame (skippable frames, what follows the last frame) is LAYOUT, kept in the record. Each
 * zstd frame is a UNIT:
 *   MADE   when a level-19 encoder adapted from libzstd makes the frame again from its content: zstd 1.4.5
 *          (zstd145/zs145.c), 1.3.7 (zstd137/zs137.c) or 1.5.7 (zstd157/zs157.c: what the Tears of the Kingdom PC recomp's
 *          own patches were made with; its STREAM is ZSTD_compress2's one pass, always made in memory), the dictionary
 *          attached the way the streaming calls do (STREAM: ZSTD_compress2, ZSTD_compressStream2) or loaded afresh with
 *          the whole content in place (ONCE: ZSTD_compress_usingDict, ZSTD_compress_advanced), with the frame's flags
 *          (checksum, dictionary ID, content size). Level 19 is what Nintendo's tools used for Tears of the Kingdom (1.4.5
 *          STREAM or ONCE, and 1.3.7 ONCE for its terrain); the adapted encoders keep its strategies alone. A ONCE frame
 *          whose content is no longer than its window is made by the streaming encoder (the same bytes, in bounded
 *          memory); a longer one is made in memory (at most ONCE_MAX bytes). A frame whose header states its window is
 *          tried only where it is that window.
 *   MODEL  else, when zsmodel.c reads the frame to its sequences and entropy choices (zsdec.h) and keeps them as a
 *          correction against its predictions, writing it again with its own coders (zswrite.h), for frames of at most
 *          ZSM_CONTENT_MAX bytes of content;
 *   RAW    else (its bytes in the record).
 *
 * The record keeps a CRC-32 of every 1 MiB of a made unit's bytes; the encoder gives no byte of a segment until it has made
 * the whole segment and its CRC is the record's, so a libzstd that made other bytes is refused there, never wrong bytes.
 *
 * RECORD: the layout, the raw units' bytes and the model units' bodies, in file order; then the INDEX, all varints: the
 * dictionary (ZSTDDICT: its ID, size and CRC-32; ZSTD: none), the number of units, per unit the layout bytes before it, its
 * bytes, its decoded bytes, its kind (0 raw, 1 made, 2 model) and with it (made) the libzstd (0: 1.4.5, 1: 1.3.7, 2: 1.5.7; layout 2: 3, 1.5.2), its
 * flags (bit 0 ONCE, 1 checksum, 2 dictionary ID in the header, 3 content size in the header, 4 the dictionary used) and
 * level (zigzag) and its segment CRCs, or (model) its flags (bit 4), its body's size and the frame's CRC-32; then the layout bytes after the last unit; then a
 * 40-byte trailer: "VGZSREC1", the file's size, the content's size, where the index begins and how long it is.
 *
 * LIST walks the frames' headers and blocks (no decoding, except a frame whose header has no content size, decoded to find
 * it). DECODE decodes each frame once (with the plugin's own decoder, zsdec.c) and tries the candidates on it, each compared as it
 * makes bytes and dropped at the first difference. The ENCODER makes a made unit from its start, forward (a read before
 * what it has made starts it again); a ONCE frame made in memory and a model unit are made whole and kept while read.
 *
 * Bounds: at most 2^24 frames; a frame's content at most 2^46 bytes; its window at most 2^27 (the decoder's limit);
 * blocks of at most 128 KiB. Recognised: the frame magic and a descriptor without its reserved bit (or a skippable
 * frame followed by one).
 */
#include "vgplugin.h"
#include "zsdec.h"
#include "zsengine.h"
#include "zsmodel.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define TRAILER 40
#define BUFN (1u << 20)
#define SEG (1u << 20)
#define MAX_UNITS (1u << 24)
#define MEM_MAX (256ull << 20)            /* a frame decoded into memory for its tries (ONCE in memory needs it), at most */
#define ONCE_MAX MEM_MAX
#define DICT_MAX (64u << 20)
#define USIZE_MAX (1ull << 46)
#define ZMAGIC 0xFD2FB528u

static const unsigned char MAGIC[8] = { 'V', 'G', 'Z', 'S', 'R', 'E', 'C', '1' };
static const unsigned char MAGIC2[8] = { 'V', 'G', 'Z', 'S', 'R', 'E', 'C', '2' };   /* layout 2 (ZSTD 2) */
static const unsigned char MAGIC3[8] = { 'V', 'G', 'Z', 'S', 'R', 'E', 'C', '3' };   /* layout 3 (ZSTD 3) */
#define V152 3u                   /* a made unit's libzstd: zstd 1.5.2 at level 9 (layout 2 only) */
#define V152_LEVEL 9
#define V148 4u                   /* (ZSTD 3, layout 3) zstd 1.4.8 and 1.5.5, every level */
#define V155 5u
#define NREL 6u
#define LEVEL_MIN 1               /* ZSTD 3 makes levels 1 to 19 of the releases that keep every strategy */
#define LEVEL_MAX 19
#define BLOCK (128u << 10)        /* libzstd's block */

/* the encoders, by the number layouts 1 and 2 give a made unit's libzstd (0 to 3) and ZSTD 3's two more (4, 5); layout 3
 * names each by its release (major * 10000 + minor * 100 + patch); `all`: it keeps every strategy (levels 1 to 19 tried;
 * 1.4.5 since arc-zstdlevels), else level 19 alone (1.3.7); `call`: its engine has ZSTD_compress2 */
typedef struct zrel {
    unsigned release;
    int all, call;
    void *(*open)(const vgzs_cfg *, const void *, size_t);
    int (*step)(void *, const void *, size_t, size_t *, void *, size_t, size_t *, int);
    void (*close)(void *);
    size_t (*once)(const vgzs_cfg *, const void *, size_t, const void *, size_t, void *, size_t);
    unsigned (*wlog)(const vgzs_cfg *, size_t);
    void (*cparams)(const vgzs_cfg *, size_t, unsigned *);
} zrel;
static const zrel REL[NREL] = {
    { 10405, 1, 1, zs145_enc_open, zs145_enc_step, zs145_enc_close, zs145_enc_once, zs145_window_log, zs145_cparams },
    { 10307, 0, 0, zs137_enc_open, zs137_enc_step, zs137_enc_close, zs137_enc_once, zs137_window_log, NULL },
    { 10507, 1, 1, zs157_enc_open, zs157_enc_step, zs157_enc_close, zs157_enc_once, zs157_window_log, zs157_cparams },
    { 10502, 1, 1, zs152_enc_open, zs152_enc_step, zs152_enc_close, zs152_enc_once, zs152_window_log, zs152_cparams },
    { 10408, 1, 1, zs148_enc_open, zs148_enc_step, zs148_enc_close, zs148_enc_once, zs148_window_log, zs148_cparams },
    { 10505, 1, 1, zs155_enc_open, zs155_enc_step, zs155_enc_close, zs155_enc_once, zs155_window_log, zs155_cparams },
};
static int rel_of(uint64_t release, unsigned *ver) { for (unsigned i = 0; i < NREL; ++i) if (REL[i].release == release) { *ver = i; return 0; } return -1; }

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static int rdall(const vg_reader *r, uint64_t at, unsigned char *buf, uint64_t n)
{
    while (n) {
        size_t k = n < BUFN ? (size_t)n : BUFN;
        if (rd(r, at, buf, k) != VG_OK) return VG_ERR;
        at += k; buf += k; n -= k;
    }
    return VG_OK;
}

/* ---- the dictionary ------------------------------------------------------------------------------------------------- */

typedef struct zdict { unsigned char *p; size_t n; uint32_t id, crc; zsd_dict z; } zdict;

/* a zstd dictionary's ID (0: raw content, which has none) */
static uint32_t dict_id_of(const unsigned char *p, size_t n) { return n >= 8 && rd32(p) == 0xEC30A437u ? rd32(p + 4) : 0; }

static int dict_load(const vg_reader *side, zdict *d, char *err, size_t errlen)
{
    memset(d, 0, sizeof *d);
    if (side->size == 0 || side->size > DICT_MAX) { seterr(err, errlen, "zstd: the dictionary is empty or over %u bytes", DICT_MAX); return VG_ERR; }
    d->n = (size_t)side->size;
    d->p = malloc(d->n);
    if (!d->p) { seterr(err, errlen, "zstd: out of memory"); return VG_ERR; }
    if (rdall(side, 0, d->p, d->n) != VG_OK) { free(d->p); d->p = NULL; seterr(err, errlen, "zstd: the dictionary does not read"); return VG_ERR; }
    d->id = dict_id_of(d->p, d->n);
    d->crc = (uint32_t)crc32(0, d->p, (uInt)d->n);
    if (zsd_dict_load(&d->z, d->p, d->n)) { free(d->p); d->p = NULL; seterr(err, errlen, "zstd: the dictionary's tables do not read"); return VG_ERR; }
    return VG_OK;
}

/* ---- the walk: frames by their headers and blocks ------------------------------------------------------------------- */

typedef struct zunit {
    uint64_t at, n, usize;
    uint32_t did;             /* the dictionary ID the header names (0: none) */
    unsigned fhd, wlog;       /* the descriptor; the window log (single segment: 0) */
    int has_size;             /* the header gives the content size (usize then is it) */
} zunit;
typedef struct zwalk { zunit *u; uint64_t n, cap, content_size; } zwalk;

static void zwalk_free(zwalk *w) { free(w->u); memset(w, 0, sizeof *w); }

/* a zstd frame at `at`: its header and the end of its last block (and checksum). 0, or -1: not a whole frame */
static int frame_scan(const vg_reader *c, uint64_t at, zunit *u)
{
    unsigned char h[18];
    memset(u, 0, sizeof *u);
    if (c->size - at < 6 || rd(c, at, h, 5) != VG_OK || rd32(h) != ZMAGIC) return -1;
    unsigned fhd = h[4];
    if (fhd & 0x08) return -1;
    unsigned fcs_flag = fhd >> 6, ss = (fhd >> 5) & 1, did_flag = fhd & 3;
    unsigned did_n = did_flag == 3 ? 4 : did_flag, fcs_n = fcs_flag ? 1u << fcs_flag : ss;
    unsigned hn = 5 + !ss + did_n + fcs_n;
    if (c->size - at < hn + 3 || rd(c, at, h, hn) != VG_OK) return -1;
    unsigned p = 5;
    u->fhd = fhd;
    if (!ss) {
        unsigned wd = h[p++], e = wd >> 3;
        if (e + 10 > 27) return -1;   /* over the decoder's window limit */
        u->wlog = e + 10;
    }
    for (unsigned i = 0; i < did_n; ++i) u->did |= (uint32_t)h[p + i] << (8 * i);
    p += did_n;
    uint64_t fcs = 0;
    for (unsigned i = 0; i < fcs_n; ++i) fcs |= (uint64_t)h[p + i] << (8 * i);
    if (fcs_n == 2) fcs += 256;
    u->has_size = fcs_n > 0;
    if (u->has_size) { if (fcs > USIZE_MAX) return -1; u->usize = fcs; }
    uint64_t q = at + hn;
    for (;;) {
        unsigned char b[3];
        if (rd(c, q, b, 3) != VG_OK) return -1;
        uint32_t bh = b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16;
        unsigned last = bh & 1, type = (bh >> 1) & 3;
        uint32_t size = bh >> 3;
        if (type == 3 || size > (128u << 10)) return -1;
        uint64_t k = type == 1 ? 1 : size;
        q += 3;
        if (k > c->size - q) return -1;
        q += k;
        if (last) break;
    }
    if (fhd & 4) { if (c->size - q < 4) return -1; q += 4; }
    u->at = at;
    u->n = q - at;
    return 0;
}

static int skippable_at(const vg_reader *c, uint64_t at, uint64_t *n)
{
    unsigned char h[8];
    if (c->size - at < 8 || rd(c, at, h, 8) != VG_OK || (rd32(h) & 0xFFFFFFF0u) != 0x184D2A50u) return 0;
    uint64_t k = 8 + (uint64_t)rd32(h + 4);
    if (k > c->size - at) return 0;
    *n = k;
    return 1;
}

static int zs_recognise(const vg_reader *c)
{
    zunit u;
    uint64_t at = 0, k;
    if (c->size < 9) return 0;
    if (skippable_at(c, 0, &k)) at = k;
    unsigned char h[5];
    if (c->size - at < 9 || c->read(c->ctx, at, h, 5) != VG_OK || rd32(h) != ZMAGIC || (h[4] & 8)) return 0;
    (void)u;
    return 1;
}

/* ---- decoding one frame --------------------------------------------------------------------------------------------- */

typedef int (*sink_fn)(void *user, const unsigned char *p, size_t n);

/* a decoder: the dictionary it decodes with (NULL: none) */
typedef struct zdec { const zsd_dict *dict; } zdec;

static int zrd_read(void *ctx, uint64_t at, void *buf, size_t n) { return rd((const vg_reader *)ctx, at, buf, n) == VG_OK ? 0 : -1; }
typedef struct zsk { sink_fn sink; void *user; } zsk;
static int zs_sink(void *ctx, const unsigned char *p, size_t n) { zsk *k = ctx; return k->sink ? k->sink(k->user, p, n) : 0; }

/* frame [at, at+n) decoded (zsdec.c) with d's dictionary: 0 when it decodes to its end exactly (its decoded size *usize),
 * else -1 (or the sink's stop: 1) */
static int zs_inflate(const vg_reader *c, uint64_t at, uint64_t n, const zdec *d, unsigned char *in, unsigned char *out, sink_fn sink,
                      void *user, uint64_t *usize)
{
    (void)in; (void)out;
    uint64_t used = 0, made = 0;
    zsk k = { sink, user };
    char e[96];
    int r = zsd_frame(zrd_read, (void *)c, at, n, d->dict, zs_sink, &k, &used, &made, e, sizeof e);
    if (r == 1) return 1;
    if (r || used != n || made > USIZE_MAX) return -1;
    *usize = made;
    return 0;
}

/* the frames of a file; dec0 (no dictionary) and dec1 (the dictionary, or NULL). need_sizes: decode the frames whose
 * header has no content size (and check the dictionary each needs). */
static int walk(const vg_reader *c, const zdict *dict, int need_sizes, zwalk *w, char *err, size_t errlen)
{
    memset(w, 0, sizeof *w);
    uint64_t pos = 0, total = 0;
    zdec d0 = { NULL }, d1 = { dict ? &dict->z : NULL };
    unsigned char *in = NULL, *out = NULL;
    int rc = VG_OK;
    while (pos < c->size) {
        uint64_t k;
        if (skippable_at(c, pos, &k)) { pos += k; continue; }
        zunit u;
        if (frame_scan(c, pos, &u) != 0) break;
        if (u.did && (!dict || u.did != dict->id)) {
            if (!dict) seterr(err, errlen, "zstd: frame %llu needs dictionary %u (ZSTDDICT)", (unsigned long long)w->n, u.did);
            else seterr(err, errlen, "zstd: frame %llu needs dictionary %u, the side input is dictionary %u", (unsigned long long)w->n, u.did, dict->id);
            rc = VG_ERR;
            break;
        }
        if (need_sizes && !u.has_size) {
            if (!in) {
                in = malloc(BUFN); out = malloc(BUFN);
                if (!in || !out) { seterr(err, errlen, "zstd: out of memory"); rc = VG_ERR; break; }
            }
            uint64_t us;
            if (zs_inflate(c, u.at, u.n, &d0, in, out, NULL, NULL, &us) != 0 && (!d1.dict || zs_inflate(c, u.at, u.n, &d1, in, out, NULL, NULL, &us) != 0)) break;
            u.usize = us;
        }
        if (w->n == MAX_UNITS) { seterr(err, errlen, "zstd: over %u frames", MAX_UNITS); rc = VG_ERR; break; }
        if (w->n == w->cap) {
            uint64_t cap = w->cap ? w->cap * 2 : 16;
            zunit *q = realloc(w->u, (size_t)cap * sizeof *q);
            if (!q) { seterr(err, errlen, "zstd: out of memory"); rc = VG_ERR; break; }
            w->u = q;
            w->cap = cap;
        }
        w->u[w->n++] = u;
        total += u.usize;
        if (total > USIZE_MAX) { seterr(err, errlen, "zstd: too much content"); rc = VG_ERR; break; }
        pos = u.at + u.n;
    }
    free(in);
    free(out);
    if (rc == VG_OK && w->n == 0) { seterr(err, errlen, "zstd: no zstd frame"); rc = VG_ERR; }
    if (rc != VG_OK) { zwalk_free(w); return VG_ERR; }
    w->content_size = total;
    return VG_OK;
}

static int list_common(const vg_reader *c, const zdict *dict, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!zs_recognise(c)) { seterr(err, errlen, "zstd: not a zstd file"); return VG_ERR; }
    zwalk w;
    if (walk(c, dict, 1, &w, err, errlen) != VG_OK) return VG_ERR;
    vg_extent x = { 0, w.content_size };
    vg_member m = { "data", w.content_size, VG_FILE, VG_IN_CONTENT, NULL, w.content_size ? 1 : 0, &x };
    zwalk_free(&w);
    int r = fn(user, &m);
    if (r != VG_OK && r != VG_STOP) { seterr(err, errlen, "zstd: listing stopped by its caller"); return VG_ERR; }
    return VG_OK;
}

/* ---- the index ------------------------------------------------------------------------------------------------------ */

#define F_ONCE 1u
#define F_CHECKSUM 2u
#define F_DICTID 4u
#define F_SIZE 8u
#define F_USEDICT 16u
#define F_CALL 32u                /* (layout 3; in memory also layouts 1 and 2's 1.5.7 and 1.5.2 units without ONCE) one call of
                                     ZSTD_compress2, the whole content at once */
#define F_ENDLAST 64u             /* (layout 3) STREAM: the end fed with the last piece (the zstd command line and most
                                     streaming loops), not after it; it matters for a content of whole blocks alone */
#define K_RAW 0u
#define K_MADE 1u
#define K_MODEL 2u

typedef struct ux {
    uint64_t gap, at, n, usize, content_at, gap_rec, raw_rec, body_n, crc_first, mcrc;
    unsigned kind, ver, flags;
    int level;
} ux;
typedef struct zindex {
    uint64_t container_size, content_size, index_at, index_n, n, last_gap, last_gap_at, last_gap_rec;
    uint64_t has_dict, dict_id, dict_n, dict_crc;
    unsigned layout;          /* 1, 2 or 3 (the trailer's magic) */
    ux *u;
    uint32_t *crc;
    uint64_t ncrc;
} zindex;

typedef struct vbuf { unsigned char *p; size_t n, cap; int oom; } vbuf;
static void vb_put(vbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void vb_v(vbuf *b, uint64_t v)
{
    unsigned char t[10];
    size_t n = 0;
    do { t[n] = (unsigned char)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    vb_put(b, t, n);
}

static int iv(const unsigned char *p, size_t n, size_t *i, uint64_t *v)
{
    *v = 0;
    for (int s = 0; s < 64; s += 7) {
        if (*i >= n) return -1;
        unsigned b = p[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        *v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static int addto(uint64_t *v, uint64_t d, uint64_t lim) { if (*v > lim || d > lim - *v) return -1; *v += d; return 0; }

static uint64_t zz(int v) { return v < 0 ? ((uint64_t)(-(int64_t)v) << 1) - 1 : (uint64_t)v << 1; }
static int unzz(uint64_t v, int *out) { if (v > (1u << 20)) return -1; *out = (v & 1) ? -(int)((v + 1) >> 1) : (int)(v >> 1); return 0; }

static void put_index(vbuf *b, unsigned layout, const zdict *dict, const ux *u, uint64_t n, const uint32_t *crc, uint64_t last_gap,
                      uint64_t container_size, uint64_t content_size, uint64_t index_at)
{
    size_t start = b->n;
    vb_v(b, dict ? 1 : 0);
    if (dict) { vb_v(b, dict->id); vb_v(b, dict->n); vb_v(b, dict->crc); }
    vb_v(b, n);
    for (uint64_t i = 0; i < n; ++i) {
        vb_v(b, u[i].gap); vb_v(b, u[i].n); vb_v(b, u[i].usize); vb_v(b, u[i].kind);
        if (u[i].kind == K_MADE) {
            /* layouts 1 and 2: the libzstd's number (0 to 3), ONCE or not (1.5.7's and 1.5.2's without ONCE are
             * ZSTD_compress2's); layout 3: the release, and ONCE, CALL or neither (STREAM) said in the flags */
            if (layout == 3) { vb_v(b, REL[u[i].ver].release); vb_v(b, u[i].flags); }
            else { vb_v(b, u[i].ver); vb_v(b, u[i].flags & ~(F_CALL | F_ENDLAST)); }
            vb_v(b, zz(u[i].level));
            for (uint64_t k = 0; k < (u[i].n + SEG - 1) / SEG; ++k) vb_v(b, crc[u[i].crc_first + k]);
        } else if (u[i].kind == K_MODEL) { vb_v(b, u[i].flags); vb_v(b, u[i].body_n); vb_v(b, u[i].mcrc); }
    }
    vb_v(b, last_gap);
    unsigned char t[TRAILER];
    memcpy(t, layout == 3 ? MAGIC3 : layout == 2 ? MAGIC2 : MAGIC, 8);
    wr64(t + 8, container_size); wr64(t + 16, content_size); wr64(t + 24, index_at); wr64(t + 32, b->n - start);
    vb_put(b, t, TRAILER);
}

/* the trailer of a record of layout 1 (ZSTD 1, ZSTDDICT 1) or of layout 2 (ZSTD 2, ZSTDDICT 2): each version closes its own */
static int read_trailer(const vg_reader *record, unsigned layout_want, zindex *x, char *err, size_t errlen)
{
    unsigned char t[TRAILER];
    memset(x, 0, sizeof *x);
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) {
        seterr(err, errlen, "zstd: the record is not a ZSTD record"); return VG_ERR;
    }
    if (layout_want == 1 && memcmp(t, MAGIC, 8) == 0) x->layout = 1;
    else if (layout_want == 2 && memcmp(t, MAGIC2, 8) == 0) x->layout = 2;
    else if (layout_want == 3 && memcmp(t, MAGIC3, 8) == 0) x->layout = 3;
    else {
        seterr(err, errlen, layout_want == 3 ? "zstd: the record is not a ZSTD 3 record" : layout_want == 2 ? "zstd: the record is not a ZSTD 2 record"
                                                                                            : "zstd: the record is not a ZSTD 1 record");
        return VG_ERR;
    }
    x->container_size = rd64(t + 8); x->content_size = rd64(t + 16); x->index_at = rd64(t + 24); x->index_n = rd64(t + 32);
    if (x->index_at > record->size - TRAILER || x->index_n != record->size - TRAILER - x->index_at || x->index_n > (1u << 30)) {
        seterr(err, errlen, "zstd: the record's index does not fit it"); return VG_ERR;
    }
    return VG_OK;
}

static void free_index(zindex *x) { free(x->u); free(x->crc); x->u = NULL; x->crc = NULL; }

/* the index; with_dict: the plugin's (ZSTDDICT, ZSTD 0); layout_want: 1 (ZSTD 1, ZSTDDICT 1) or 2 (ZSTD 2, ZSTDDICT 2: made
 * units alone) */
static int load_index(const vg_reader *record, uint64_t content_size, int with_dict, unsigned layout_want, zindex *x, char *err, size_t errlen)
{
    if (read_trailer(record, layout_want, x, err, errlen) != VG_OK) return VG_ERR;
    if (x->content_size != content_size) { seterr(err, errlen, "zstd: the content is not the size its record says"); return VG_ERR; }
    unsigned char *p = malloc(x->index_n ? (size_t)x->index_n : 1);
    if (!p || rd(record, x->index_at, p, (size_t)x->index_n) != VG_OK) { free(p); seterr(err, errlen, "zstd: the record's index does not read"); return VG_ERR; }
    size_t i = 0, n = (size_t)x->index_n;
    uint64_t nu = 0;
    int bad = iv(p, n, &i, &x->has_dict) || x->has_dict != (uint64_t)with_dict;
    if (!bad && x->has_dict) bad = iv(p, n, &i, &x->dict_id) || iv(p, n, &i, &x->dict_n) || iv(p, n, &i, &x->dict_crc) ||
                                   x->dict_id > 0xffffffffu || x->dict_n == 0 || x->dict_n > DICT_MAX || x->dict_crc > 0xffffffffu;
    if (!bad) bad = iv(p, n, &i, &nu) || nu == 0 || nu > n / 5 || nu > MAX_UNITS;
    if (!bad) {
        x->u = calloc((size_t)nu, sizeof *x->u);
        x->crc = calloc(n + 1, sizeof *x->crc);
        if (!x->u || !x->crc) { free(p); free_index(x); seterr(err, errlen, "zstd: out of memory"); return VG_ERR; }
        x->n = nu;
    }
    uint64_t at = 0, cat = 0, rat = 0, nc = 0;
    for (uint64_t k = 0; !bad && k < nu; ++k) {
        ux *u = &x->u[k];
        uint64_t kind, ver = 0, flags = 0, lv = 0;
        if (iv(p, n, &i, &u->gap) || iv(p, n, &i, &u->n) || iv(p, n, &i, &u->usize) || iv(p, n, &i, &kind) || kind > K_MODEL ||
            u->n < 6 || (x->layout >= 2 && kind != K_MADE)) { bad = 1; break; }
        u->kind = (unsigned)kind;
        if (kind == K_MADE && x->layout == 3) {
            /* the release, its paths and levels: 1.3.7 and 1.4.5 at level 19, STREAM or ONCE; the others at levels 1 to 19,
             * STREAM, ONCE or CALL; ENDLAST with STREAM alone; a path made whole no longer than ONCE_MAX */
            uint64_t release;
            unsigned rv;
            if (iv(p, n, &i, &release) || iv(p, n, &i, &flags) || iv(p, n, &i, &lv) || rel_of(release, &rv) || flags > 127 ||
                unzz(lv, &u->level)) { bad = 1; break; }
            ver = rv;
            if (REL[rv].all ? (u->level < LEVEL_MIN || u->level > LEVEL_MAX) : u->level != 19) { bad = 1; break; }
            if ((flags & F_ONCE) && (flags & F_CALL)) { bad = 1; break; }
            if ((flags & F_ENDLAST) && (flags & (F_ONCE | F_CALL))) { bad = 1; break; }
            if ((flags & F_CALL) && !REL[rv].call) { bad = 1; break; }
            if ((flags & (F_ONCE | F_CALL)) && u->usize > ONCE_MAX) { bad = 1; break; }
        } else if (kind == K_MADE) {
            if (iv(p, n, &i, &ver) || iv(p, n, &i, &flags) || iv(p, n, &i, &lv) || ver > (x->layout == 2 ? V152 : 2u) || flags > 31 ||
                unzz(lv, &u->level) || u->level != (ver == V152 ? V152_LEVEL : 19)) { bad = 1; break; }
            if (((flags & F_ONCE) || ver >= 2) && u->usize > ONCE_MAX) { bad = 1; break; }
            if (ver == V152 && ((flags & (F_ONCE | F_DICTID | F_USEDICT)) || !(flags & F_SIZE))) { bad = 1; break; }
            if (ver >= 2 && !(flags & F_ONCE)) flags |= F_CALL;   /* (1.5.7's and 1.5.2's paths without ONCE are ZSTD_compress2's) */
        } else if (kind == K_MODEL) {
            if (iv(p, n, &i, &flags) || iv(p, n, &i, &u->body_n) || iv(p, n, &i, &u->mcrc) || u->mcrc > 0xffffffffu ||
                (flags & ~(uint64_t)F_USEDICT) || u->body_n == 0 ||
                u->usize > ZSM_CONTENT_MAX || u->n > ZSM_FRAME_MAX) { bad = 1; break; }
        }
        if (!x->has_dict && (flags & F_USEDICT)) { bad = 1; break; }
        u->ver = (unsigned)ver; u->flags = (unsigned)flags;
        u->gap_rec = rat;
        if (addto(&rat, u->gap, x->index_at) || addto(&at, u->gap, x->container_size)) { bad = 1; break; }
        u->at = at;
        u->content_at = cat;
        if (addto(&at, u->n, x->container_size) || addto(&cat, u->usize, x->content_size)) { bad = 1; break; }
        if (kind == K_RAW) { u->raw_rec = rat; if (addto(&rat, u->n, x->index_at)) bad = 1; continue; }
        if (kind == K_MODEL) { u->raw_rec = rat; if (addto(&rat, u->body_n, x->index_at)) bad = 1; continue; }
        uint64_t segs = (u->n + SEG - 1) / SEG;
        if (segs > n - nc) { bad = 1; break; }
        u->crc_first = nc;
        for (uint64_t s = 0; s < segs; ++s) {
            uint64_t v;
            if (iv(p, n, &i, &v) || v > 0xffffffffu) { bad = 1; break; }
            x->crc[nc++] = (uint32_t)v;
        }
    }
    if (!bad && iv(p, n, &i, &x->last_gap)) bad = 1;
    free(p);
    if (!bad) {
        x->ncrc = nc;
        x->last_gap_at = at;
        x->last_gap_rec = rat;
        if (i != n || cat != x->content_size || addto(&rat, x->last_gap, x->index_at) || rat != x->index_at ||
            addto(&at, x->last_gap, x->container_size) || at != x->container_size) bad = 1;
    }
    if (bad) { free_index(x); seterr(err, errlen, "zstd: the record's index is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* ---- the candidates ------------------------------------------------------------------------------------------------- */

typedef struct cand { unsigned ver, flags; int level; } cand;

static vgzs_cfg cfg_of(const cand *k, uint64_t usize)
{
    vgzs_cfg c;
    memset(&c, 0, sizeof c);
    c.level = k->level;
    c.dict_mode = (k->flags & F_ONCE) ? VGZS_LOAD : VGZS_ATTACH;
    c.checksum = (k->flags & F_CHECKSUM) != 0;
    c.dict_id = (k->flags & F_DICTID) != 0;
    c.pledged = (k->flags & F_SIZE) != 0;
    c.size = usize;
    return c;
}

/* the dictionary a candidate uses (NULL: none) */
static const zdict *dict_for(const cand *k, const zdict *dict) { return (k->flags & F_USEDICT) && dict && dict->p ? dict : NULL; }

static unsigned window_log(const cand *k, const vgzs_cfg *c, size_t nd)
{
    vgzs_cfg cc = *c;
    if (k->flags & F_CALL) { cc.pledged = 1; }   /* ZSTD_compress2 knows the content's size, whether its header gives it or not */
    return REL[k->ver].wlog(&cc, nd);
}

/* (layouts 1 and 2's paths, and 1.5.2's level 9) a path version 1 or 2 had: made as they made it */
static int legacy(const cand *k)
{
    if (k->flags & F_ENDLAST) return 0;
    if (k->ver <= 1) return k->level == 19 && !(k->flags & F_CALL);          /* 1.4.5, 1.3.7: STREAM or ONCE at level 19 */
    if (k->ver == 2) return k->level == 19 && (k->flags & (F_CALL | F_ONCE));  /* 1.5.7: ZSTD_compress2 or ONCE */
    if (k->ver == V152) return k->level == V152_LEVEL && (k->flags & F_CALL); /* 1.5.2: level 9 by ZSTD_compress2 */
    return 0;
}

/* whether a frame made whole in one pass (ONCE) is made by the streaming encoder (its content fits its window: the same
 * bytes) */
static int once_streams(const cand *k, uint64_t usize, const zdict *dict)
{
    vgzs_cfg c = cfg_of(k, usize);
    const zdict *d = dict_for(k, dict);
    size_t nd = d ? d->n : 0;
    if (k->ver == 1 && nd) return 0;   /* 1.3.7 cannot load a dictionary afresh while streaming */
    if (!c.pledged) return 0;
    unsigned wl = window_log(k, &c, nd);
    return wl >= 10 && wl < 64 && usize <= (1ull << wl);
}
static int made_in_memory(const cand *k, uint64_t usize, const zdict *dict)
{
    if (!legacy(k)) return (k->flags & (F_ONCE | F_CALL)) != 0;   /* (ZSTD 3's new paths: every one-call path made whole) */
    if (k->ver == 2 && !(k->flags & F_ONCE)) return 1;   /* 1.5.7's ZSTD_compress2 makes other bytes than its streaming calls */
    if (k->ver == V152 && (k->flags & F_CALL)) {
        /* 1.5.2's ZSTD_compress2: the streaming calls make the same bytes while the content fits the window (single segment) */
        vgzs_cfg c = cfg_of(k, usize);
        unsigned wl = zs152_window_log(&c, 0);
        return !(wl >= 10 && wl < 64 && usize <= (1ull << wl));
    }
    return (k->flags & F_ONCE) && !once_streams(k, usize, dict);
}
/* a streamed path whose end comes with its last piece: 1.5.2's ZSTD_compress2 streamed (legacy), STREAM with F_ENDLAST */
static int end_last(const cand *k) { return (k->flags & (F_CALL | F_ENDLAST)) != 0; }

static void *enc_open(const cand *k, uint64_t usize, const zdict *dict)
{
    vgzs_cfg c = cfg_of(k, usize);
    const zdict *d = dict_for(k, dict);
    if ((k->flags & F_USEDICT) && !d) return NULL;
    return REL[k->ver].open(&c, d ? d->p : NULL, d ? d->n : 0);
}
static int enc_step(unsigned ver, void *e, const void *in, size_t nin, size_t *used, void *out, size_t cap, size_t *made, int end)
{
    return REL[ver].step(e, in, nin, used, out, cap, made, end);
}
static void enc_close(unsigned ver, void *e) { if (e) REL[ver].close(e); }
static size_t enc_once(const cand *k, uint64_t usize, const zdict *dict, const void *src, void *dst, size_t cap)
{
    vgzs_cfg c = cfg_of(k, usize);
    const zdict *d = dict_for(k, dict);
    if ((k->flags & F_USEDICT) && !d) return 0;
    if (k->flags & F_CALL) c.dict_mode = VGZS_ATTACH;
    return REL[k->ver].once(&c, d ? d->p : NULL, d ? d->n : 0, src, (size_t)usize, dst, cap);
}

/* the candidates for a frame, most likely first (after `first`: the file's last made frame's). Version 1: level 19 (the
 * adapted encoders' btopt, btultra and btultra2); version 2: also 1.5.2's level 9 (ZSTD_compress2), first, for a frame that
 * gives its content size and needs no dictionary; version 3: those, then every level 1 to 19 of 1.5.7, 1.5.5, 1.5.2, 1.4.8
 * and 1.4.5 in each of their paths (STREAM, ENDLAST, CALL, ONCE), level 19 first, then level 3 (the zstd command line's default), then
 * the others. Version 3 drops before any encoder runs a candidate whose window the frame's header rules out (a frame that
 * states its window, or a single-segment frame longer than the candidate's window) and one whose compression parameters for
 * this content are a candidate's already listed (the same release and path at the same parameters makes the same bytes).
 * Returns how many (at most CAND_MAX). */
#define CAND_MAX 600
static int cand_fits(const cand *k, const zunit *wu, uint64_t us, const zdict *dict, const cand *last);
static int candidates(const zunit *u, int usedict, const cand *first, int v, const zdict *dict, cand *out)
{
    unsigned base = ((u->fhd & 4) ? F_CHECKSUM : 0) | (u->did ? F_DICTID : 0) | (u->has_size ? F_SIZE : 0) | (usedict ? F_USEDICT : 0);
    int n = 0;
    unsigned keys[CAND_MAX][9];
    int nkeys = 0;
#define ADDL(v_, f, l) do { cand k_ = { (v_), base | (f), (l) }; int dup_ = 0; \
        for (int j_ = 0; j_ < n; ++j_) { if (out[j_].ver == k_.ver && out[j_].flags == k_.flags && out[j_].level == k_.level) dup_ = 1; } \
        if (!dup_ && n < CAND_MAX) out[n++] = k_; } while (0)
#define ADD(v_, f) ADDL(v_, f, 19)
    if (first) ADDL(first->ver, first->flags & (F_ONCE | F_CALL | F_ENDLAST), first->level);
    if (first && v >= 3 && REL[first->ver].all) {   /* (version 3: then the last path's release and level by its other paths) */
        ADDL(first->ver, 0, first->level);
        if (u->usize > 0 && u->usize % BLOCK == 0) ADDL(first->ver, F_ENDLAST, first->level);
        ADDL(first->ver, F_CALL, first->level);
        ADDL(first->ver, F_ONCE, first->level);
    }
    if (v >= 2 && u->has_size && !usedict && !u->did) ADDL(V152, F_CALL, V152_LEVEL);   /* (ZSTD 2, ZSTDDICT 2: before the level-19 tries) */
    ADD(0, 0);
    ADD(0, F_ONCE);
    ADD(1, F_ONCE);
    ADD(2, F_CALL);
    ADD(2, F_ONCE);
    if (usedict) ADD(1, 0);
#undef ADD
    if (v >= 3) {
        static const unsigned order19[5] = { V152, V155, 2, V148, 0 }, order[5] = { 2, V155, V152, V148, 0 };
        const zdict *d = usedict && dict && dict->p ? dict : NULL;
        size_t nd = d ? d->n : 0;
        int whole = u->usize > 0 && u->usize % BLOCK == 0;
        int levels[LEVEL_MAX - LEVEL_MIN + 1], nl = 0;
        levels[nl++] = 19;
        levels[nl++] = 3;
        for (int l = LEVEL_MIN; l <= LEVEL_MAX; ++l) if (l != 19 && l != 3) levels[nl++] = l;
        for (int li = 0; li < nl; ++li) {
            int level = levels[li];
            for (int ri = 0; ri < 5; ++ri) {
                unsigned ver = li == 0 ? order19[ri] : order[ri];
                static const unsigned modes[4] = { 0, F_ENDLAST, F_CALL, F_ONCE };   /* (the streamed paths first: bounded memory) */
                for (int mi = 0; mi < 4; ++mi) {
                    if (modes[mi] == F_ENDLAST && !whole) continue;   /* (the same bytes as STREAM unless the content is whole blocks) */
                    cand k = { ver, base | modes[mi], level };
                    if (!cand_fits(&k, u, u->usize, dict, NULL)) continue;
                    vgzs_cfg c = cfg_of(&k, u->usize);
                    if (k.flags & F_CALL) c.pledged = 1;
                    if ((u->fhd & 0x20) && !d) {   /* a single-segment frame: its content fits the candidate's window */
                        unsigned wl = REL[ver].wlog(&c, 0);
                        if (wl < 10 || wl > 31 || u->usize > (1ull << wl)) continue;
                    }
                    unsigned key[9];
                    key[0] = ver; key[1] = k.flags;
                    REL[ver].cparams(&c, nd, key + 2);
                    int dup = 0;
                    for (int j = 0; j < nkeys && !dup; ++j) dup = memcmp(keys[j], key, sizeof key) == 0;
                    for (int j = 0; j < n && !dup; ++j) dup = out[j].ver == k.ver && out[j].flags == k.flags && out[j].level == k.level;
                    if (dup || n >= CAND_MAX || nkeys >= CAND_MAX) continue;
                    memcpy(keys[nkeys++], key, sizeof key);
                    out[n++] = k;
                }
            }
        }
    }
#undef ADDL
    return n;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

typedef struct zenc {
    zindex x;
    const vg_reader *content, *record;
    zdict dict;
    void *z;                  /* the streaming encoder of unit `unit` */
    unsigned zver;
    uint64_t unit;            /* the unit z makes (UINT64_MAX: none) */
    uint64_t cpos;            /* content read for z */
    unsigned char *in, *seg;  /* in[ipos, ifill): read, not yet taken; seg: the verified segment [seg_at, seg_at + seg_n) */
    size_t ipos, ifill;
    uint64_t seg_at, seg_n;
    int seg_ok;
    unsigned char *whole;     /* a ONCE frame made in memory, or a model unit, made whole */
    uint64_t whole_unit;
} zenc;

static void zenc_free(zenc *e)
{
    if (!e) return;
    enc_close(e->zver, e->z);
    free_index(&e->x);
    free(e->in);
    free(e->seg);
    free(e->whole);
    free(e->dict.p);
    free(e);
}

static zenc *zenc_open(const vg_reader *content, const vg_reader *record, const vg_reader *side, unsigned layout_want, char *err, size_t errlen)
{
    zenc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "zstd: out of memory"); return NULL; }
    e->content = content;
    e->record = record;
    e->unit = UINT64_MAX;
    e->whole_unit = UINT64_MAX;
    if (load_index(record, content->size, side != NULL, layout_want, &e->x, err, errlen) != VG_OK) { zenc_free(e); return NULL; }
    if (side) {
        if (dict_load(side, &e->dict, err, errlen) != VG_OK) { zenc_free(e); return NULL; }
        if (e->dict.id != e->x.dict_id || e->dict.n != e->x.dict_n || e->dict.crc != e->x.dict_crc) {
            seterr(err, errlen, "zstd: the side input is not the record's dictionary (%u)", (unsigned)e->x.dict_id);
            zenc_free(e);
            return NULL;
        }
    }
    e->in = malloc(BUFN);
    e->seg = malloc(SEG);
    if (!e->in || !e->seg) { zenc_free(e); seterr(err, errlen, "zstd: out of memory"); return NULL; }
    return e;
}

static int seg_crc_ok(const zenc *e, const ux *u, uint64_t s_at, const unsigned char *p, size_t n)
{
    return (uint32_t)crc32(0, p, (uInt)n) == e->x.crc[u->crc_first + s_at / SEG];
}

/* unit k made whole into e->whole (a ONCE frame in memory, or a model unit) */
static int make_whole(zenc *e, uint64_t k, char *err, size_t errlen)
{
    const ux *u = &e->x.u[k];
    if (e->whole_unit == k) return VG_OK;
    free(e->whole);
    e->whole = NULL;
    e->whole_unit = UINT64_MAX;
    unsigned char *src = malloc(u->usize ? (size_t)u->usize : 1), *dst = malloc((size_t)u->n + 64), *body = NULL;
    int rc = VG_ERR;
    if (!src || !dst) { seterr(err, errlen, "zstd: out of memory"); goto out; }
    if (rdall(e->content, u->content_at, src, u->usize) != VG_OK) { seterr(err, errlen, "zstd: the content does not read"); goto out; }
    if (u->kind == K_MADE) {
        cand c = { u->ver, u->flags, u->level };
        size_t m = enc_once(&c, u->usize, &e->dict, src, dst, (size_t)u->n + 64);
        int ok = m == u->n;
        for (uint64_t s = 0; ok && s < u->n; s += SEG) ok = seg_crc_ok(e, u, s, dst + s, (size_t)(u->n - s < SEG ? u->n - s : SEG));
        if (!ok) { seterr(err, errlen, "zstd: unit %llu is not made again (another libzstd?)", (unsigned long long)k); goto out; }
    } else {
        body = malloc((size_t)u->body_n);
        if (!body) { seterr(err, errlen, "zstd: out of memory"); goto out; }
        if (rdall(e->record, u->raw_rec, body, u->body_n) != VG_OK) { seterr(err, errlen, "zstd: the record does not read"); goto out; }
        uint64_t fsz, csz;
        if (zsm_check(body, (size_t)u->body_n, &fsz, &csz) != 0 || csz != u->usize || fsz != u->n) {
            seterr(err, errlen, "zstd: unit %llu's model body does not read", (unsigned long long)k); goto out;
        }
        const zdict *d = (u->flags & F_USEDICT) ? &e->dict : NULL;
        if (zsm_build(body, (size_t)u->body_n, src, (size_t)u->usize, d ? &d->z : NULL, dst, (size_t)u->n, err, errlen) != 0) goto out;
        if ((uint32_t)crc32(0, dst, (uInt)u->n) != u->mcrc) { seterr(err, errlen, "zstd: unit %llu's model makes other bytes", (unsigned long long)k); goto out; }
    }
    e->whole = dst;
    dst = NULL;
    e->whole_unit = k;
    rc = VG_OK;
out:
    free(src);
    free(dst);
    free(body);
    return rc;
}

/* the next segment of unit k's bytes into e->seg (from its start when needed) */
static int next_seg(zenc *e, uint64_t k, uint64_t want_at, char *err, size_t errlen)
{
    const ux *u = &e->x.u[k];
    if (e->unit != k || want_at < e->seg_at) {
        enc_close(e->zver, e->z);
        e->z = NULL;
        e->unit = UINT64_MAX;
        cand c = { u->ver, u->flags, u->level };
        e->z = enc_open(&c, u->usize, &e->dict);
        if (!e->z) { seterr(err, errlen, "zstd: libzstd does not start (settings refused, or out of memory)"); return VG_ERR; }
        e->zver = u->ver;
        e->unit = k;
        e->cpos = 0;
        e->ipos = e->ifill = 0;
        e->seg_at = 0;
        e->seg_n = 0;
        e->seg_ok = 0;
    }
    while (!(e->seg_ok && want_at >= e->seg_at && want_at < e->seg_at + e->seg_n)) {
        uint64_t s_at = e->seg_ok ? e->seg_at + e->seg_n : 0;
        if (s_at >= u->n) { seterr(err, errlen, "zstd: a read past unit %llu", (unsigned long long)k); e->unit = UINT64_MAX; return VG_ERR; }
        size_t s_n = u->n - s_at < SEG ? (size_t)(u->n - s_at) : SEG, got = 0;
        int r = 0;
        while (got < s_n) {
            if (e->ipos == e->ifill && e->cpos < u->usize) {
                size_t m = u->usize - e->cpos < BUFN ? (size_t)(u->usize - e->cpos) : BUFN;
                if (rd(e->content, u->content_at + e->cpos, e->in, m) != VG_OK) { seterr(err, errlen, "zstd: the content does not read"); e->unit = UINT64_MAX; return VG_ERR; }
                e->cpos += m;
                e->ipos = 0;
                e->ifill = m;
            }
            size_t used, made;
            /* as decode tried it: every piece fed without ending, then the end with no input (ending with input would
             * tell libzstd the content's size); 1.5.2's level 9 (ZSTD_compress2's frames) ends with its last piece, as
             * a content that fills its last block exactly is otherwise given an empty last block */
            cand uc = { u->ver, u->flags, u->level };
            int end = e->cpos == u->usize && (end_last(&uc) || e->ipos == e->ifill);
            r = enc_step(e->zver, e->z, e->in + e->ipos, e->ifill - e->ipos, &used, e->seg + got, s_n - got, &made, end);
            e->ipos += used;
            got += made;
            if (r != 0) break;
        }
        if (r < 0 || got != s_n || (r == 1) != (s_at + s_n == u->n) || !seg_crc_ok(e, u, s_at, e->seg, got)) {
            seterr(err, errlen, "zstd: unit %llu's bytes are not made again (another libzstd?)", (unsigned long long)k);
            e->unit = UINT64_MAX;
            return VG_ERR;
        }
        e->seg_at = s_at;
        e->seg_n = got;
        e->seg_ok = 1;
    }
    return VG_OK;
}

static int zenc_read(zenc *e, uint64_t at, unsigned char *o, size_t n, char *err, size_t errlen)
{
    zindex *x = &e->x;
    if (at > x->container_size || n > x->container_size - at) { seterr(err, errlen, "zstd: a read past the file's end"); return VG_ERR; }
    while (n) {
        size_t k;
        if (at >= x->last_gap_at) {
            k = n;
            if (rd(e->record, x->last_gap_rec + (at - x->last_gap_at), o, k) != VG_OK) { seterr(err, errlen, "zstd: the record does not read"); return VG_ERR; }
        } else {
            uint64_t a = 0, b = x->n;
            while (b - a > 1) { uint64_t m = (a + b) / 2; if (x->u[m].at - x->u[m].gap <= at) a = m; else b = m; }
            const ux *u = &x->u[a];
            uint64_t g_at = u->at - u->gap;
            if (at < u->at) {
                k = u->at - at < n ? (size_t)(u->at - at) : n;
                if (rd(e->record, u->gap_rec + (at - g_at), o, k) != VG_OK) { seterr(err, errlen, "zstd: the record does not read"); return VG_ERR; }
            } else {
                uint64_t off = at - u->at;
                k = u->n - off < n ? (size_t)(u->n - off) : n;
                cand c = { u->ver, u->flags, u->level };
                if (u->kind == K_RAW) {
                    if (rd(e->record, u->raw_rec + off, o, k) != VG_OK) { seterr(err, errlen, "zstd: the record does not read"); return VG_ERR; }
                } else if (u->kind == K_MODEL || made_in_memory(&c, u->usize, &e->dict)) {
                    if (make_whole(e, a, err, errlen) != VG_OK) return VG_ERR;
                    memcpy(o, e->whole + off, k);
                } else {
                    if (next_seg(e, a, off, err, errlen) != VG_OK) return VG_ERR;
                    uint64_t s_off = off - e->seg_at;
                    if (k > e->seg_n - s_off) k = (size_t)(e->seg_n - s_off);
                    memcpy(o, e->seg + s_off, k);
                }
            }
        }
        o += k;
        at += k;
        n -= k;
    }
    return VG_OK;
}

/* ---- decode --------------------------------------------------------------------------------------------------------- */

typedef struct memspan { const unsigned char *p; uint64_t at; size_t n; } memspan;
static int memspan_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const memspan *m = ctx;
    memset(buf, 0, n);
    if (at + n <= m->at || at >= m->at + m->n) return VG_OK;
    uint64_t lo = at > m->at ? at : m->at, hi = at + n < m->at + m->n ? at + n : m->at + m->n;
    memcpy((unsigned char *)buf + (lo - at), m->p + (lo - m->at), (size_t)(hi - lo));
    return VG_OK;
}

/* one try: a streaming encoder fed the frame's decoded bytes, its output compared with the frame's bytes */
typedef struct trier {
    const vg_reader *c;
    vg_writer *content;       /* the first pass of a large frame writes the content too */
    int werr;
    void *z;
    unsigned ver;
    int ok, done;
    uint64_t at, n, opos;
    unsigned char *obuf, *cmp;
    vbuf *crcs;
    uLong scrc;
    uint64_t sfill;
} trier;

static void trier_out(trier *t, const unsigned char *p, size_t made)
{
    if (t->opos + made > t->n) { t->ok = 0; return; }
    if (rd(t->c, t->at + t->opos, t->cmp, made) != VG_OK || memcmp(t->cmp, p, made) != 0) { t->ok = 0; return; }
    for (size_t i = 0; i < made;) {
        size_t m = SEG - t->sfill < made - i ? (size_t)(SEG - t->sfill) : made - i;
        t->scrc = crc32(t->scrc, p + i, (uInt)m);
        t->sfill += m;
        i += m;
        if (t->sfill == SEG) {
            uint32_t v = (uint32_t)t->scrc;
            vb_put(t->crcs, &v, sizeof v);
            t->scrc = crc32(0, NULL, 0);
            t->sfill = 0;
        }
    }
    t->opos += made;
}

static void trier_feed(trier *t, const unsigned char *p, size_t n, int end)
{
    size_t off = 0;
    while (t->ok && !t->done) {
        size_t used, made;
        int r = enc_step(t->ver, t->z, p + off, n - off, &used, t->obuf, BUFN, &made, end);
        if (r < 0) { t->ok = 0; return; }
        off += used;
        if (made) trier_out(t, t->obuf, made);
        if (r == 1) t->done = 1;
        if (!end && off == n && made < BUFN) return;
    }
}

static int trier_sink(void *user, const unsigned char *p, size_t n)
{
    trier *t = user;
    if (t->content && t->content->write(t->content->ctx, p, n) != VG_OK) { t->werr = 1; return -1; }
    if (t->ok) trier_feed(t, p, n, 0);
    return !t->ok && !t->content ? -1 : 0;
}

static void trier_start(trier *t, const cand *k, uint64_t usize, const zdict *dict, vbuf *crcs)
{
    t->ver = k->ver;
    t->z = enc_open(k, usize, dict);
    t->ok = t->z != NULL;
    t->done = 0;
    t->opos = 0;
    t->crcs = crcs;
    t->scrc = crc32(0, NULL, 0);
    t->sfill = 0;
}

static int trier_end(trier *t)
{
    if (t->ok && !t->done) trier_feed(t, NULL, 0, 1);
    enc_close(t->ver, t->z);
    t->z = NULL;
    if (t->ok && (!t->done || t->opos != t->n)) t->ok = 0;
    if (t->ok && t->sfill) { uint32_t v = (uint32_t)t->scrc; vb_put(t->crcs, &v, sizeof v); }
    return t->ok;
}

/* a ONCE frame made in memory from its content, compared whole */
static int try_once(const unsigned char *frame, uint64_t nf, uint64_t usize, const cand *k, const zdict *dict, const unsigned char *src, vbuf *crcs)
{
    size_t cap = (size_t)nf + 64;
    unsigned char *a = malloc(cap);
    int ok = 0;
    if (a) {
        size_t m = enc_once(k, usize, dict, src, a, cap);
        ok = m == nf && memcmp(a, frame, (size_t)m) == 0;
        for (uint64_t s = 0; ok && s < nf; s += SEG) {
            uint32_t v = (uint32_t)crc32(0, a + s, (uInt)(nf - s < SEG ? nf - s : SEG));
            vb_put(crcs, &v, sizeof v);
        }
    }
    free(a);
    return ok;
}

/* decoded bytes into memory, up to a limit */
typedef struct collect { unsigned char *p; uint64_t n, cap, lim; int over, oom; } collect;
static int collect_sink(void *user, const unsigned char *p, size_t n)
{
    collect *k = user;
    if (k->n + n > k->lim) { k->over = 1; return -1; }
    if (k->n + n > k->cap) {
        uint64_t c = k->cap ? k->cap : 65536;
        while (c < k->n + n) c *= 2;
        if (c > k->lim) c = k->lim;
        unsigned char *q = realloc(k->p, (size_t)c);
        if (!q) { k->oom = 1; return -1; }
        k->p = q;
        k->cap = c;
    }
    memcpy(k->p + k->n, p, n);
    k->n += n;
    return 0;
}

/* whether a candidate is worth a try on this frame: its window (for a frame that states one) is the frame's; and a
 * frame made whole in memory (no early stop: each try makes all of it) is tried at levels 19 and 3 only, or at the
 * level of the file's last made frame */
static int cand_fits(const cand *k, const zunit *wu, uint64_t us, const zdict *dict, const cand *last)
{
    (void)last;
    if (!wu->wlog) return 1;
    vgzs_cfg cf = cfg_of(k, us);
    const zdict *d = dict_for(k, dict);
    size_t nd = d ? d->n : 0;
    return window_log(k, &cf, nd) == wu->wlog;
}

/* the end of a frame's first block (its header and first block), or the frame's size */
static size_t first_block_end(const unsigned char *f, size_t n)
{
    zsd_head h;
    if (zsd_head_read(f, n, &h) || h.hn + 3 > n) return n;
    uint32_t bh = f[h.hn] | (uint32_t)f[h.hn + 1] << 8 | (uint32_t)f[h.hn + 2] << 16;
    size_t k = ((bh >> 1) & 3) == 1 ? 1 : bh >> 3, e = h.hn + 3 + k;
    return e < n ? e : n;
}

/* (version 3) a path made whole, tried on the frame's first block before the whole content is made: the one-call
 * encoder writes its frame straight into the room it is given, block after block, so with room for little more than the
 * first block it writes that block and stops (dstSize_tooSmall). Room for a whole block more keeps the first block's own
 * choices free of the room's limit. 1: its first block is the frame's (or there is no more than one). */
static int first_block_ok(const unsigned char *frame, uint64_t nf, uint64_t usize, const cand *k, const zdict *dict, const unsigned char *src)
{
    size_t fe = first_block_end(frame, (size_t)nf);
    if (fe >= nf || usize <= BLOCK) return 1;
    size_t cap = fe + BLOCK + 1024;
    unsigned char *a = malloc(cap);
    if (!a) return 1;
    for (size_t i = 0; i < fe; ++i) a[i] = (unsigned char)~frame[i];   /* (bytes it did not write never agree) */
    (void)enc_once(k, usize, dict, src, a, cap);
    int ok = memcmp(a, frame, fe) == 0;
    free(a);
    return ok;
}

/* v: 1 (ZSTD 1, ZSTDDICT 1: a model or raw unit where no exact path makes the frame, layout 1), 2 (ZSTD 2, ZSTDDICT 2: every
 * exact path, 1.5.2's level 9 among them; no model or kept frame: else refused; layout 2) or 3 (ZSTD 3, ZSTDDICT 3: version
 * 2's exact paths and every level 1 to 19 of 1.5.7, 1.5.5, 1.5.2, 1.4.8 and 1.4.5; else refused; layout 3) */
static int decode_common(const vg_reader *c, const zdict *dict, int v, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    int v2 = v >= 2;
    if (!zs_recognise(c)) { seterr(err, errlen, "zstd: not a zstd file"); return VG_ERR; }
    zwalk w;
    if (walk(c, dict, 0, &w, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    unsigned char *in = malloc(BUFN), *out = malloc(BUFN), *buf = malloc(BUFN), *frame = NULL;
    trier t;
    memset(&t, 0, sizeof t);
    t.obuf = malloc(BUFN);
    t.cmp = malloc(BUFN);
    ux *U = calloc((size_t)w.n, sizeof *U);
    vbuf crcs = { 0 }, ix = { 0 };
    zindex back = { 0 };
    collect mem = { 0 };
    cand *K = malloc(CAND_MAX * sizeof *K);
    zdec D0 = { NULL }, D1 = { dict ? &dict->z : NULL };
    const zdec *d0 = &D0, *d1 = dict ? &D1 : NULL;
    uint64_t rec_at = 0, cat = 0, pos = 0;
    cand last = { 0, 0, 19 };
    int have_last = 0;
    if (!in || !out || !buf || !t.obuf || !t.cmp || !U || !K) { seterr(err, errlen, "zstd: out of memory"); goto done; }
    for (uint64_t i = 0; i < w.n; ++i) {
        zunit *wu = &w.u[i];
        ux *u = &U[i];
        u->gap = wu->at - pos;
        u->at = wu->at; u->n = wu->n; u->content_at = cat;
        u->gap_rec = rec_at;
        for (uint64_t p = pos; p < wu->at;) {
            size_t m = wu->at - p < BUFN ? (size_t)(wu->at - p) : BUFN;
            if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "zstd: the record cannot be written"); goto done; }
            p += m;
        }
        rec_at += u->gap;
        /* decode it into memory (up to MEM_MAX): with the dictionary when the header names it; else without, then with */
        const zdec *dec = wu->did ? d1 : d0;
        int usedict = wu->did != 0, inmem = 0;
        uint64_t us = 0;
        for (int pass = 0; pass < 2; ++pass) {
            if (pass == 1) { if (wu->did || !d1) break; dec = d1; usedict = 1; }
            mem.n = 0; mem.lim = MEM_MAX; mem.over = mem.oom = 0;
            int r = zs_inflate(c, wu->at, wu->n, dec, in, out, collect_sink, &mem, &us);
            if (mem.oom) { seterr(err, errlen, "zstd: out of memory"); goto done; }
            if (r == 0) { inmem = 1; break; }
            if (mem.over && zs_inflate(c, wu->at, wu->n, dec, in, out, NULL, NULL, &us) == 0) break;
            us = UINT64_MAX;
        }
        if (us == UINT64_MAX) { seterr(err, errlen, "zstd: frame %llu does not decode", (unsigned long long)i); goto done; }
        if (wu->has_size && us != wu->usize) { seterr(err, errlen, "zstd: frame %llu decodes to another size than its header's", (unsigned long long)i); goto done; }
        if (inmem && mem.n != us) { seterr(err, errlen, "zstd: frame %llu decodes differently", (unsigned long long)i); goto done; }
        wu->usize = us;
        u->usize = us;
        int nk = candidates(wu, usedict, have_last ? &last : NULL, v, dict, K), found = 0;
        size_t crc_start = crcs.n;
        free(frame);
        frame = NULL;
        if (inmem) {
            if (us && content->write(content->ctx, mem.p, (size_t)us) != VG_OK) { seterr(err, errlen, "zstd: the content cannot be written"); goto done; }
            frame = malloc((size_t)wu->n);
            if (!frame) { seterr(err, errlen, "zstd: out of memory"); goto done; }
            if (rdall(c, wu->at, frame, wu->n) != VG_OK) { seterr(err, errlen, "zstd: the file does not read"); goto done; }
            for (int ci = 0; ci < nk && !found; ++ci) {
                const cand *k = &K[ci];
                crcs.n = crc_start;
                if (!cand_fits(k, wu, us, dict, have_last ? &last : NULL)) continue;
                if (made_in_memory(k, us, dict)) {
                    /* a ONCE frame's first bytes are the streaming encoder's (the window has not turned yet): a try
                     * that differs there is dropped before the whole content is made (not 1.5.7's ZSTD_compress2,
                     * whose first blocks differ from its streaming calls' too) */
                    t.c = c; t.content = NULL; t.at = wu->at; t.n = wu->n;
                    t.z = NULL;
                    if ((k->flags & F_ONCE) && v < 3) trier_start(&t, k, us, dict, &crcs);
                    int early_ok = v < 3 || first_block_ok(frame, wu->n, us, k, dict, mem.p);
                    if (t.z) {
                        for (uint64_t p = 0; p < us && t.ok && !t.done && t.opos < (128u << 10) && p < (4u << 20);) {
                            size_t m = us - p < BUFN ? (size_t)(us - p) : BUFN;
                            trier_feed(&t, mem.p + p, m, 0);
                            p += m;
                        }
                        early_ok = t.ok;
                        enc_close(t.ver, t.z);
                        t.z = NULL;
                    }
                    crcs.n = crc_start;
                    if (early_ok) found = try_once(frame, wu->n, us, k, dict, mem.p, &crcs);
                    if (found) { u->kind = K_MADE; u->ver = k->ver; u->flags = k->flags; u->level = k->level; }
                    continue;
                }
                t.c = c; t.content = NULL; t.at = wu->at; t.n = wu->n;
                trier_start(&t, k, us, dict, &crcs);
                for (uint64_t p = 0; p < us && t.ok && !t.done;) {
                    /* (version 3: the first MiB a block at a time, so that a try that differs stops at its first block) */
                    size_t piece = v >= 3 && p < BUFN ? BLOCK : BUFN;
                    size_t m = us - p < piece ? (size_t)(us - p) : piece;
                    trier_feed(&t, mem.p + p, m, end_last(k) && p + m == us);   /* (1.5.2's ZSTD_compress2, ENDLAST: ends with its last piece) */
                    p += m;
                }
                if (trier_end(&t)) { found = 1; u->kind = K_MADE; u->ver = k->ver; u->flags = k->flags; u->level = k->level; }
            }
        } else {
            /* too large to hold: the first pass writes the content (a candidate riding along), the others decode again */
            int first = 1;
            for (int ci = 0; ci < nk && !found; ++ci) {
                const cand *k = &K[ci];
                if (!cand_fits(k, wu, us, dict, have_last ? &last : NULL) || made_in_memory(k, us, dict)) continue;
                if (end_last(k) && us % BLOCK == 0) continue;   /* (its end would come with the last piece, which riding along a decode cannot tell) */
                crcs.n = crc_start;
                t.c = c; t.content = first ? content : NULL; t.werr = 0; t.at = wu->at; t.n = wu->n;
                trier_start(&t, k, us, dict, &crcs);
                uint64_t us2 = 0;
                int r = zs_inflate(c, wu->at, wu->n, dec, in, out, trier_sink, &t, &us2);
                if (t.werr) { enc_close(t.ver, t.z); t.z = NULL; seterr(err, errlen, "zstd: the content cannot be written"); goto done; }
                if (first && (r != 0 || us2 != us)) { enc_close(t.ver, t.z); t.z = NULL; seterr(err, errlen, "zstd: frame %llu decodes differently", (unsigned long long)i); goto done; }
                first = 0;
                if (r != 0) t.ok = 0;
                if (trier_end(&t)) { found = 1; u->kind = K_MADE; u->ver = k->ver; u->flags = k->flags; u->level = k->level; }
            }
            if (first) {
                uint64_t us2 = 0;
                t.c = c; t.content = content; t.werr = 0; t.ok = 0; t.z = NULL;
                if (zs_inflate(c, wu->at, wu->n, dec, in, out, trier_sink, &t, &us2) != 0 || us2 != us || t.werr) { seterr(err, errlen, "zstd: frame %llu decodes differently", (unsigned long long)i); goto done; }
            }
        }
        if (found) { last.ver = u->ver; last.flags = u->flags; last.level = u->level; have_last = 1; }
        else if (v2) {
            seterr(err, errlen, "zstd: frame %llu is not made again by any exact encoder (version %d refuses it: a plugin gap)", (unsigned long long)i, v);
            goto done;
        } else {
            crcs.n = crc_start;
            u->kind = K_RAW;
            u->flags = 0;
            u->raw_rec = rec_at;
            unsigned char *body = NULL;
            size_t nbody = 0;
            if (inmem && frame && us <= ZSM_CONTENT_MAX && wu->n <= ZSM_FRAME_MAX) {
                char why[160];
                int r = zsm_make(frame, (size_t)wu->n, mem.p, (size_t)us, usedict ? &dict->z : NULL, &body, &nbody, NULL, why, sizeof why);
                if (r < 0) { seterr(err, errlen, "zstd: out of memory"); goto done; }
                if (r == 0 || nbody >= wu->n) { free(body); body = NULL; }
            }
            if (body) {
                u->kind = K_MODEL;
                u->flags = usedict ? F_USEDICT : 0;
                u->body_n = nbody;
                u->mcrc = (uint32_t)crc32(0, frame, (uInt)wu->n);
                int wr = record->write(record->ctx, body, nbody);
                free(body);
                if (wr != VG_OK) { seterr(err, errlen, "zstd: the record cannot be written"); goto done; }
                rec_at += nbody;
            } else {
                for (uint64_t p = 0; p < wu->n;) {
                    size_t m = wu->n - p < BUFN ? (size_t)(wu->n - p) : BUFN;
                    if (rd(c, wu->at + p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "zstd: the record cannot be written"); goto done; }
                    p += m;
                }
                rec_at += wu->n;
            }
        }
        u->crc_first = crc_start / sizeof(uint32_t);
        cat += us;
        pos = wu->at + wu->n;
    }
    {
        uint64_t last_gap = c->size - pos, last_rec = rec_at;
        for (uint64_t p = pos; p < c->size;) {
            size_t m = c->size - p < BUFN ? (size_t)(c->size - p) : BUFN;
            if (rd(c, p, buf, m) != VG_OK || record->write(record->ctx, buf, m) != VG_OK) { seterr(err, errlen, "zstd: the record cannot be written"); goto done; }
            p += m;
        }
        rec_at += last_gap;
        if (crcs.oom) { seterr(err, errlen, "zstd: out of memory"); goto done; }
        put_index(&ix, (unsigned)v, dict, U, w.n, (const uint32_t *)crcs.p, last_gap, c->size, cat, rec_at);
        if (ix.oom) { seterr(err, errlen, "zstd: out of memory"); goto done; }
        if (record->write(record->ctx, ix.p, ix.n) != VG_OK) { seterr(err, errlen, "zstd: the record cannot be written"); goto done; }
        memspan ms = { ix.p, rec_at, ix.n };
        vg_reader back_r = { &ms, rec_at + ix.n, memspan_read };
        if (load_index(&back_r, cat, dict != NULL, (unsigned)v, &back, err, errlen) != VG_OK) goto done;
        if (back.layout != (unsigned)v) { seterr(err, errlen, "zstd: the record's layout does not read back as written"); goto done; }
        int same = back.n == w.n && back.last_gap_at == pos && back.last_gap_rec == last_rec;
        for (uint64_t i = 0; same && i < w.n; ++i)
            same = back.u[i].at == U[i].at && back.u[i].content_at == U[i].content_at && back.u[i].gap_rec == U[i].gap_rec &&
                   back.u[i].kind == U[i].kind && (U[i].kind == K_MADE || back.u[i].raw_rec == U[i].raw_rec);
        if (!same) { seterr(err, errlen, "zstd: the record's index does not read back as written"); goto done; }
    }
    rc = VG_OK;
done:
    free(in);
    free(out);
    free(buf);
    free(frame);
    free(t.obuf);
    free(t.cmp);
    free(U);
    free(crcs.p);
    free(ix.p);
    free(mem.p);
    free(K);
    free_index(&back);
    zwalk_free(&w);
    return rc;
}

/* ---- the two plugins ------------------------------------------------------------------------------------------------ */

static int zstd_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_common(c, NULL, fn, user, err, errlen); }
static int zstd_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_common(c, NULL, 1, content, record, err, errlen); }
static int zstd2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_common(c, NULL, 2, content, record, err, errlen); }
static int zstd3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_common(c, NULL, 3, content, record, err, errlen); }

static uint64_t size_layout(const vg_reader *content, const vg_reader *record, unsigned layout_want, char *err, size_t errlen)
{
    zindex x;
    if (read_trailer(record, layout_want, &x, err, errlen) != VG_OK) return UINT64_MAX;
    if (x.content_size != content->size) { seterr(err, errlen, "zstd: the content is not the size its record says"); return UINT64_MAX; }
    return x.container_size;
}
static uint64_t size_common(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return size_layout(content, record, 1, err, errlen); }
static uint64_t zstd_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return size_common(content, record, err, errlen); }
static void *zstd_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return zenc_open(content, record, NULL, 1, err, errlen); }
static uint64_t zstd2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return size_layout(content, record, 2, err, errlen); }
static void *zstd2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return zenc_open(content, record, NULL, 2, err, errlen); }
static uint64_t zstd3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return size_layout(content, record, 3, err, errlen); }
static void *zstd3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return zenc_open(content, record, NULL, 3, err, errlen); }
static int zstd_encode(void *h, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return zenc_read(h, at, buf, n, err, errlen); }
static void zstd_encoder_close(void *h) { zenc_free(h); }

static int zdict_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    zdict d;
    if (dict_load(&sides[0], &d, err, errlen) != VG_OK) return VG_ERR;
    int r = list_common(c, &d, fn, user, err, errlen);
    free(d.p);
    return r;
}
static int zdict_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    zdict d;
    if (dict_load(&sides[0], &d, err, errlen) != VG_OK) return VG_ERR;
    int r = decode_common(c, &d, 1, content, record, err, errlen);
    free(d.p);
    return r;
}
static int zdict2_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    zdict d;
    if (dict_load(&sides[0], &d, err, errlen) != VG_OK) return VG_ERR;
    int r = decode_common(c, &d, 2, content, record, err, errlen);
    free(d.p);
    return r;
}
static int zdict3_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    zdict d;
    if (dict_load(&sides[0], &d, err, errlen) != VG_OK) return VG_ERR;
    int r = decode_common(c, &d, 3, content, record, err, errlen);
    free(d.p);
    return r;
}
static uint64_t zdict3_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return size_layout(content, record, 3, err, errlen);
}
static void *zdict3_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return zenc_open(content, record, &sides[0], 3, err, errlen);
}
static uint64_t zdict2_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return size_layout(content, record, 2, err, errlen);
}
static void *zdict2_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return zenc_open(content, record, &sides[0], 2, err, errlen);
}
static uint64_t zdict_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return size_common(content, record, err, errlen);
}
static void *zdict_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    return zenc_open(content, record, &sides[0], 1, err, errlen);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t zstd_record_kept(const vg_reader *record);
static uint64_t zstd2_record_kept(const vg_reader *record);
static uint64_t zdict_record_kept(const vg_reader *record);
static uint64_t zdict2_record_kept(const vg_reader *record);
static uint64_t zstd3_record_kept(const vg_reader *record);
static uint64_t zdict3_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_zstd = {
    VG_PLUGIN_ABI, "ZSTD", 1,
    "zstd file (frames without a dictionary): its decoded bytes as one file; each frame made again at level 19 by encoders "
    "adapted from zstd 1.4.5, 1.3.7 or 1.5.7, else kept as a model of its sequences, else as it is",
    zs_recognise, zstd_list, zstd_decode, zstd_encoded_size, zstd_encoder_open, zstd_encode, zstd_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zstd_record_kept
};

/* (arc-goozstd) */
const vg_plugin vg_plugin_zstd2 = {
    VG_PLUGIN_ABI, "ZSTD", 2,
    "zstd file (frames without a dictionary): its decoded bytes as one file; every frame made again exactly, at level 19 by "
    "encoders adapted from zstd 1.4.5, 1.3.7 or 1.5.7, or by zstd 1.5.2's level 9 (World of Goo 2), else the file is refused "
    "(no model, no fallback)",
    zs_recognise, zstd_list, zstd2_decode, zstd2_encoded_size, zstd2_encoder_open, zstd_encode, zstd_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zstd2_record_kept
};

const vg_plugin vg_plugin_zstddict = {
    VG_PLUGIN_ABI, "ZSTDDICT", 1,
    "zstd file whose frames need a dictionary (side input 1: the dictionary, named by its ID): its decoded bytes as one "
    "file; each frame made again at level 19 by encoders adapted from zstd 1.4.5, 1.3.7 or 1.5.7, else kept as a model, "
    "else as it is",
    zs_recognise, NULL, NULL, NULL, NULL, zstd_encode, zstd_encoder_close,
    1, zdict_list_sides, zdict_decode_sides, zdict_encoded_size_sides, zdict_encoder_open_sides,
    .record_kept = zdict_record_kept
};

/* (arc-goozstd) */
const vg_plugin vg_plugin_zstddict2 = {
    VG_PLUGIN_ABI, "ZSTDDICT", 2,
    "zstd file whose frames need a dictionary (side input 1: the dictionary, named by its ID): its decoded bytes as one "
    "file; every frame made again exactly at level 19 by encoders adapted from zstd 1.4.5, 1.3.7 or 1.5.7 (the dictionary "
    "attached or loaded), else the file is refused (no model, no fallback)",
    zs_recognise, NULL, NULL, NULL, NULL, zstd_encode, zstd_encoder_close,
    1, zdict_list_sides, zdict2_decode_sides, zdict2_encoded_size_sides, zdict2_encoder_open_sides,
    .record_kept = zdict2_record_kept
};

/* (arc-zstdlevels) */
const vg_plugin vg_plugin_zstd3 = {
    VG_PLUGIN_ABI, "ZSTD", 3,
    "zstd file (frames without a dictionary): its decoded bytes as one file; every frame made again exactly, by version 2's "
    "paths or by any level 1 to 19 of zstd 1.5.7, 1.5.5, 1.5.2, 1.4.8 or 1.4.5 (streamed, ZSTD_compress2 or one pass), else "
    "the file is refused (no model, no fallback)",
    zs_recognise, zstd_list, zstd3_decode, zstd3_encoded_size, zstd3_encoder_open, zstd_encode, zstd_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = zstd3_record_kept
};

/* (arc-zstdlevels) */
const vg_plugin vg_plugin_zstddict3 = {
    VG_PLUGIN_ABI, "ZSTDDICT", 3,
    "zstd file whose frames need a dictionary (side input 1: the dictionary, named by its ID): its decoded bytes as one "
    "file; every frame made again exactly, by version 2's paths or by any level 1 to 19 of zstd 1.5.7, 1.5.5, 1.5.2, 1.4.8 "
    "or 1.4.5 (the dictionary attached or loaded), else the file is refused (no model, no fallback)",
    zs_recognise, NULL, NULL, NULL, NULL, zstd_encode, zstd_encoder_close,
    1, zdict_list_sides, zdict3_decode_sides, zdict3_encoded_size_sides, zdict3_encoder_open_sides,
    .record_kept = zdict3_record_kept
};

/* ---- record_kept (vgplugin.h): a made unit (libzstd at a level, its CRCs) is exact; a MODEL unit's body (ZSTD 1's
 * sequences and entropy choices) and a RAW unit's frame bytes are kept; the layout bytes and the index are layout ---- */
static uint64_t z_record_kept(const vg_reader *record, int with_dict, unsigned layout)
{
    char err[160];
    unsigned char t[TRAILER];
    zindex x;
    if (record->size < TRAILER || rd(record, record->size - TRAILER, t, TRAILER) != VG_OK) return UINT64_MAX;
    if (load_index(record, rd64(t + 16), with_dict, layout, &x, err, sizeof err) != VG_OK) { free_index(&x); return UINT64_MAX; }
    uint64_t kept = 0;
    for (uint64_t k = 0; k < x.n; ++k) kept += x.u[k].kind == 0 ? x.u[k].n : x.u[k].kind == 2 ? x.u[k].body_n : 0;
    free_index(&x);
    return kept;
}
static uint64_t zstd_record_kept(const vg_reader *record) { return z_record_kept(record, 0, 1); }
static uint64_t zstd2_record_kept(const vg_reader *record) { return z_record_kept(record, 0, 2); }
static uint64_t zdict_record_kept(const vg_reader *record) { return z_record_kept(record, 1, 1); }
static uint64_t zdict2_record_kept(const vg_reader *record) { return z_record_kept(record, 1, 2); }
static uint64_t zstd3_record_kept(const vg_reader *record) { return z_record_kept(record, 0, 3); }
static uint64_t zdict3_record_kept(const vg_reader *record) { return z_record_kept(record, 1, 3); }

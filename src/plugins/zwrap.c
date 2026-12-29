/* zwrap.c - three format plugins over one deflate segment (vgplugin.h), each version 1, none reading side inputs. Segments,
 * record and listing: segrec.h; each deflate stream is a UNIT (deflate.h: the zlib family's setting when zlib makes it
 * again, zfamily.h, else the token or model fallback), so every stream is made again bit for bit.
 *
 * ZLIBWRAP: a file that is a HEADER and then ONE deflate stream that ends exactly at the file's end. The header (any bytes:
 * a signature, the sizes) is kept as it is; the content is the stream's decoded bytes, one member "data". Found from the
 * bytes, not from a signature list:
 *   - a zlib stream (RFC 1950: CM 8, a window of at most 32 KiB, the check bits right, no preset dictionary) starting at
 *     the first offset H below 4096 where one starts that inflates, its Adler-32 right, to exactly the file's end;
 *   - else a raw deflate stream (RFC 1951) from the file's start to exactly its end, or after an Age of Empires II
 *     scenario's head (four characters "d.dd", the version, then a 32-bit length L: the stream at 8 + L).
 * The library's real ones: Infinity Engine "MOSCV1  " and "BAMCV1  " (+ the decoded size), gemrb's PVRZ (the decoded
 * size), Vampire: The Masquerade - Bloodlines .ttz (no header), git's loose objects, Bloodborne's "ENFL" entry file lists
 * (16 bytes) and "L2LP" lamp tables, Age of Mythology "l33t" scenarios, World of Goo .binltl images (12 bytes), Crysis
 * .tmd ("CRY\x96", the level's path), SOMA .alex ("TCID" ... "PCNA"), Claw .wwd levels (a 1524-byte header), Cemu's
 * "SWPSEED1" pipeline seeds; raw: Age of Empires II's empires2*.dat and its .scx scenarios.
 *
 * IESAV: an Infinity Engine saved game, "SAV V1.0" then entries to the end, each a 32-bit name length (with its NUL), the
 * name, the decoded size and the stored size (32-bit) and that many bytes: a zlib stream (Baldur's Gate's .sav, the
 * .ARE/.STO files of a save). Members: the entries' names, their decoded bytes.
 *
 * H3LOD: a Heroes of Might and Magic III .lod archive, "LOD\0", a 32-bit kind (200, 500), the number of files N, 80 bytes,
 * then N entries of 32 bytes from offset 92: a 16-byte name (up to its NUL; what follows it is kept), the offset, the
 * decoded size, a type and the stored size (0: stored as it is, the decoded size of bytes; else a zlib stream). Members:
 * the names, in the archive's order of offsets.
 *
 * arc-small3 (12-22):
 *
 * SOVL: a StarForce-protected game's protection program (Vivisector's viviprot.exe) carrying its resources in an
 *   OVERLAY after the program: zlib streams back to back, then the DIRECTORY (one more zlib stream), then a 20-byte
 *   trailer: the overlay's size S (32-bit; the overlay is the file's last S bytes, trailer included), the directory
 *   stream's size and its decoded size, the version (1) and "SOVL". The decoded directory: a count N, then N pairs of
 *   32-bit offsets (from the directory's start) of a NAME (a 16-bit length in UTF-16 code units, the UTF-16LE text) and
 *   a NODE (a count K, then K pairs of a 32-bit key and the offset of a LEAF); a leaf is five 32-bit words: 1, a word
 *   kept (0x7FFFFFFF in every real one), the stream's offset from the overlay's start, its decoded size and its size.
 *   The key names the processor a resource is for (Windows' PROCESSOR_ARCHITECTURE: 0 x86, 9 x64; 0x7FFFFFFF any).
 *   Members: "stub.exe" (the program, bytes 0 to the overlay, stored), and each leaf's decoded bytes as "x86/<name>",
 *   "x64/<name>", "<key>/<name>" for another key, or "<name>" for any processor (the drivers SfDrv01Sys, SfHlp02Sys and
 *   SfSync03Sys are an 8-byte FILETIME and then the .sys program; KernelCode and UserCode are the protection's code as
 *   it stores it: only the zlib layer is undone here, nothing is decrypted). The directory stream and the trailer stay
 *   in the record (RAW), as do any bytes between streams. Recognised: "MZ" at 0, the trailer, the directory inflating
 *   to its stated size exactly to the trailer, every leaf's stream inside the overlay before the directory and no two
 *   overlapping. Bounds: a directory of at most 1 MiB decoded, at most 4096 names and 65536 leaves.
 *
 * ZIPLOC: a HEAD (any bytes, fewer than 4096) and then a zip archive's LOCAL ENTRIES back to back to exactly the file's
 *   end, with no central directory (the ZIP plugin reads an archive from its end record: this one has none). The real
 *   one: Dwango's client installer on the Deathkings of the Dark Citadel CD, DWANGO/DW203.001 ("CP2", a 32-bit word and
 *   a byte 1 (an install volume's head, kept), then 7 deflated programs and texts: what DWANGO/INSTALL.EXE unpacks).
 *   An entry: "PK\3\4", the version needed, the flags, the method, time, date, CRC-32, the stored and decoded sizes, the
 *   name's and the extra field's lengths, the name, the extra field, the data. Members: the names (a folder entry, a
 *   name ending in '/' with no bytes, is not one), their decoded bytes in file order; each entry's local header RAW, a
 *   stored file STORED, a deflated one a coded segment (kind 4, raw deflate) to its stated decoded size. Recognised: the
 *   first "PK\3\4" from which the walk reaches exactly the end, every entry stored (its two sizes equal) or deflated,
 *   none encrypted (flag bits 0 and 6) or with a data descriptor (bit 3: its sizes are not in its header), names of 1
 *   to 65535 bytes. Bounds: at most 2^20 entries.
 *
 * RZIP: RetroArch's chunked zlib file (its rzip_stream: the RGUI bitmap fonts bitmap10x10_chn/jpn/kor.bin in its assets,
 *   and the saves and states it writes compressed): "#RZIPv", the version 1, "#", the chunk size S (32-bit), the decoded
 *   size T (64-bit), then ceil(T / S) chunks back to back to exactly the end, each a 32-bit size and that many bytes of a
 *   zlib stream decoding to S bytes (the last one to what is left of T). Member "data": the decoded bytes. The 20-byte
 *   head and each chunk's size RAW, each stream a coded segment (kind 3). Recognised: the head, the chunks reaching
 *   exactly the end and their number T and S give. Bounds: S at most SR_MAX_SEG, at most 2^20 chunks.
 *
 * arc-small3-b (12-22):
 *
 * C4SCN: Caesar IV's scenarios and saved games (.scn, .sco): a head (a word, 1 and 0x8000, the name and the description
 *   in UTF-16, the scenario's settings: kept; the first section is the first "ZLIB" tag that reads as one), then
 *   SECTIONS back to back to exactly the end, each a 32-bit id, the section's size s
 *   (from its tag on), "ZLIB", the decoded size, 0, and a zlib stream that ends exactly s bytes after the tag. Members "<section, 2 digits>_<id>.bin": the decoded bytes
 *   (the city map and the game state: plain). The heads RAW, each stream a coded segment (kind 3). Recognised: the head's
 *   0x8000, at least one section, each one's stream inflating to its stated size exactly to its end, the last at the
 *   file's end. Bounds: at most 4096 sections.
 *
 * arc-small3-c (12-22):
 *
 * PS3QRC: the PS3 system software's QRC resources (dev_flash vsh/resource/qgl, every .qrc; most are "QRCC", a size and one
 *   zlib stream of a QRCF file, which ZLIBWRAP opens): "QRCF", version 0x110, then big-endian pairs of offset and size:
 *   the TREE, the NAMES, the TAGS (NUL-terminated strings: "qrc", "file-table", "file", "src", "id", "size"), two empty
 *   pairs and the DATA. The tree is nodes back to back: a tag, the attribute count A, parent, previous, next, first and
 *   last child (32-bit each), then A attributes of a tag, a type and two values. A "file" node's "src" (type 6) is its
 *   bytes' offset in the data and their size; its "id" (type 7) the offset in the names of a 32-bit word and the name;
 *   a "size" (type 1) says the bytes are a zlib stream of that many decoded bytes (icontex.qrc: DDS textures), else they
 *   are stored. Members: the ids, in the data's order. Everything else RAW (the padding between files too), stored files
 *   STORED, zlib ones coded (kind 3). Recognised: the magic and version, every area inside the file, the tree walking
 *   exactly to its size, every file node with a src and an id, the files inside the data, none overlapping.
 *
 * arc-small3-d (12-22):
 *
 * PS3QRC version 2: as version 1 (layout PS3QRC/1), and beside "QRCF" the PS3's P3T themes ("P3TF") and RAF scenes
 *   ("RAFO", inside a .raf's ZLIBWRAP), every node's src-type (6) attribute a file: its zlib size "size" (for "src") or
 *   "<name>size" ("previewsize"), else stored; named by the node's id, "<id>.<attribute>" when a node has several, or
 *   "<tag>.<attribute>" without an id. Two nodes may name the very same bytes (one file, two names, decoded once).
 *
 * PS3RCO: the PS3 system software's RCO resources (vsh/resource/*.rco), big-endian "FRP\0": a 0xA4-byte head of 41
 *   words (version, compression 0 or 0x10, the tables' places, the sections' places and sizes); with compression 0x10 a
 *   12-byte head (the tree's stream size and decoded size, the longest text) and a zlib stream of the TREE (the space
 *   from 0xA4 on), else the tree plain in the file. The tree's entries are 0x28-byte heads (type, id, label, sizes, the
 *   child count, the next sibling's offset) and extras: an image (type 4, id 1) its format (0 png, 1 jpg, 2 tif, 3 gif,
 *   4 bmp, 5 gim), compression (low byte 1: zlib), size, offset in the image data and (zlib) decoded size; a sound
 *   (type 6 on the PS3) its format (1 VAG), channels, size and offset in the sound data. The strings: per language a
 *   16-byte head (the language, 1, where the next begins, the stream's size and decoded size) and a zlib stream, or one
 *   plain block. Members "tree.bin" (a compressed tree), "text/<ja, en, ...>.bin" or "text.bin",
 *   "images/<label>.<ext>", "sounds/<label>.vag" (no label: the entry's index). Record layout PS3RCO/1: segrec's with
 *   magic "VGPSRCO1", the bytes no member owns RAW. Refused: a VSMX or model table (none in the library), another
 *   compression (0x20 is Sony's RLZ), entries of another type, ranges outside their section, overlaps.
 *
 * SEGMENTS (segrec.h): the bytes no member owns (heads, directories, gaps) RAW; a stored member STORED; a compressed
 * member one coded segment: kind 3 (a zlib stream: record its 2 header bytes, a varint of its deflate bytes, then the unit
 * over the rest of the segment: the deflate stream, then its Adler-32 and whatever follows as the unit's tail) or kind 4
 * (a raw deflate stream: the varint and the unit). A stream the unit does not make again is KEPT (segrec's fallback).
 * Every decoded size must be what the directory says (IESAV, H3LOD), else the container is refused, as it is when a
 * stored range runs past the end or overlaps another. Bounds: a segment of at most SR_MAX_SEG bytes (container and
 * content), H3LOD at most 2^20 entries, IESAV names of at most 4096 bytes.
 */
#include "dcp2.h"
#include "deflate.h"
#include "segrec.h"
#include "vgplugin.h"
#include "zfamily.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

enum { K_ZLIB = SR_CODED, K_RAWD = SR_CODED + 1 };
#define SCAN_MAX 4096u
#define CHUNK (1u << 16)
#define LOD_MAX (1u << 20)
#define SAV_NAME_MAX 4096u

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static int zlib_head_ok(const unsigned char *p) { return (p[0] & 0x0F) == 8 && (p[0] >> 4) <= 7 && ((unsigned)p[0] << 8 | p[1]) % 31 == 0 && !(p[1] & 0x20); }

/* Inflates the stream at `at` (zlib framing, or raw) without keeping its bytes: 1 when it ends (its Adler-32 right) with
 * *used container bytes (a zlib stream's header and check included) and *out decoded bytes, at most max_out; else 0. */
static int probe(const vg_reader *c, uint64_t at, int raw, uint64_t max_out, uint64_t *used, uint64_t *out)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, raw ? -15 : 15) != Z_OK) return 0;
    unsigned char *in = malloc(CHUNK), *ob = malloc(CHUNK);
    int ok = 0, r = Z_OK;
    uint64_t pos = at, made = 0;
    if (!in || !ob) goto done;
    while (r != Z_STREAM_END) {
        if (z.avail_in == 0) {
            if (pos >= c->size) goto done;
            size_t k = c->size - pos < CHUNK ? (size_t)(c->size - pos) : CHUNK;
            if (c->read(c->ctx, pos, in, k) != VG_OK) goto done;
            z.next_in = in;
            z.avail_in = (uInt)k;
            pos += k;
        }
        z.next_out = ob;
        z.avail_out = CHUNK;
        r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END) goto done;
        made += CHUNK - z.avail_out;
        if (made > max_out) goto done;
    }
    *used = pos - z.avail_in - at;
    *out = made;
    ok = 1;
done:
    inflateEnd(&z);
    free(in);
    free(ob);
    return ok;
}

/* ---- the deflate segment ----------------------------------------------------------------------------------------- */

typedef struct mem { const unsigned char *p; } mem;
static int mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((mem *)ctx)->p + at, n); return VG_OK; }

typedef struct rbuf { unsigned char *p; size_t n, cap; int oom; } rbuf;
static void rb_put(rbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 4096;
        while (cap < b->n + n) cap *= 2;
        unsigned char *q = realloc(b->p, cap);
        if (!q) { b->oom = 1; return; }
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static int rb_w(void *ctx, const void *d, size_t n) { rb_put(ctx, d, n); return ((rbuf *)ctx)->oom ? VG_ERR : VG_OK; }

typedef struct gstate { vgu_cursor *uc; } gstate;

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, "zwrap: the record's head does not read"); return NULL; }
    gstate *g = calloc(1, sizeof *g);
    if (g) g->uc = vgu_cursor_new();
    if (!g || !g->uc) { free(g); sr_seterr(err, errlen, "zwrap: out of memory"); return NULL; }
    return g;
}

static void g_free(void *s)
{
    gstate *g = s;
    if (!g) return;
    vgu_cursor_free(g->uc);
    free(g);
}

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind != K_ZLIB && s->kind != K_RAWD) || s->arg || s->r_n < (s->kind == K_ZLIB ? 3u : 1u) || s->n < (s->kind == K_ZLIB ? 2u : 1u)) {
        sr_seterr(err, errlen, "zwrap: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    gstate *g = state;
    const size_t hn = s->kind == K_ZLIB ? 2 : 0;
    size_t q = hn;
    uint64_t used;
    if (sr_get_v(rec, (size_t)s->r_n, &q, &used) || used > s->n - hn) { sr_seterr(err, errlen, "zwrap: a stream's record does not read"); return VG_ERR; }
    memcpy(out, rec, hn);
    mem cm = { content }, rm = { rec };
    vg_reader cr = { &cm, s->c_n, mem_read }, rr = { &rm, s->r_n, mem_read };
    vgu_unit u = { q, s->r_n, 0, s->c_n, 0, s->n - hn, used, NULL, 0 };
    if (vgu_check(g->uc, &rr, q, s->r_n, err, errlen) != VG_OK) return VG_ERR;
    if (vgu_cursor_open(g->uc, &cr, &rr, &u, err, errlen) != VG_OK) return VG_ERR;
    return vgu_cursor_read(g->uc, 0, out + hn, (size_t)(s->n - hn), err, errlen);
}

typedef struct dstats { vgz_search *zs; uint64_t made, kept; int exact; unsigned more; } dstats;   /* exact: EXACT ONLY (no unit but the zlib family's, never kept); more: the other exact encoders tried after it (deflate.h's VGU_X_*) */

/* One compressed piece: the container's bytes [at, at + n) are a zlib stream (zl) or a raw deflate stream, followed by
 * whatever the piece holds after it; it decodes to exactly dn bytes, else VG_ERR. Put as a coded segment, or kept. */
static int put_stream(sr_build *b, dstats *x, const vg_reader *c, uint64_t at, uint64_t n, int zl, uint64_t dn, char *err, size_t errlen)
{
    if (n > SR_MAX_SEG || dn > SR_MAX_SEG) { sr_seterr(err, errlen, "zwrap: a stream at %llu is over %u bytes", (unsigned long long)at, SR_MAX_SEG); return VG_ERR; }
    const size_t hn = zl ? 2 : 0;
    int rc = VG_ERR;
    unsigned char *src = malloc(n ? (size_t)n : 1);
    rbuf cw = { 0 }, unit = { 0 }, rec = { 0 };
    if (!src) { sr_seterr(err, errlen, "zwrap: out of memory"); return VG_ERR; }
    if (sr_rd(c, at, src, (size_t)n) != VG_OK || n < hn + 1 || (zl && !zlib_head_ok(src))) {
        sr_seterr(err, errlen, "zwrap: the stream at %llu does not read", (unsigned long long)at);
        goto done;
    }
    mem mm = { src };
    vg_reader sr = { &mm, n, mem_read };
    vg_writer W = { &cw, rb_w }, U = { &unit, rb_w };
    vgu_decode_args ua = { &sr, hn, n - hn, dn, NULL, 0, &W, &U, 0, NULL, NULL, x->zs, NULL, NULL };
    vgu_decode_result res;
    char why[256] = "";
    if ((x->exact ? (x->more ? vgu_decode_exact_with(&ua, x->more, &res, why, sizeof why) : vgu_decode_exact(&ua, &res, why, sizeof why))
                  : vgu_decode(&ua, &res, why, sizeof why)) != VG_OK || cw.n != dn) {
        sr_seterr(err, errlen, "zwrap: the stream at %llu does not decode to its %llu bytes%s%s", (unsigned long long)at,
                  (unsigned long long)dn, why[0] ? ": " : "", why);
        goto done;
    }
    unsigned char t[10];
    rb_put(&rec, src, hn);
    rb_put(&rec, t, sr_put_v(t, res.used));
    rb_put(&rec, unit.p, unit.n);
    if (rec.oom || cw.oom || unit.oom) { sr_seterr(err, errlen, "zwrap: out of memory"); goto done; }
    const uint32_t kind = zl ? K_ZLIB : K_RAWD;
    int ok = sr_check(b, sr_build_count(b), kind, 0, src, n, cw.p, dn, rec.p, rec.n, err, errlen);
    if (ok < 0) goto done;
    if (ok) { rc = sr_put(b, kind, 0, n, cw.p, dn, rec.p, rec.n, err, errlen); x->made++; }
    else if (x->exact) sr_seterr(err, errlen, "zwrap: the stream at %llu is not made again exactly", (unsigned long long)at);
    else { rc = sr_keep(b, src, n, cw.p, dn, err, errlen); x->kept++; }
done:
    free(src);
    free(cw.p);
    free(unit.p);
    free(rec.p);
    return rc;
}

static const sr_plugin SP_WRAP = { "zlibwrap", { 'V', 'G', 'Z', 'W', 'R', 'A', 'P', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_SAV = { "iesav", { 'V', 'G', 'I', 'E', 'S', 'A', 'V', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_LOD = { "h3lod", { 'V', 'G', 'H', '3', 'L', 'O', 'D', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_SOVL = { "sovl", { 'V', 'G', 'S', 'O', 'V', 'L', '0', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_ZIPLOC = { "ziploc", { 'V', 'G', 'Z', 'I', 'P', 'L', 'O', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_RZIP = { "rzip", { 'V', 'G', 'R', 'Z', 'I', 'P', '0', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_C4 = { "c4scn", { 'V', 'G', 'C', '4', 'S', 'C', 'N', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_QRC = { "ps3qrc", { 'V', 'G', 'P', 'S', 'Q', 'R', 'C', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_RCO = { "ps3rco", { 'V', 'G', 'P', 'S', 'R', 'C', 'O', '1' }, 2, gen, g_new, g_free, g_check };

/* ---- ZLIBWRAP ---------------------------------------------------------------------------------------------------- */

typedef struct wrap { uint64_t h, used, dn; int zl; } wrap;

static int wrap_find(const vg_reader *c, wrap *w)
{
    unsigned char hd[SCAN_MAX + 2];
    if (c->size < 8) return 0;
    size_t hn = c->size < sizeof hd ? (size_t)c->size : sizeof hd;
    if (c->read(c->ctx, 0, hd, hn) != VG_OK) return 0;
    for (size_t h = 0; h + 2 <= hn && h < SCAN_MAX; ++h) {
        if (!zlib_head_ok(hd + h)) continue;
        uint64_t used, out;
        if (probe(c, h, 0, SR_MAX_SEG, &used, &out) && h + used == c->size && out && c->size - h <= SR_MAX_SEG) {
            w->h = h; w->used = used; w->dn = out; w->zl = 1;
            return 1;
        }
    }
    uint64_t cand[2] = { 0, UINT64_MAX };
    if (hn >= 8 && hd[0] >= '0' && hd[0] <= '9' && hd[1] == '.' && hd[2] >= '0' && hd[2] <= '9' && hd[3] >= '0' && hd[3] <= '9' &&
        (uint64_t)rd32(hd + 4) + 8 < hn) cand[1] = 8 + (uint64_t)rd32(hd + 4);
    for (int k = 0; k < 2; ++k) {
        uint64_t used, out;
        if (cand[k] == UINT64_MAX) continue;
        if (probe(c, cand[k], 1, SR_MAX_SEG, &used, &out) && cand[k] + used == c->size && out > c->size - cand[k] && c->size - cand[k] <= SR_MAX_SEG) {
            w->h = cand[k]; w->used = used; w->dn = out; w->zl = 0;
            return 1;
        }
    }
    return 0;
}

static int wrap_recognise(const vg_reader *c) { wrap w; return wrap_find(c, &w); }

static int wrap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    wrap w;
    if (!wrap_find(c, &w)) { sr_seterr(err, errlen, "zlibwrap: not a header and one deflate stream to the end"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "zlibwrap: out of memory"); return VG_ERR; }
    if (sr_list_add(l, (const unsigned char *)"data", 4, 0, w.dn, err, errlen) == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int wrap_decode_x(const vg_reader *c, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen)
{
    wrap w;
    if (!wrap_find(c, &w)) { sr_seterr(err, errlen, "zlibwrap: not a header and one deflate stream to the end"); return VG_ERR; }
    int rc = VG_ERR;
    /* (version 3: zlib 1.0's engines searched too, and the stream made again exactly or the file refused) */
    dstats x = { v3 ? vgz_search_new_flags(VGZ_OLD_ZLIB) : vgz_search_new(), 0, 0, v3, 0 };
    sr_build *b = sr_build_new(&SP_WRAP, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "zlibwrap: out of memory"); goto done; }
    if (sr_raw(b, c, 0, w.h, err, errlen) != VG_OK) goto done;
    if (put_stream(b, &x, c, w.h, c->size - w.h, w.zl, w.dn, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "zlibwrap: a %llu-byte header, a %s stream of %llu bytes to %llu, %s", (unsigned long long)w.h,
                  w.zl ? "zlib" : "raw deflate", (unsigned long long)(c->size - w.h), (unsigned long long)w.dn, x.made ? "made again" : "kept");
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    return rc;
}

static int wrap_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return wrap_decode_x(c, content, record, 0, err, errlen);
}

/* (ZLIBWRAP 3, zwsync.c) version 1's kind of file with no fallback and zlib 1.0's engines */
int vg_zwrap_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen);
int vg_zwrap_decode3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return wrap_decode_x(c, content, record, 1, err, errlen);
}

/* ---- IESAV ------------------------------------------------------------------------------------------------------- */

typedef struct sent { uint64_t at, hdr, n, dn; uint32_t name, name_n; } sent;
typedef struct sav { sent *e; size_t ne; unsigned char *names; size_t names_n; } sav;

static void sav_free(sav *s) { free(s->e); free(s->names); memset(s, 0, sizeof *s); }

static int sav_open(const vg_reader *c, sav *s)
{
    memset(s, 0, sizeof *s);
    unsigned char h[8];
    if (c->size < 8 || c->read(c->ctx, 0, h, 8) != VG_OK || memcmp(h, "SAV V1.0", 8) != 0) return 0;
    size_t cap = 0, ncap = 0;
    uint64_t pos = 8;
    unsigned char nb[SAV_NAME_MAX + 12];
    while (pos < c->size) {
        if (c->size - pos < 12 || c->read(c->ctx, pos, nb, 4) != VG_OK) goto bad;
        uint32_t nl = rd32(nb);
        if (nl == 0 || nl > SAV_NAME_MAX || c->size - pos - 4 < (uint64_t)nl + 8 || c->read(c->ctx, pos + 4, nb, nl + 8) != VG_OK) goto bad;
        uint64_t dn = rd32(nb + nl), n = rd32(nb + nl + 4), at = pos + 12 + nl;
        if (n > c->size - at || s->ne >= VG_MAX_MEMBERS) goto bad;
        if (s->ne == cap) {
            sent *q = realloc(s->e, (cap = cap ? cap * 2 : 64) * sizeof *q);
            if (!q) goto bad;
            s->e = q;
        }
        size_t used_nl = 0;
        while (used_nl < nl && nb[used_nl]) ++used_nl;
        if (s->names_n + used_nl > ncap) {
            size_t nc = ncap ? ncap * 2 : 4096;
            while (nc < s->names_n + used_nl) nc *= 2;
            unsigned char *q = realloc(s->names, nc);
            if (!q) goto bad;
            s->names = q;
            ncap = nc;
        }
        memcpy(s->names + s->names_n, nb, used_nl);
        s->e[s->ne] = (sent){ at, pos, n, dn, (uint32_t)s->names_n, (uint32_t)used_nl };
        s->names_n += used_nl;
        s->ne++;
        pos = at + n;
    }
    return 1;
bad:
    sav_free(s);
    return 0;
}

static int sav_recognise(const vg_reader *c) { sav s; int ok = sav_open(c, &s); sav_free(&s); return ok; }

static int sav_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sav s;
    if (!sav_open(c, &s)) { sr_seterr(err, errlen, "iesav: not an Infinity Engine SAV V1.0 (entries to the end)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "iesav: out of memory"); goto done; }
    for (size_t i = 0; i < s.ne; ++i) {
        const sent *e = &s.e[i];
        uint64_t dn = e->n ? e->dn : 0;
        if (sr_list_add(l, s.names + e->name, e->name_n, at, dn, err, errlen) != VG_OK) goto done;
        at += dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    sav_free(&s);
    return rc;
}

static int sav_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sav s;
    if (!sav_open(c, &s)) { sr_seterr(err, errlen, "iesav: not an Infinity Engine SAV V1.0 (entries to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_SAV, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "iesav: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < s.ne; ++i) {
        const sent *e = &s.e[i];
        if (!e->n) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (put_stream(b, &x, c, e->at, e->n, 1, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "iesav: %zu entries, %llu streams made again, %llu kept", s.ne, (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    sav_free(&s);
    return rc;
}

/* ---- H3LOD ------------------------------------------------------------------------------------------------------- */

typedef struct lent { uint64_t at, n, dn; uint32_t comp; unsigned char name[16]; size_t name_n; } lent;
typedef struct lod { lent *e; size_t ne; uint32_t *ord; uint64_t dir_end; } lod;

static void lod_free(lod *a) { free(a->e); free(a->ord); memset(a, 0, sizeof *a); }

static int lod_open(const vg_reader *c, lod *a)
{
    memset(a, 0, sizeof *a);
    unsigned char h[12];
    if (c->size < 92 || c->read(c->ctx, 0, h, 12) != VG_OK || memcmp(h, "LOD\0", 4) != 0) return 0;
    uint64_t n = rd32(h + 8);
    if (n > LOD_MAX || n > (c->size - 92) / 32) return 0;
    a->ne = (size_t)n;
    a->dir_end = 92 + 32 * n;
    a->e = calloc(n ? n : 1, sizeof *a->e);
    a->ord = malloc((n ? n : 1) * sizeof *a->ord);
    unsigned char *d = malloc(n ? 32 * n : 1);
    if (!a->e || !a->ord || !d || (n && c->read(c->ctx, 92, d, 32 * n) != VG_OK)) { free(d); lod_free(a); return 0; }
    for (size_t i = 0; i < n; ++i) {
        lent *e = &a->e[i];
        const unsigned char *p = d + 32 * i;
        memcpy(e->name, p, 16);
        e->name_n = 0;
        while (e->name_n < 16 && p[e->name_n]) ++e->name_n;
        e->at = rd32(p + 16);
        e->dn = rd32(p + 20);
        uint32_t cs = rd32(p + 28);
        e->comp = cs != 0;
        e->n = cs ? cs : e->dn;
        if (e->at > c->size || e->n > c->size - e->at) { free(d); lod_free(a); return 0; }
        a->ord[i] = (uint32_t)i;
    }
    free(d);   /* (a file inside the directory: refused by the walk below, which starts at the directory's end) */
    /* by place (a merge of sorted runs would do; an insertion sort is fine for the archives' few thousand) */
    for (size_t k = 1; k < a->ne; ++k) {
        uint32_t v = a->ord[k];
        size_t j = k;
        while (j > 0 && a->e[a->ord[j - 1]].at > a->e[v].at) { a->ord[j] = a->ord[j - 1]; --j; }
        a->ord[j] = v;
    }
    uint64_t end = a->dir_end;
    for (size_t k = 0; k < a->ne; ++k) {
        const lent *e = &a->e[a->ord[k]];
        if (!e->n) continue;
        if (e->at < end) { lod_free(a); return 0; }
        end = e->at + e->n;
    }
    return 1;
}

static int lod_recognise(const vg_reader *c) { lod a; int ok = lod_open(c, &a); lod_free(&a); return ok; }

static int lod_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    lod a;
    if (!lod_open(c, &a)) { sr_seterr(err, errlen, "h3lod: not a Heroes III LOD archive (its entries within it, none overlapping)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    for (size_t k = 0; k < a.ne; ++k) {
        const lent *e = &a.e[a.ord[k]];
        uint64_t dn = e->n ? e->dn : 0;
        if (sr_list_add(l, e->name, e->name_n, at, dn, err, errlen) != VG_OK) goto done;
        at += dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    lod_free(&a);
    return rc;
}

static int lod_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    lod a;
    if (!lod_open(c, &a)) { sr_seterr(err, errlen, "h3lod: not a Heroes III LOD archive (its entries within it, none overlapping)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nst = 0;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_LOD, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "h3lod: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t k = 0; k < a.ne; ++k) {
        const lent *e = &a.e[a.ord[k]];
        if (!e->n) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->comp) {
            if (sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nst;
        } else if (put_stream(b, &x, c, e->at, e->n, 1, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "h3lod: %zu files, %llu stored, %llu zlib made again, %llu kept", a.ne, (unsigned long long)nst,
                  (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    lod_free(&a);
    return rc;
}

/* ---- SOVL (arc-small3) ------------------------------------------------------------------------------------------- */

#define SOVL_DIR_MAX (1u << 20)
#define SOVL_NAMES_MAX 4096u
#define SOVL_LEAVES_MAX 65536u

typedef struct oleaf { uint64_t at, n, dn; uint32_t name, name_n; } oleaf;
typedef struct sovl { uint64_t ovl, dir_at; oleaf *e; size_t ne; unsigned char *names; size_t names_n; } sovl;

static void sovl_free(sovl *s) { free(s->e); free(s->names); memset(s, 0, sizeof *s); }
static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

/* inflates the zlib stream c[at, at + n) to exactly dn bytes into out, the stream ending exactly at at + n: 0 or -1 */
static int inflate_exact(const vg_reader *c, uint64_t at, uint64_t n, unsigned char *out, uint64_t dn)
{
    unsigned char *in = malloc(n ? (size_t)n : 1);
    if (!in || sr_rd(c, at, in, (size_t)n) != VG_OK) { free(in); return -1; }
    z_stream z;
    memset(&z, 0, sizeof z);
    int ok = -1;
    if (inflateInit2(&z, 15) != Z_OK) { free(in); return -1; }
    z.next_in = in; z.avail_in = (uInt)n;
    unsigned char spare;
    z.next_out = dn ? out : &spare; z.avail_out = (uInt)dn;
    if (inflate(&z, Z_FINISH) == Z_STREAM_END && z.avail_in == 0 && z.total_out == dn) ok = 0;
    inflateEnd(&z);
    free(in);
    return ok;
}

/* a name of the directory (UTF-16LE, u units at p) appended to the arena as UTF-8 after a key's folder: 0 or -1 */
static int sovl_name(sovl *s, size_t *cap, uint32_t key, const unsigned char *p, uint32_t u, oleaf *e)
{
    char pre[16] = "";
    if (key == 0) strcpy(pre, "x86/");
    else if (key == 9) strcpy(pre, "x64/");
    else if (key != 0x7FFFFFFFu) snprintf(pre, sizeof pre, "%u/", (unsigned)key);
    const size_t need = strlen(pre) + 3 * (size_t)u;
    if (s->names_n + need > *cap) {
        size_t nc = *cap ? *cap * 2 : 1024;
        while (nc < s->names_n + need) nc *= 2;
        unsigned char *q = realloc(s->names, nc);
        if (!q) return -1;
        s->names = q;
        *cap = nc;
    }
    e->name = (uint32_t)s->names_n;
    memcpy(s->names + s->names_n, pre, strlen(pre));
    s->names_n += strlen(pre);
    for (uint32_t i = 0; i < u; ++i) {
        uint32_t ch = rd16(p + 2 * i);
        unsigned char *o = s->names + s->names_n;
        if (ch == 0 || (ch >= 0xD800 && ch <= 0xDFFF)) return -1;   /* (no NUL, no surrogates: none in a real one) */
        if (ch < 0x80) { o[0] = (unsigned char)ch; s->names_n += 1; }
        else if (ch < 0x800) { o[0] = (unsigned char)(0xC0 | ch >> 6); o[1] = (unsigned char)(0x80 | (ch & 63)); s->names_n += 2; }
        else { o[0] = (unsigned char)(0xE0 | ch >> 12); o[1] = (unsigned char)(0x80 | (ch >> 6 & 63)); o[2] = (unsigned char)(0x80 | (ch & 63)); s->names_n += 3; }
    }
    e->name_n = (uint32_t)(s->names_n - e->name);
    return 0;
}

static int sovl_open(const vg_reader *c, sovl *s)
{
    memset(s, 0, sizeof *s);
    unsigned char t[20], mz[2];
    if (c->size < 64 || c->read(c->ctx, 0, mz, 2) != VG_OK || mz[0] != 'M' || mz[1] != 'Z' ||
        c->read(c->ctx, c->size - 20, t, 20) != VG_OK || memcmp(t + 16, "SOVL", 4) != 0 || rd32(t + 12) != 1) return 0;
    const uint64_t S = rd32(t), dcn = rd32(t + 4), ddn = rd32(t + 8);
    if (S > c->size - 2 || S < 20 + dcn || dcn < 2 || ddn < 4 || ddn > SOVL_DIR_MAX) return 0;
    s->ovl = c->size - S;
    s->dir_at = c->size - 20 - dcn;
    unsigned char *d = malloc((size_t)ddn);
    size_t cap = 0, ecap = 0;
    if (!d || inflate_exact(c, s->dir_at, dcn, d, ddn) != 0) goto bad;
    const uint64_t nn = rd32(d);
    if (nn > SOVL_NAMES_MAX || 4 + 8 * nn > ddn) goto bad;
    for (uint64_t i = 0; i < nn; ++i) {
        const uint64_t no = rd32(d + 4 + 8 * i), ro = rd32(d + 8 + 8 * i);
        if (no + 2 > ddn || ro + 4 > ddn) goto bad;
        const uint64_t u = rd16(d + no), k = rd32(d + ro);
        if (no + 2 + 2 * u > ddn || k > 256 || ro + 4 + 8 * k > ddn) goto bad;
        for (uint64_t j = 0; j < k; ++j) {
            const uint32_t key = rd32(d + ro + 4 + 8 * j);
            const uint64_t lo = rd32(d + ro + 8 + 8 * j);
            if (lo + 20 > ddn || rd32(d + lo) != 1) goto bad;
            if (s->ne == ecap) {
                if (ecap >= SOVL_LEAVES_MAX) goto bad;
                oleaf *q = realloc(s->e, (ecap = ecap ? ecap * 2 : 32) * sizeof *q);
                if (!q) goto bad;
                s->e = q;
            }
            oleaf *e = &s->e[s->ne];
            e->at = s->ovl + rd32(d + lo + 8);
            e->dn = rd32(d + lo + 12);
            e->n = rd32(d + lo + 16);
            if (e->n < 2 || e->at > s->dir_at || e->n > s->dir_at - e->at) goto bad;
            if (sovl_name(s, &cap, key, d + no + 2, (uint32_t)u, e) != 0) goto bad;
            s->ne++;
        }
    }
    /* in the file's order (insertion: a real one holds a dozen), none overlapping */
    for (size_t k = 1; k < s->ne; ++k) {
        oleaf v = s->e[k];
        size_t j = k;
        while (j > 0 && s->e[j - 1].at > v.at) { s->e[j] = s->e[j - 1]; --j; }
        s->e[j] = v;
    }
    for (size_t k = 1; k < s->ne; ++k)
        if (s->e[k].at < s->e[k - 1].at + s->e[k - 1].n) goto bad;
    free(d);
    return 1;
bad:
    free(d);
    sovl_free(s);
    return 0;
}

static int sovl_recognise(const vg_reader *c) { sovl s; int ok = sovl_open(c, &s); sovl_free(&s); return ok; }

static int sovl_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sovl s;
    if (!sovl_open(c, &s)) { sr_seterr(err, errlen, "sovl: not a program with a StarForce \"SOVL\" overlay (a directory naming its zlib streams)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "sovl: out of memory"); goto done; }
    if (sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, s.ovl, err, errlen) != VG_OK) goto done;
    uint64_t at = s.ovl;
    for (size_t i = 0; i < s.ne; ++i) {
        if (sr_list_add(l, s.names + s.e[i].name, s.e[i].name_n, at, s.e[i].dn, err, errlen) != VG_OK) goto done;
        at += s.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    sovl_free(&s);
    return rc;
}

static int sovl_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    sovl s;
    if (!sovl_open(c, &s)) { sr_seterr(err, errlen, "sovl: not a program with a StarForce \"SOVL\" overlay (a directory naming its zlib streams)"); return VG_ERR; }
    int rc = VG_ERR;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_SOVL, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "sovl: out of memory"); goto done; }
    if (sr_stored(b, c, 0, s.ovl, err, errlen) != VG_OK) goto done;
    uint64_t pos = s.ovl;
    for (size_t i = 0; i < s.ne; ++i) {
        const oleaf *e = &s.e[i];
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (put_stream(b, &x, c, e->at, e->n, 1, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "sovl: a %llu-byte program, %zu streams, %llu made again, %llu kept", (unsigned long long)s.ovl, s.ne,
                  (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    sovl_free(&s);
    return rc;
}

/* ---- ZIPLOC (arc-small3) ----------------------------------------------------------------------------------------- */

#define ZL_SCAN 4096u
#define ZL_MAX (1u << 20)

typedef struct zlent { uint64_t hdr, at, n, dn; uint32_t name, name_n; int deflated, dir; } zlent;
typedef struct ziploc { zlent *e; size_t ne; unsigned char *names; size_t names_n; uint64_t head; } ziploc;

static void ziploc_free(ziploc *z) { free(z->e); free(z->names); memset(z, 0, sizeof *z); }

/* the local entries from h to exactly the file's end: 1, or 0 (z left empty) */
static int ziploc_walk(const vg_reader *c, uint64_t h, ziploc *z)
{
    memset(z, 0, sizeof *z);
    z->head = h;
    size_t cap = 0, ncap = 0;
    uint64_t pos = h;
    unsigned char lh[30];
    while (pos < c->size) {
        if (c->size - pos < 30 || c->read(c->ctx, pos, lh, 30) != VG_OK || memcmp(lh, "PK\3\4", 4) != 0) goto bad;
        const uint32_t flags = rd16(lh + 6), method = rd16(lh + 8);
        const uint64_t n = rd32(lh + 18), dn = rd32(lh + 22), nl = rd16(lh + 26), xl = rd16(lh + 28);
        if (flags & (1u | 8u | 0x40u) || (method != 0 && method != 8) || (method == 0 && n != dn) || (method == 8 && n < 2) || nl == 0 ||
            c->size - pos - 30 < nl + xl || n > c->size - pos - 30 - nl - xl || z->ne >= ZL_MAX) goto bad;
        if (z->ne == cap) {
            zlent *q = realloc(z->e, (cap = cap ? cap * 2 : 32) * sizeof *q);
            if (!q) goto bad;
            z->e = q;
        }
        if (z->names_n + nl > ncap) {
            size_t nc = ncap ? ncap * 2 : 4096;
            while (nc < z->names_n + nl) nc *= 2;
            unsigned char *q = realloc(z->names, nc);
            if (!q) goto bad;
            z->names = q;
            ncap = nc;
        }
        if (c->read(c->ctx, pos + 30, z->names + z->names_n, (size_t)nl) != VG_OK) goto bad;
        zlent *e = &z->e[z->ne++];
        e->hdr = pos;
        e->at = pos + 30 + nl + xl;
        e->n = n;
        e->dn = dn;
        e->deflated = method == 8;
        e->dir = dn == 0 && z->names[z->names_n + nl - 1] == '/';
        e->name = (uint32_t)z->names_n;
        e->name_n = (uint32_t)nl;
        z->names_n += nl;
        pos = e->at + n;
    }
    if (z->ne) return 1;
bad:
    ziploc_free(z);
    return 0;
}

static int ziploc_open(const vg_reader *c, ziploc *z)
{
    unsigned char hd[ZL_SCAN + 3];
    memset(z, 0, sizeof *z);
    if (c->size < 30) return 0;
    const size_t hn = c->size < sizeof hd ? (size_t)c->size : sizeof hd;
    if (c->read(c->ctx, 0, hd, hn) != VG_OK) return 0;
    for (size_t h = 0; h < ZL_SCAN && h + 4 <= hn; ++h)
        if (hd[h] == 'P' && hd[h + 1] == 'K' && hd[h + 2] == 3 && hd[h + 3] == 4 && ziploc_walk(c, h, z)) return 1;
    return 0;
}

static int ziploc_recognise(const vg_reader *c) { ziploc z; int ok = ziploc_open(c, &z); ziploc_free(&z); return ok; }

static int ziploc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ziploc z;
    if (!ziploc_open(c, &z)) { sr_seterr(err, errlen, "ziploc: not a head and zip local entries to the end (no central directory)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "ziploc: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        const zlent *e = &z.e[i];
        if (e->dir) continue;
        if (sr_list_add(l, z.names + e->name, e->name_n, at, e->dn, err, errlen) != VG_OK) goto done;
        at += e->dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    ziploc_free(&z);
    return rc;
}

static int ziploc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ziploc z;
    if (!ziploc_open(c, &z)) { sr_seterr(err, errlen, "ziploc: not a head and zip local entries to the end (no central directory)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nst = 0;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_ZIPLOC, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "ziploc: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < z.ne; ++i) {
        const zlent *e = &z.e[i];
        if (e->dir) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->deflated) {
            if (sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nst;
        } else if (put_stream(b, &x, c, e->at, e->n, 0, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "ziploc: a %llu-byte head, %zu entries, %llu stored, %llu deflated made again, %llu kept", (unsigned long long)z.head,
                  z.ne, (unsigned long long)nst, (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    ziploc_free(&z);
    return rc;
}

/* ---- RZIP (arc-small3) ------------------------------------------------------------------------------------------- */

#define RZ_MAX_CHUNKS (1u << 20)

typedef struct rzip { uint64_t total, chunk; uint64_t *at; uint32_t *n; size_t ne; } rzip;

static void rzip_free(rzip *z) { free(z->at); free(z->n); memset(z, 0, sizeof *z); }

static int rzip_open(const vg_reader *c, rzip *z)
{
    memset(z, 0, sizeof *z);
    unsigned char h[20];
    if (c->size < 20 || c->read(c->ctx, 0, h, 20) != VG_OK || memcmp(h, "#RZIPv\x01#", 8) != 0) return 0;
    z->chunk = rd32(h + 8);
    z->total = (uint64_t)rd32(h + 12) | (uint64_t)rd32(h + 16) << 32;
    if (z->chunk == 0 || z->chunk > SR_MAX_SEG) return 0;
    const uint64_t want = z->total / z->chunk + (z->total % z->chunk != 0);
    if (want > RZ_MAX_CHUNKS) return 0;   /* (the walk below wants exactly that many chunks) */
    z->at = malloc((want ? want : 1) * sizeof *z->at);
    z->n = malloc((want ? want : 1) * sizeof *z->n);
    if (!z->at || !z->n) goto bad;
    uint64_t pos = 20;
    while (pos < c->size) {
        unsigned char b[4];
        if (z->ne >= want || c->size - pos < 4 + 2 || c->read(c->ctx, pos, b, 4) != VG_OK) goto bad;
        const uint64_t n = rd32(b);
        if (n < 2 || n > c->size - pos - 4) goto bad;
        z->at[z->ne] = pos + 4;
        z->n[z->ne++] = (uint32_t)n;
        pos += 4 + n;
    }
    if (z->ne != want) goto bad;
    return 1;
bad:
    rzip_free(z);
    return 0;
}

/* chunk i's decoded size: the chunk size, the last one what is left of the total */
static uint64_t rzip_dn(const rzip *z, size_t i) { return i + 1 < z->ne ? z->chunk : z->total - z->chunk * (z->ne - 1); }

static int rzip_recognise(const vg_reader *c) { rzip z; int ok = rzip_open(c, &z); rzip_free(&z); return ok; }

static int rzip_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rzip z;
    if (!rzip_open(c, &z)) { sr_seterr(err, errlen, "rzip: not a RetroArch \"#RZIPv\\x01#\" file (sized zlib chunks to the end)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) sr_seterr(err, errlen, "rzip: out of memory");
    else if (sr_list_add(l, (const unsigned char *)"data", 4, 0, z.total, err, errlen) == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    rzip_free(&z);
    return rc;
}

static int rzip_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rzip z;
    if (!rzip_open(c, &z)) { sr_seterr(err, errlen, "rzip: not a RetroArch \"#RZIPv\\x01#\" file (sized zlib chunks to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_RZIP, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "rzip: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < z.ne; ++i) {
        if (sr_raw(b, c, pos, z.at[i] - pos, err, errlen) != VG_OK) goto done;
        if (put_stream(b, &x, c, z.at[i], z.n[i], 1, rzip_dn(&z, i), err, errlen) != VG_OK) goto done;
        pos = z.at[i] + z.n[i];
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "rzip: %zu chunks of %llu bytes, %llu made again, %llu kept", z.ne, (unsigned long long)z.chunk,
                  (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    rzip_free(&z);
    return rc;
}

/* ---- C4SCN (arc-small3-b) ---------------------------------------------------------------------------------------- */

#define C4_MAX 4096u

typedef struct c4sec { uint64_t at, n, dn; uint32_t id; } c4sec;
typedef struct c4 { c4sec *e; size_t ne; } c4;

static void c4_free(c4 *z) { free(z->e); memset(z, 0, sizeof *z); }

/* every "ZLIB" section: at i, the 32-bit id and the section's size s before it (from i), the decoded size and 0 after
 * it, a zlib stream from i + 12 inflating to exactly that size and ending exactly at i + s; sections in order, none
 * overlapping, the last one ending at the file's end */
static int c4_open(const vg_reader *c, c4 *z)
{
    memset(z, 0, sizeof *z);
    unsigned char h[8];
    if (c->size < 64 || c->read(c->ctx, 0, h, 8) != VG_OK || h[6] != 0 || h[7] != 0x80) return 0;   /* (the head: a version word, 1, 0x8000) */
    size_t cap = 0;
    uint64_t from = 8;
    unsigned char buf[65536 + 3];
    for (uint64_t pos = 8; pos < c->size;) {
        const size_t k = c->size - pos < 65536 + 3 ? (size_t)(c->size - pos) : 65536 + 3;
        if (k < 4 || c->read(c->ctx, pos, buf, k) != VG_OK) break;
        size_t j = 0;
        for (; j + 4 <= k; ++j) {
            if (memcmp(buf + j, "ZLIB", 4) != 0) continue;
            const uint64_t i = pos + j;
            unsigned char t[20];
            if (i < from + 8 || i + 16 > c->size || c->read(c->ctx, i - 8, t, 20) != VG_OK) { if (z->ne) goto bad; continue; }
            const uint64_t s = rd32(t + 4), dn = rd32(t + 12);
            unsigned char zh[2];
            if (rd32(t + 16) != 0 || s < 14 || s > c->size - i || c->read(c->ctx, i + 12, zh, 2) != VG_OK || !zlib_head_ok(zh)) { if (z->ne) goto bad; continue; }
            uint64_t used, out;
            /* (a tag whose head reads as a section's is one: its stream must make its size, or this is not the format) */
            if (dn > SR_MAX_SEG || s - 12 > SR_MAX_SEG || !probe(c, i + 12, 0, dn, &used, &out) || used != s - 12 || out != dn) goto bad;
            if (z->ne == cap) {
                if (cap >= C4_MAX) goto bad;
                c4sec *q = realloc(z->e, (cap = cap ? cap * 2 : 8) * sizeof *q);
                if (!q) goto bad;
                z->e = q;
            }
            z->e[z->ne++] = (c4sec){ i + 12, s - 12, dn, rd32(t) };
            from = i + s;
            break;
        }
        if (j + 4 <= k) {
            /* (after the first section the next one starts right where it ends, its tag 8 bytes on) */
            if (from == c->size) break;
            unsigned char tg[4];
            if (c->size - from < 8 + 4 || c->read(c->ctx, from + 8, tg, 4) != VG_OK || memcmp(tg, "ZLIB", 4) != 0) goto bad;
            pos = from + 8;
            continue;
        }
        if (z->ne) goto bad;
        pos += k - 3;
    }
    if (z->ne == 0 || from != c->size) goto bad;
    return 1;
bad:
    c4_free(z);
    return 0;
}

static int c4_recognise(const vg_reader *c) { c4 z; int ok = c4_open(c, &z); c4_free(&z); return ok; }

static int c4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    c4 z;
    if (!c4_open(c, &z)) { sr_seterr(err, errlen, "c4scn: not a Caesar IV scenario (\"ZLIB\" sections to the end)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0;
    if (!l) { sr_seterr(err, errlen, "c4scn: out of memory"); goto done; }
    for (size_t i = 0; i < z.ne; ++i) {
        char nm[32];
        int k = snprintf(nm, sizeof nm, "%02zu_%u.bin", i, (unsigned)z.e[i].id);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, z.e[i].dn, err, errlen) != VG_OK) goto done;
        at += z.e[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    c4_free(&z);
    return rc;
}

static int c4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    c4 z;
    if (!c4_open(c, &z)) { sr_seterr(err, errlen, "c4scn: not a Caesar IV scenario (\"ZLIB\" sections to the end)"); return VG_ERR; }
    int rc = VG_ERR;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(&SP_C4, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "c4scn: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < z.ne; ++i) {
        if (sr_raw(b, c, pos, z.e[i].at - pos, err, errlen) != VG_OK) goto done;
        if (put_stream(b, &x, c, z.e[i].at, z.e[i].n, 1, z.e[i].dn, err, errlen) != VG_OK) goto done;
        pos = z.e[i].at + z.e[i].n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "c4scn: %zu sections, %llu made again, %llu kept", z.ne, (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    c4_free(&z);
    return rc;
}

/* ---- PS3QRC (arc-small3-c) --------------------------------------------------------------------------------------- */

#define QRC_MAX 65536u

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* dup: the very bytes of the entry before it (two names of one file: listed at its content, not decoded again) */
typedef struct qent { uint64_t at, n, dn; int z; uint32_t name, name_n; int dup; } qent;
typedef struct qrc { qent *e; size_t ne; unsigned char *names; size_t names_n; } qrc;

static void qrc_free(qrc *q) { free(q->e); free(q->names); memset(q, 0, sizeof *q); }

static int qrc_addname(qrc *q, size_t *ncap, const void *p, size_t k)
{
    if (q->names_n + k > *ncap) {
        size_t nc = *ncap ? *ncap * 2 : 4096;
        while (nc < q->names_n + k) nc *= 2;
        unsigned char *r = realloc(q->names, nc);
        if (!r) return 0;
        q->names = r;
        *ncap = nc;
    }
    memcpy(q->names + q->names_n, p, k);
    q->names_n += k;
    return 1;
}

/* the entries in the container's order (stable), inside it and none overlapping; with dups, an entry of the very range,
 * size and coding of the one before it is a dup of it (else refused). 1, or 0 */
static int ents_order(qrc *q, uint64_t size, int dups)
{
    for (size_t k = 1; k < q->ne; ++k) {
        qent v = q->e[k];
        size_t j = k;
        while (j > 0 && q->e[j - 1].at > v.at) { q->e[j] = q->e[j - 1]; --j; }
        q->e[j] = v;
    }
    size_t last = 0;
    for (size_t k = 0; k < q->ne; ++k) {
        qent *e = &q->e[k];
        if (e->at > size || e->n > size - e->at) return 0;
        if (!k) continue;
        const qent *p = &q->e[last];
        if (dups && e->at == p->at && e->n == p->n && e->z == p->z && e->dn == p->dn && e->n) { e->dup = 1; continue; }
        if (e->at < p->at + p->n) return 0;
        last = k;
    }
    return 1;
}

/* v1: "QRCF" and its "file" nodes; v2: "QRCF", "P3TF" and "RAFO", every node's src-type attributes */
static int qrc_open(const vg_reader *c, qrc *q, int v2)
{
    memset(q, 0, sizeof *q);
    unsigned char h[64];
    if (c->size < 64 || c->read(c->ctx, 0, h, 64) != VG_OK || be32(h + 4) != 0x110) return 0;
    if (memcmp(h, "QRCF", 4) != 0 && (!v2 || (memcmp(h, "P3TF", 4) != 0 && memcmp(h, "RAFO", 4) != 0))) return 0;
    const uint64_t to = be32(h + 8), ts = be32(h + 12), no = be32(h + 16), ns = be32(h + 20), so = be32(h + 24), ss = be32(h + 28),
                   da = be32(h + 48), dn = be32(h + 52);
    if (to < 64 || ts > c->size || to > c->size - ts || ns > c->size || no > c->size - ns || ss > c->size || so > c->size - ss ||
        dn > c->size || da > c->size - dn || ts > (16u << 20) || ns > (16u << 20) || ss > 65536 || ss == 0) return 0;
    unsigned char *t = malloc(ts ? (size_t)ts : 1), *nm = malloc(ns ? (size_t)ns : 1), *st = malloc((size_t)ss);
    size_t cap = 0, ncap = 0;
    int ok = t && nm && st && sr_rd(c, to, t, (size_t)ts) == VG_OK && sr_rd(c, no, nm, (size_t)ns) == VG_OK && sr_rd(c, so, st, (size_t)ss) == VG_OK &&
             st[ss - 1] == 0;
    for (uint64_t p = 0; ok && p < ts;) {
        if (ts - p < 28) { ok = 0; break; }
        const uint32_t tag = be32(t + p), na = be32(t + p + 4);
        if (tag >= ss || na > 64 || ts - p - 28 < 16 * (uint64_t)na) { ok = 0; break; }
        const int is_file = strcmp((const char *)st + tag, "file") == 0;
        /* the node's id (its name in the names: a 32-bit word, then the name) */
        uint64_t id_at = 0, id_n = 0;
        for (uint32_t i = 0; ok && (v2 || is_file) && i < na; ++i) {
            const unsigned char *a = t + p + 28 + 16 * i;
            const uint32_t an = be32(a), ty = be32(a + 4), v1 = be32(a + 8);
            if (an >= ss) { ok = 0; break; }
            if (strcmp((const char *)st + an, "id") || ty != 7) continue;
            size_t k = 0;
            if (v1 > ns || ns - v1 < 5) { ok = 0; break; }
            while (v1 + 4 + k < ns && nm[v1 + 4 + k]) ++k;
            if (v1 + 4 + k >= ns || k == 0) { ok = 0; break; }
            id_at = v1 + 4;
            id_n = k;
        }
        if (!ok) break;
        if (!v2 && !is_file) { p += 28 + 16 * (uint64_t)na; continue; }
        int has_src = 0;
        for (uint32_t i = 0; ok && i < na; ++i) {
            const unsigned char *a = t + p + 28 + 16 * i;
            const uint32_t an = be32(a), ty = be32(a + 4), v1 = be32(a + 8), v2s = be32(a + 12);
            const char *aname = (const char *)st + an;
            if (ty != 6 || (!v2 && strcmp(aname, "src"))) continue;
            qent e = { da + v1, v2s, v2s, 0, 0, 0, 0 };
            if (v1 > dn || v2s > dn - v1) { ok = 0; break; }
            has_src = 1;
            /* its decoded size: "size" for "src", "<name>size" for another (a zlib stream of that many bytes) */
            const size_t al = strlen(aname);
            for (uint32_t j = 0; j < na; ++j) {
                const unsigned char *b2 = t + p + 28 + 16 * j;
                const uint32_t bn = be32(b2);
                if (bn >= ss || be32(b2 + 4) != 1) continue;
                const char *bname = (const char *)st + bn;
                if (!strcmp(aname, "src") ? !strcmp(bname, "size")
                                          : (v2 && strlen(bname) == al + 4 && !strncmp(bname, aname, al) && !strcmp(bname + al, "size"))) {
                    e.dn = be32(b2 + 8);
                    e.z = 1;
                }
            }
            if (e.z && (e.n < 2 || e.dn > SR_MAX_SEG || e.n > SR_MAX_SEG)) { ok = 0; break; }
            /* its name: the node's id ("<id>.<attribute>" when the node has more than one file), else "<tag>.<attribute>" */
            int nsrc = 0;
            for (uint32_t j = 0; j < na; ++j) nsrc += be32(t + p + 28 + 16 * j + 4) == 6;
            e.name = (uint32_t)q->names_n;
            if (id_n) ok = qrc_addname(q, &ncap, nm + id_at, (size_t)id_n);
            else if (v2) ok = qrc_addname(q, &ncap, st + tag, strlen((const char *)st + tag));
            if (ok && v2 && (!id_n || nsrc > 1)) ok = qrc_addname(q, &ncap, ".", 1) && qrc_addname(q, &ncap, aname, al);
            if (!ok) break;
            e.name_n = (uint32_t)(q->names_n - e.name);
            if (!v2 && !id_n) { ok = 0; break; }
            if (q->ne == cap) {
                if (cap >= QRC_MAX) { ok = 0; break; }
                qent *r = realloc(q->e, (cap = cap ? cap * 2 : 64) * sizeof *r);
                if (!r) { ok = 0; break; }
                q->e = r;
            }
            q->e[q->ne++] = e;
        }
        if (ok && !v2 && is_file && !has_src) ok = 0;
        p += 28 + 16 * (uint64_t)na;
    }
    free(t); free(nm); free(st);
    if (ok && q->ne == 0) ok = 0;
    /* in the data's order, none overlapping (v2: two nodes may name the very same bytes) */
    if (ok) ok = ents_order(q, c->size, v2);
    if (!ok) { qrc_free(q); return 0; }
    return 1;
}

static int qrc_recognise_v(const vg_reader *c, int v2) { qrc q; int ok = qrc_open(c, &q, v2); qrc_free(&q); return ok; }
static int qrc_recognise(const vg_reader *c) { return qrc_recognise_v(c, 0); }
static int qrc2_recognise(const vg_reader *c) { return qrc_recognise_v(c, 1); }

/* the entries' members, in the data's order (q freed) */
static int ents_list(qrc *q, const char *who, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    uint64_t at = 0, prev = 0;
    if (!l) { sr_seterr(err, errlen, "%s: out of memory", who); goto done; }
    for (size_t i = 0; i < q->ne; ++i) {
        const uint64_t here = q->e[i].dup ? prev : at;
        if (sr_list_add(l, q->names + q->e[i].name, q->e[i].name_n, here, q->e[i].dn, err, errlen) != VG_OK) goto done;
        if (!q->e[i].dup) { prev = at; at += q->e[i].dn; }
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    qrc_free(q);
    return rc;
}

/* the container as segments: the bytes between entries RAW, a stored entry STORED, a zlib one a coded segment (q freed) */
static int ents_decode(const vg_reader *c, qrc *q, const sr_plugin *SP, const char *who, vg_writer *content, vg_writer *record,
                       char *err, size_t errlen)
{
    int rc = VG_ERR;
    uint64_t nst = 0;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    sr_build *b = sr_build_new(SP, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "%s: out of memory", who); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < q->ne; ++i) {
        const qent *e = &q->e[i];
        if (e->dup) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->z) { if (e->n && sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done; ++nst; }
        else if (put_stream(b, &x, c, e->at, e->n, 1, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "%s: %zu files, %llu stored, %llu zlib made again, %llu kept", who, q->ne, (unsigned long long)nst,
                  (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    qrc_free(q);
    return rc;
}

static const char *qrc_why(int v2)
{
    return v2 ? "ps3qrc: not a PS3 QRC, P3T or RAF resource file (\"QRCF\", \"P3TF\" or \"RAFO\" 0x110: a tree of nodes over the data)"
              : "ps3qrc: not a PS3 QRC resource file (\"QRCF\" 0x110: a tree of file nodes over the data)";
}
static int qrc_list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    qrc q;
    if (!qrc_open(c, &q, v2)) { sr_seterr(err, errlen, "%s", qrc_why(v2)); return VG_ERR; }
    return ents_list(&q, "ps3qrc", fn, user, err, errlen);
}
static int qrc_decode_v(const vg_reader *c, int v2, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    qrc q;
    if (!qrc_open(c, &q, v2)) { sr_seterr(err, errlen, "%s", qrc_why(v2)); return VG_ERR; }
    return ents_decode(c, &q, &SP_QRC, "ps3qrc", content, record, err, errlen);
}

static int qrc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return qrc_list_v(c, 0, fn, user, err, errlen); }
static int qrc2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return qrc_list_v(c, 1, fn, user, err, errlen); }
static int qrc_decode(const vg_reader *c, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return qrc_decode_v(c, 0, ct, rc, err, errlen); }
static int qrc2_decode(const vg_reader *c, vg_writer *ct, vg_writer *rc, char *err, size_t errlen) { return qrc_decode_v(c, 1, ct, rc, err, errlen); }

/* ---- PS3RCO (arc-small3-d) --------------------------------------------------------------------------------------- */

#define RCO_NONE 0xFFFFFFFFu
#define RCO_HEAD 0xA4u
#define RCO_TREE_MAX (16u << 20)
#define RCO_TEXT_BLOCKS 4096u

static const char *const RCO_LANG[] = { "ja", "en", "fr", "es", "de", "it", "nl", "pt", "ru", "ko", "zh-t", "zh-s", "fi", "sv",
                                        "da", "no", "pl", "pt-br", "en-gb", "tr" };
static const char *const RCO_IMGEXT[] = { "png", "jpg", "tif", "gif", "bmp", "gim" };

static int rco_add(qrc *q, size_t *cap, uint64_t at, uint64_t n, uint64_t dn, int z)
{
    if (q->ne == *cap) {
        if (*cap >= VG_MAX_MEMBERS) return 0;
        qent *r = realloc(q->e, (*cap = *cap ? *cap * 2 : 64) * sizeof *r);
        if (!r) return 0;
        q->e = r;
    }
    q->e[q->ne++] = (qent){ at, n, dn, z, (uint32_t)q->names_n, 0, 0 };
    return 1;
}
static int rco_named(qrc *q, size_t *ncap, const char *a, const void *b, size_t bn, const char *c)
{
    if (!qrc_addname(q, ncap, a, strlen(a)) || !qrc_addname(q, ncap, b, bn) || !qrc_addname(q, ncap, c, strlen(c))) return 0;
    q->e[q->ne - 1].name_n = (uint32_t)(q->names_n - q->e[q->ne - 1].name);
    return 1;
}

static int rco_open(const vg_reader *c, qrc *q)
{
    memset(q, 0, sizeof *q);
    unsigned char h[RCO_HEAD + 12];
    uint32_t H[41];
    if (c->size < RCO_HEAD || c->read(c->ctx, 0, h, RCO_HEAD) != VG_OK || memcmp(h, "FRP\0", 4) != 0) return 0;
    for (int i = 0; i < 41; ++i) H[i] = be32(h + 4 * i);
    const uint32_t comp = H[3];
    if ((comp != 0 && comp != 0x10) || H[5] != RCO_NONE || H[8] != RCO_NONE) return 0;   /* (zlib or none; no VSMX, no models) */
    size_t cap = 0, ncap = 0;
    unsigned char *V = NULL;
    uint64_t vn;
    int ok = 0;
    if (comp) {
        if (c->size < RCO_HEAD + 12 || c->read(c->ctx, RCO_HEAD, h + RCO_HEAD, 12) != VG_OK) return 0;
        const uint64_t pl = be32(h + RCO_HEAD), ul = be32(h + RCO_HEAD + 4);
        if (pl < 2 || pl > c->size - RCO_HEAD - 12 || pl > SR_MAX_SEG || ul > RCO_TREE_MAX || ul == 0) return 0;
        V = malloc((size_t)(RCO_HEAD + ul));
        unsigned char *src = malloc((size_t)pl);
        if (V && src && sr_rd(c, RCO_HEAD + 12, src, (size_t)pl) == VG_OK && zlib_head_ok(src)) {
            z_stream z;
            memset(&z, 0, sizeof z);
            if (inflateInit(&z) == Z_OK) {
                z.next_in = src; z.avail_in = (uInt)pl;
                z.next_out = V + RCO_HEAD; z.avail_out = (uInt)ul;
                ok = inflate(&z, Z_FINISH) == Z_STREAM_END && z.avail_in == 0 && z.avail_out == 0;
                inflateEnd(&z);
            }
        }
        free(src);
        if (!ok) { free(V); return 0; }
        memcpy(V, h, RCO_HEAD);
        vn = RCO_HEAD + ul;
        ok = rco_add(q, &cap, RCO_HEAD + 12, pl, ul, 1) && rco_named(q, &ncap, "tree.bin", "", 0, "");
    } else {
        if (c->size > RCO_TREE_MAX) return 0;
        vn = c->size;
        V = malloc((size_t)vn);
        ok = V && sr_rd(c, 0, V, (size_t)vn) == VG_OK;
    }
#define RV(o) ((o) + 4 <= vn ? be32(V + (o)) : (ok = 0, 0u))
    const uint64_t lab = H[16], labn = H[17];
    if (ok && lab != RCO_NONE && (lab > vn || labn > vn - lab)) ok = 0;
    /* images (type 4) and sounds (type 6): each child of the table */
    for (int k = 0; ok && k < 2; ++k) {
        const uint32_t tab = k == 0 ? H[9] : H[7], base = k == 0 ? H[32] : H[34], blen = k == 0 ? H[33] : H[35];
        if (tab == RCO_NONE) continue;
        if ((uint64_t)tab + 0x28 > vn || V[tab] != (k == 0 ? 4 : 6)) { ok = 0; break; }
        const uint32_t ns = RV(tab + 16);
        if (ns && (base == RCO_NONE || base > c->size || blen > c->size - base)) { ok = 0; break; }
        uint64_t e = (uint64_t)tab + 0x28;
        for (uint32_t i = 0; ok && i < ns; ++i) {
            if (e + 0x34 > vn || V[e] != (k == 0 ? 4 : 6) || V[e + 1] != 1) { ok = 0; break; }
            const uint32_t fmt = (uint32_t)V[e + 0x28] << 8 | V[e + 0x29], cm = (uint32_t)V[e + 0x2a] << 8 | V[e + 0x2b];
            const uint64_t sp = RV(e + 0x2c), off = RV(e + 0x30), lo = RV(e + 4);
            uint64_t dn = sp;
            int z = 0;
            if (k == 0 && (cm & 0xFF) == 1) { dn = RV(e + 0x38); z = 1; if (sp < 2 || dn > SR_MAX_SEG || sp > SR_MAX_SEG) ok = 0; }
            else if (k == 0 && (cm & 0xFF) != 0) ok = 0;   /* (another compression: not seen) */
            if (!ok || off > blen || sp > blen - off) { ok = 0; break; }
            /* its name: the label (in the labels), the extension its format gives */
            const unsigned char *ln = NULL;
            size_t ll = 0;
            if (lo != RCO_NONE && lab != RCO_NONE && lo < labn) {
                ln = V + lab + lo;
                while (lo + ll < labn && ln[ll]) ++ll;
                if (lo + ll >= labn) ln = NULL, ll = 0;
            }
            char idx[16], ext[16];
            snprintf(idx, sizeof idx, "%u", i);
            if (k == 0) snprintf(ext, sizeof ext, ".%s", fmt < 6 ? RCO_IMGEXT[fmt] : "bin");
            else snprintf(ext, sizeof ext, ".%s", fmt == 1 ? "vag" : "bin");
            ok = rco_add(q, &cap, (uint64_t)base + off, sp, dn, z) &&
                 rco_named(q, &ncap, k == 0 ? "images/" : "sounds/", ll ? (const void *)ln : idx, ll ? ll : strlen(idx), ext);
            const uint32_t nx = RV(e + 20);
            if (i + 1 < ns && nx == 0) ok = 0;
            e += nx;
        }
    }
    /* the strings: per language a 16-byte head (the language, 1, where the next begins, the stream's size and its decoded
     * size) and a zlib stream (a compressed tree), else one block */
    const uint64_t td = H[14], tl = H[15];
    if (ok && td != RCO_NONE && tl) {
        if (td > c->size || tl > c->size - td) ok = 0;
        else if (!comp) ok = rco_add(q, &cap, td, tl, tl, 0) && rco_named(q, &ncap, "text.bin", "", 0, "");
        else {
            uint64_t o = td;
            for (unsigned blk = 0; ok; ++blk) {
                unsigned char t[16];
                if (blk >= RCO_TEXT_BLOCKS || td + tl - o < 16 || sr_rd(c, o, t, 16) != VG_OK) { ok = 0; break; }
                const uint32_t lang = (uint32_t)t[0] << 8 | t[1], nx = be32(t + 4), pl = be32(t + 8), ul = be32(t + 12);
                if (pl < 2 || pl > td + tl - o - 16 || ul > SR_MAX_SEG || pl > SR_MAX_SEG || (nx && nx < 16 + (uint64_t)pl)) { ok = 0; break; }
                char nm[24];
                if (lang < sizeof RCO_LANG / sizeof *RCO_LANG) snprintf(nm, sizeof nm, "%s", RCO_LANG[lang]);
                else snprintf(nm, sizeof nm, "%u", lang);
                ok = rco_add(q, &cap, o + 16, pl, ul, 1) && rco_named(q, &ncap, "text/", nm, strlen(nm), ".bin");
                if (!nx) break;
                o += nx;
            }
        }
    }
#undef RV
    free(V);
    /* in the file's order, none overlapping (two entries of the very same bytes: one file, two names), all inside it */
    if (ok) ok = ents_order(q, c->size, 1);
    if (!ok) { qrc_free(q); return 0; }
    return 1;
}

#define RCO_WHY "ps3rco: not a PS3 RCO resource (\"FRP\\0\": a tree of typed entries, zlib or plain, over images, sounds and strings)"
static int rco_recognise(const vg_reader *c) { qrc q; int ok = rco_open(c, &q); qrc_free(&q); return ok; }
static int rco_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    qrc q;
    if (!rco_open(c, &q)) { sr_seterr(err, errlen, RCO_WHY); return VG_ERR; }
    return ents_list(&q, "ps3rco", fn, user, err, errlen);
}
static int rco_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    qrc q;
    if (!rco_open(c, &q)) { sr_seterr(err, errlen, RCO_WHY); return VG_ERR; }
    return ents_decode(c, &q, &SP_RCO, "ps3rco", content, record, err, errlen);
}

/* ---- the encoders (segrec's) ------------------------------------------------------------------------------------- */

/* record_kept (vgplugin.h): a K_ZLIB segment's deflate unit after the zlib header and a varint, a K_RAWD segment's after
 * a varint (layout), kept unless it is a family unit (deflate.h); SR_KEEP keeps its bytes */
static uint64_t zw_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    return sr_unit_kept(s, record, s->kind == K_ZLIB ? 2 : 0, 1);
}

#define ENC_FNS(pfx, SP)                                                                                                       \
    static uint64_t pfx##_record_kept(const vg_reader *rc) { return sr_record_kept(&SP, rc, 0, zw_kept_seg); }              \
    static uint64_t pfx##_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP, ct, rc, err, errlen); } \
    static void *pfx##_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP, ct, rc, err, errlen); } \
    static int pfx##_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); } \
    static void pfx##_encoder_close(void *e) { sr_enc_close(e); }

ENC_FNS(wrap, SP_WRAP)
ENC_FNS(sav, SP_SAV)
ENC_FNS(lod, SP_LOD)
ENC_FNS(sovl, SP_SOVL)
ENC_FNS(ziploc, SP_ZIPLOC)
ENC_FNS(rzip, SP_RZIP)
ENC_FNS(c4, SP_C4)
ENC_FNS(qrc, SP_QRC)
ENC_FNS(rco, SP_RCO)

/* ---- arc-identify (12-21) ---- */
const vg_plugin vg_plugin_zlibwrap = {
    VG_PLUGIN_ABI, "ZLIBWRAP", 1,
    "a header then one zlib or raw deflate stream to the end (Infinity Engine MOSC/BAMC, PVRZ, Bloodlines .ttz, AoM l33t, AoE II data and scenarios, …): its decoded bytes",
    wrap_recognise, wrap_list, wrap_decode, wrap_encoded_size, wrap_encoder_open, wrap_encode, wrap_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wrap_record_kept
};

const vg_plugin vg_plugin_iesav = {
    VG_PLUGIN_ABI, "IESAV", 1,
    "Infinity Engine saved game (\"SAV V1.0\": Baldur's Gate's .sav): its zlib entries by name",
    sav_recognise, sav_list, sav_decode, sav_encoded_size, sav_encoder_open, sav_encode, sav_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sav_record_kept
};

const vg_plugin vg_plugin_h3lod = {
    VG_PLUGIN_ABI, "H3LOD", 1,
    "Heroes of Might and Magic III .lod archive (\"LOD\\0\"): its files, stored or zlib",
    lod_recognise, lod_list, lod_decode, lod_encoded_size, lod_encoder_open, lod_encode, lod_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = lod_record_kept
};

/* ---- arc-small3 (12-22) ---- */
const vg_plugin vg_plugin_sovl = {
    VG_PLUGIN_ABI, "SOVL", 1,
    "a StarForce protection program with a \"SOVL\" overlay (Vivisector's viviprot.exe): the program and its zlib resources by name",
    sovl_recognise, sovl_list, sovl_decode, sovl_encoded_size, sovl_encoder_open, sovl_encode, sovl_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sovl_record_kept
};

const vg_plugin vg_plugin_ziploc = {
    VG_PLUGIN_ABI, "ZIPLOC", 1,
    "a head, then zip local entries back to back to the end with no central directory (Dwango's DW203.001: \"CP2\"): its files, stored or deflated",
    ziploc_recognise, ziploc_list, ziploc_decode, ziploc_encoded_size, ziploc_encoder_open, ziploc_encode, ziploc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ziploc_record_kept
};

const vg_plugin vg_plugin_rzip = {
    VG_PLUGIN_ABI, "RZIP", 1,
    "RetroArch's chunked zlib files (\"#RZIPv\\x01#\": its bitmap fonts, saves and states): the decoded bytes",
    rzip_recognise, rzip_list, rzip_decode, rzip_encoded_size, rzip_encoder_open, rzip_encode, rzip_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rzip_record_kept
};

/* ---- arc-small3-b (12-22) ---- */
const vg_plugin vg_plugin_c4scn = {
    VG_PLUGIN_ABI, "C4SCN", 1,
    "Caesar IV scenario and saved game (.scn, .sco: a head, then \"ZLIB\" sections to the end): each section's decoded bytes",
    c4_recognise, c4_list, c4_decode, c4_encoded_size, c4_encoder_open, c4_encode, c4_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = c4_record_kept
};

/* ---- arc-small3-c (12-22) ---- */
const vg_plugin vg_plugin_ps3qrc = {
    VG_PLUGIN_ABI, "PS3QRC", 1,
    "PS3 system software QRC resources (\"QRCF\": a tree of file nodes over the data, stored or zlib): its files by id",
    qrc_recognise, qrc_list, qrc_decode, qrc_encoded_size, qrc_encoder_open, qrc_encode, qrc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = qrc_record_kept
};

/* ---- arc-small3-d (12-22) ---- */
const vg_plugin vg_plugin_ps3qrc2 = {
    VG_PLUGIN_ABI, "PS3QRC", 2,
    "PS3 system software QRC, P3T theme and RAF scene resources (\"QRCF\", \"P3TF\", \"RAFO\": a tree of nodes over the data): every file a node points at, stored or zlib, by id",
    qrc2_recognise, qrc2_list, qrc2_decode, qrc_encoded_size, qrc_encoder_open, qrc_encode, qrc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = qrc_record_kept
};

const vg_plugin vg_plugin_ps3rco = {
    VG_PLUGIN_ABI, "PS3RCO", 1,
    "PS3 system software RCO resources (\"FRP\\0\": a tree of typed entries, zlib or plain): its images and sounds by label, its strings per language and its tree",
    rco_recognise, rco_list, rco_decode, rco_encoded_size, rco_encoder_open, rco_encode, rco_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rco_record_kept
};

/* ---- arc-small5-c (12-22): ICO's DATA.DF ------------------------------------------------------------------------- *
 *
 * ICODF: ICO's (PS2) DFDATAS/DATA.DF. Little-endian: a count N, then N entries of 40 bytes: a 32-byte name (up to its
 * NUL; the bytes after it are whatever the tool's buffer held, kept with the table), the file's offset and size; the
 * files after the table on 2,048-byte boundaries (the gaps hold padding, zeros or old bytes, kept). A file whose bytes
 * are one raw deflate stream ending exactly at its size (the 68 .DF of the European disc: COMMON.DF, MOTION1.DF, ...) is
 * decoded, each stream a unit as ZIPLOC's (K_RAWD, kept when no encoder makes it); every other file (.int audio, .jim
 * TIM2 images, .pss video, .smb, .ico, .sys) is stored. Members: the names, their decoded (or stored) bytes. Record
 * layout ICODF/1: segrec (trailer "VGICODF1"): SR_RAW for the table and the gaps, SR_STORED or K_RAWD per file in offset
 * order. Recognised: 1 to 65536 entries, names of 1 to 31 bytes, every file after the table and inside the archive, no
 * two overlapping, the archive ending at most 2,048 bytes after the last file.
 *
 * ICODF version 2 (arc-refpack, 12-28): version 1's table read the first word of any file as a count and the next 40
 * bytes as an entry, so it took World of Goo 2's .anim.bin files (a 0xDC byte, a NUL: a "name" of one byte) and Total
 * Annihilation: Kingdoms' .3do models, and kept their bytes in the record. Version 2 is recognised only when every name
 * is printable ASCII (0x20 to 0x7E: all 193 of ICO's are) and every file begins on a 2,048-byte boundary (all of ICO's
 * do; the .anim.bin and .3do files fail both). Its deflate streams are made again EXACTLY or the archive is refused
 * (deflate.h's vgu_decode_exact: the zlib family, which makes all 68 of ICO's): no stream is ever kept. Record layout
 * ICODF/2: ICODF/1's (segrec, SR_RAW, SR_STORED, K_RAWD as the zlib family's unit) with the trailer "VGICODF2", and no
 * SR_KEEP. Every exact path of version 1 (stored files, family units) is version 2's too.
 *
 * ICODF version 3 (arc-refpack-b, 12-29): ICO's 68 .DF streams are Info-ZIP's deflate at level 6 (GNU gzip -6 and
 * Info-ZIP zip -6, run as black boxes, both make STGMEMORY.DF byte for byte; zlib and 7-Zip do not): version 2's table
 * and paths, and after the zlib family deflate.h's Info-ZIP encoder (vgu_decode_exact_with, VGU_X_IZIP: unit kind 7,
 * parameters only). Record layout ICODF/3 (trailer "VGICODF3"), ICODF/2's units plus kind 7. */

#define ICODF_MAX 65536u

typedef struct icoent { uint64_t at, n, dn; int deflated; size_t name_n; unsigned char name[32]; } icoent;
typedef struct icodf { icoent *e; size_t ne; uint64_t table; } icodf;

static int icoent_cmp(const void *a, const void *b) { const icoent *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

/* probe: whether each file is a raw deflate stream to its end (its decoded size), when `inflate_too` */
static int icodf_open(const vg_reader *c, icodf *z, int inflate_too, int strict)
{
    memset(z, 0, sizeof z[0]);
    unsigned char h[4];
    if (c->size < 4 + 40 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    uint64_t n = rd32(h);
    if (n == 0 || n > ICODF_MAX || 4 + 40 * n > c->size) return 0;
    unsigned char *t = malloc((size_t)(40 * n));
    z->e = calloc((size_t)n, sizeof *z->e);
    if (!t || !z->e || c->read(c->ctx, 4, t, (size_t)(40 * n)) != VG_OK) { free(t); free(z->e); z->e = NULL; return 0; }
    z->ne = (size_t)n;
    z->table = 4 + 40 * n;
    int ok = 1;
    for (size_t i = 0; i < z->ne && ok; ++i) {
        const unsigned char *p = t + 40 * i, *nul = memchr(p, 0, 32);
        icoent *e = &z->e[i];
        e->at = rd32(p + 32);
        e->n = rd32(p + 36);
        e->name_n = nul ? (size_t)(nul - p) : 32;
        memcpy(e->name, p, e->name_n);
        if (!nul || e->name_n == 0 || e->at < z->table || e->at > c->size || e->n > c->size - e->at) ok = 0;
        if (strict) {   /* version 2: printable names, files on 2,048-byte boundaries */
            if (e->at % 2048) ok = 0;
            for (size_t k = 0; k < e->name_n && ok; ++k) if (p[k] < 0x20 || p[k] > 0x7E) ok = 0;
        }
    }
    free(t);
    if (ok) {
        qsort(z->e, z->ne, sizeof *z->e, icoent_cmp);
        for (size_t i = 1; i < z->ne && ok; ++i) if (z->e[i].at < z->e[i - 1].at + z->e[i - 1].n) ok = 0;
        if (ok && c->size - (z->e[z->ne - 1].at + z->e[z->ne - 1].n) > 2048) ok = 0;
    }
    for (size_t i = 0; i < z->ne && ok && inflate_too; ++i) {
        icoent *e = &z->e[i];
        uint64_t used, out;
        if (e->n && e->n <= SR_MAX_SEG && probe(c, e->at, 1, SR_MAX_SEG, &used, &out) && used == e->n) { e->deflated = 1; e->dn = out; }
    }
    if (!ok) { free(z->e); z->e = NULL; }
    return ok;
}

static int icodf_recognise_v(const vg_reader *c, int strict)
{
    /* (arc-recmem, 12-23) the first entry checked before icodf_open allocates for every entry the first word says (7 MB
     * for a Skies of Arcadia file that was not one): icodf_open refuses a table whose first entry fails the same way */
    unsigned char h[4 + 40];
    if (c->size < 4 + 40 || c->read(c->ctx, 0, h, 4 + 40) != VG_OK) return 0;
    const uint64_t n = rd32(h), table = 4 + 40 * n, at = rd32(h + 4 + 32), len = rd32(h + 4 + 36);
    const unsigned char *nul = memchr(h + 4, 0, 32);
    if (n == 0 || n > ICODF_MAX || table > c->size || !nul || nul == h + 4 || at < table || at > c->size || len > c->size - at) return 0;
    if (strict) {   /* (version 2: the first entry's name and offset before icodf_open allocates) */
        if (at % 2048) return 0;
        for (const unsigned char *q = h + 4; q < nul; ++q) if (*q < 0x20 || *q > 0x7E) return 0;
    }
    icodf z;
    int ok = icodf_open(c, &z, 0, strict);
    free(z.e);
    return ok;
}
static int icodf_recognise(const vg_reader *c) { return icodf_recognise_v(c, 0); }
static int icodf2_recognise(const vg_reader *c) { return icodf_recognise_v(c, 1); }

static int icodf_list_v(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen, int strict)
{
    icodf z;
    if (!icodf_open(c, &z, 1, strict)) { sr_seterr(err, errlen, "icodf: not ICO's DATA.DF (a count, 40-byte entries, the files)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = l ? VG_OK : VG_ERR;
    if (!l) sr_seterr(err, errlen, "icodf: out of memory");
    uint64_t cat = 0;
    for (size_t i = 0; i < z.ne && rc == VG_OK; ++i) {
        uint64_t size = z.e[i].deflated ? z.e[i].dn : z.e[i].n;
        rc = sr_list_add(l, z.e[i].name, z.e[i].name_n, cat, size, err, errlen);
        cat += size;
    }
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    free(z.e);
    return rc;
}

static int icodf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return icodf_list_v(c, fn, user, err, errlen, 0); }
static int icodf2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return icodf_list_v(c, fn, user, err, errlen, 1); }

static const sr_plugin SP_ICODF = { "icodf", { 'V', 'G', 'I', 'C', 'O', 'D', 'F', '1' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_ICODF2 = { "icodf", { 'V', 'G', 'I', 'C', 'O', 'D', 'F', '2' }, 2, gen, g_new, g_free, g_check };
static const sr_plugin SP_ICODF3 = { "icodf", { 'V', 'G', 'I', 'C', 'O', 'D', 'F', '3' }, 2, gen, g_new, g_free, g_check };

static int icodf_decode_v(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen, int ver)
{
    icodf z;
    if (!icodf_open(c, &z, 1, ver >= 2)) { sr_seterr(err, errlen, "icodf: not ICO's DATA.DF (a count, 40-byte entries, the files)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nst = 0;
    dstats x = { vgz_search_new(), 0, 0, 0, 0 };
    x.exact = ver >= 2;
    x.more = ver >= 3 ? VGU_X_IZIP : 0;
    sr_build *b = sr_build_new(ver >= 3 ? &SP_ICODF3 : ver >= 2 ? &SP_ICODF2 : &SP_ICODF, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "icodf: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < z.ne; ++i) {
        const icoent *e = &z.e[i];
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->deflated) {
            if (e->n && sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nst;
        } else if (put_stream(b, &x, c, e->at, e->n, 0, e->dn, err, errlen) != VG_OK) goto done;
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "icodf: %zu files, %llu stored, %llu deflated made again, %llu kept", z.ne, (unsigned long long)nst,
                  (unsigned long long)x.made, (unsigned long long)x.kept);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    free(z.e);
    return rc;
}

static int icodf_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return icodf_decode_v(c, content, record, err, errlen, 1); }
static int icodf2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return icodf_decode_v(c, content, record, err, errlen, 2); }
static int icodf3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return icodf_decode_v(c, content, record, err, errlen, 3); }

static uint64_t icodf_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP_ICODF, content, record, err, errlen); }
static uint64_t icodf_record_kept(const vg_reader *record) { return sr_record_kept(&SP_ICODF, record, 0, zw_kept_seg); }
static void *icodf_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP_ICODF, content, record, err, errlen); }
static int icodf_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void icodf_encoder_close(void *e) { sr_enc_close(e); }

static uint64_t icodf2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP_ICODF2, content, record, err, errlen); }
static uint64_t icodf2_record_kept(const vg_reader *record) { return sr_record_kept(&SP_ICODF2, record, 0, zw_kept_seg); }
static void *icodf2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP_ICODF2, content, record, err, errlen); }

static uint64_t icodf3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP_ICODF3, content, record, err, errlen); }
static uint64_t icodf3_record_kept(const vg_reader *record) { return sr_record_kept(&SP_ICODF3, record, 0, zw_kept_seg); }
static void *icodf3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP_ICODF3, content, record, err, errlen); }

const vg_plugin vg_plugin_icodf3 = {
    VG_PLUGIN_ABI, "ICODF", 3,
    "ICO (PS2) DATA.DF archive: ICODF 2's table; its .DF raw deflate streams made again exactly by the zlib family or Info-ZIP's deflate (gzip -6's, which made ICO's), else refused; record ICODF/3",
    icodf2_recognise, icodf2_list, icodf3_decode, icodf3_encoded_size, icodf3_encoder_open, icodf_encode, icodf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = icodf3_record_kept
};

const vg_plugin vg_plugin_icodf2 = {
    VG_PLUGIN_ABI, "ICODF", 2,
    "ICO (PS2) DATA.DF archive: a count, 40-byte entries of printable names and files on 2,048-byte boundaries; its .DF raw deflate streams made again exactly by the zlib family (else refused), the rest stored; record ICODF/2",
    icodf2_recognise, icodf2_list, icodf2_decode, icodf2_encoded_size, icodf2_encoder_open, icodf_encode, icodf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = icodf2_record_kept
};

const vg_plugin vg_plugin_icodf = {
    VG_PLUGIN_ABI, "ICODF", 1,
    "ICO (PS2) DATA.DF archive: a count, 40-byte named entries; its .DF files raw deflate streams (decoded), the rest stored; record ICODF/1",
    icodf_recognise, icodf_list, icodf_decode, icodf_encoded_size, icodf_encoder_open, icodf_encode, icodf_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = icodf_record_kept
};

/* ---- ZIPLOC version 2 (arc-pkzip, 12-29) ---------------------------------------------------------------------------
 *
 * ZIPLOC 2: ZIPLOC 1's walk and listing (a head, then zip local entries to exactly the end), EXACT ONLY (no fallback):
 * each deflated entry is made again by Dwango's CP2 deflate (dcp2.h: the maker of DW203.001's seven streams, from their
 * decoded bytes and its parameters), else by the zlib family (ZIPLOC 1's exact path: a raw deflate unit, kind K_RAWD, of
 * the family's setting), else the container is refused. Layout ZIPLOC/2: segrec (trailer "VGZIPLO2"): SR_RAW for the
 * heads and local headers, SR_STORED for stored entries, K_RAWD (ZIPLOC/1's raw deflate segment: a varint of the
 * stream's bytes, then a family unit) or K_CP2 (the stream's decoded bytes in the content; its record bytes: varints
 * DCP2_VERSION and the eight parameters of dcp2.h). Parameters only: record_kept 0 for every record it writes, and the
 * encoder refuses a record holding a kept segment. Only version 2 closes ZIPLOC/2 records (version 1 reads only
 * "VGZIPLO1"). A stream is made whole from its start (no restart point inside a CP2 stream).
 */

enum { K_CP2 = SR_CODED + 2 };

static int gen_zl2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                   unsigned char *out, char *err, size_t errlen)
{
    if (s->kind != K_CP2) return gen(state, src, i, s, content, rec, out, err, errlen);
    dcp2_params P;
    size_t q = 0;
    if (dcp2_get(rec, (size_t)s->r_n, &q, &P) || q != s->r_n) { sr_seterr(err, errlen, "ziploc: a CP2 stream's parameters do not read"); return VG_ERR; }
    unsigned char *o = NULL;
    size_t on = 0;
    if (dcp2_encode(content, (size_t)s->c_n, &P, &o, &on)) { sr_seterr(err, errlen, "ziploc: out of memory"); return VG_ERR; }
    int rc = VG_OK;
    if (on != s->n) { sr_seterr(err, errlen, "ziploc: a CP2 stream is %zu bytes, its segment %llu", on, (unsigned long long)s->n); rc = VG_ERR; }
    else memcpy(out, o, on);
    free(o);
    return rc;
}

static int g_check_zl2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_CP2) {
        if (s->arg || s->r_n < 9 || s->r_n > 64 || s->n < 2) { sr_seterr(err, errlen, "ziploc: a CP2 segment's sizes do not fit its kind"); return VG_ERR; }
        return VG_OK;
    }
    if (s->kind != K_RAWD) { sr_seterr(err, errlen, "ziploc: a ZIPLOC/2 record holds a segment of another kind"); return VG_ERR; }
    return g_check(s, err, errlen);
}

static const sr_plugin SP_ZIPLOC2 = { "ziploc2", { 'V', 'G', 'Z', 'I', 'P', 'L', 'O', '2' }, 3, gen_zl2, g_new, g_free, g_check_zl2 };

/* inflates the raw deflate stream src[0, n) to exactly dn bytes using all n: the bytes (malloc'd), or NULL */
static unsigned char *zl2_inflate(const unsigned char *src, uint64_t n, uint64_t dn)
{
    unsigned char *o = malloc(dn ? (size_t)dn : 1);
    if (!o) return NULL;
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, -15) != Z_OK) { free(o); return NULL; }
    z.next_in = (unsigned char *)src;
    z.avail_in = (uInt)n;
    z.next_out = o;
    z.avail_out = (uInt)dn;
    unsigned char spare;
    int r = inflate(&z, Z_FINISH);
    if (r == Z_BUF_ERROR && z.avail_out == 0) { z.next_out = &spare; z.avail_out = 1; r = inflate(&z, Z_FINISH); }
    const int ok = r == Z_STREAM_END && z.total_out == dn && z.avail_in == 0;
    inflateEnd(&z);
    if (!ok) { free(o); return NULL; }
    return o;
}

/* a deflated entry as a K_CP2 segment when CP2's deflate makes it again: 1 put, 0 not CP2's, -1 refused (err set) */
static int put_cp2(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, uint64_t dn, char *err, size_t errlen)
{
    if (n > SR_MAX_SEG || dn > SR_MAX_SEG) return 0;
    unsigned char *src = malloc(n ? (size_t)n : 1), *dec = NULL, *made = NULL;
    size_t made_n = 0;
    int rc = -1;
    if (!src) { sr_seterr(err, errlen, "ziploc: out of memory"); return -1; }
    if (sr_rd(c, at, src, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "ziploc: the stream at %llu does not read", (unsigned long long)at); goto done; }
    dec = zl2_inflate(src, n, dn);
    if (!dec) { rc = 0; goto done; }
    dcp2_params P;
    dcp2_default(&P);
    if (dcp2_encode(dec, (size_t)dn, &P, &made, &made_n)) { sr_seterr(err, errlen, "ziploc: out of memory"); goto done; }
    if (made_n != n || memcmp(made, src, (size_t)n) != 0) { rc = 0; goto done; }
    unsigned char rec[64];
    const size_t rn = dcp2_put(&P, rec);
    int ok = sr_check(b, sr_build_count(b), K_CP2, 0, src, n, dec, dn, rec, rn, err, errlen);
    if (ok < 0) goto done;
    if (!ok) { rc = 0; goto done; }
    rc = sr_put(b, K_CP2, 0, n, dec, dn, rec, rn, err, errlen) == VG_OK ? 1 : -1;
done:
    free(src);
    free(dec);
    free(made);
    return rc;
}

static int ziploc2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    ziploc z;
    if (!ziploc_open(c, &z)) { sr_seterr(err, errlen, "ziploc: not a head and zip local entries to the end (no central directory)"); return VG_ERR; }
    int rc = VG_ERR;
    uint64_t nst = 0, ncp2 = 0;
    dstats x = { vgz_search_new(), 0, 0, 1, 0 };
    sr_build *b = sr_build_new(&SP_ZIPLOC2, content, record, NULL, 0, err, errlen);
    if (!b || !x.zs) { if (b) sr_seterr(err, errlen, "ziploc: out of memory"); goto done; }
    uint64_t pos = 0;
    for (size_t i = 0; i < z.ne; ++i) {
        const zlent *e = &z.e[i];
        if (e->dir) continue;
        if (sr_raw(b, c, pos, e->at - pos, err, errlen) != VG_OK) goto done;
        if (!e->deflated) {
            if (sr_stored(b, c, e->at, e->n, err, errlen) != VG_OK) goto done;
            ++nst;
        } else {
            const int k = put_cp2(b, c, e->at, e->n, e->dn, err, errlen);
            if (k < 0) goto done;
            if (k) ++ncp2;
            else if (put_stream(b, &x, c, e->at, e->n, 0, e->dn, err, errlen) != VG_OK) goto done;
        }
        pos = e->at + e->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "ziploc: a %llu-byte head, %zu entries, %llu stored, %llu made again by CP2's deflate, %llu by the zlib family",
                  (unsigned long long)z.head, z.ne, (unsigned long long)nst, (unsigned long long)ncp2, (unsigned long long)x.made);
done:
    sr_build_free(b);
    if (x.zs) vgz_search_free(x.zs);
    ziploc_free(&z);
    return rc;
}

static uint64_t ziploc2_record_kept(const vg_reader *rc) { return sr_record_kept(&SP_ZIPLOC2, rc, 1u << (K_CP2 - SR_CODED), zw_kept_seg); }
static uint64_t ziploc2_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_ZIPLOC2, ct, rc, err, errlen); }
static void *ziploc2_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP_ZIPLOC2, ct, rc, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "ziploc: a ZIPLOC/2 record keeps no bytes (it holds a kept segment)"); return NULL; }
    return e;
}

const vg_plugin vg_plugin_ziploc2 = {
    VG_PLUGIN_ABI, "ZIPLOC", 2,
    "a head, then zip local entries back to back to the end with no central directory (Dwango's DW203.001: \"CP2\"): its files, stored or deflated, the deflated made again exactly by CP2's deflate or the zlib family, else refused; record ZIPLOC/2",
    ziploc_recognise, ziploc_list, ziploc2_decode, ziploc2_encoded_size, ziploc2_encoder_open, ziploc_encode, ziploc_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = ziploc2_record_kept
};

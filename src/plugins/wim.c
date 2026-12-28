/* wim.c - the WIM format plugin, version 1 (vgplugin.h): Windows Imaging files (.wim, .swm, .esd's container; install
 * images, shared-mime-info's test.wim in TimeSplitters' system sources), one part. It reads no side inputs.
 *
 * THE FORMAT (little-endian; Microsoft's WIM format document, wimlib). A 208-byte header ("MSWIM\0\0\0", its size, the
 * version, flags (0x2 compressed resources, 0x20000 XPRESS, 0x40000 LZX, 0x200000 LZMS), the chunk size, a GUID, the part
 * number and count, the image count, then RESOURCE HEADERS for the lookup table, the XML data, the boot metadata and
 * (after the boot index) the integrity table). A resource header is 7 bytes of stored size, a flag byte (1 free, 2
 * metadata, 4 compressed, 8 spanned), the resource's place and its original size (64-bit). The LOOKUP TABLE holds a
 * 50-byte entry per stream: its resource header, part number, reference count and SHA-1. A compressed resource is a
 * table of where each chunk after the first begins (4 bytes each, 8 past 4 GiB), then the chunks, each the chunk size
 * decoded (the last what is left) and stored as it is when compression did not shrink it. Each image's METADATA
 * resource (lookup entries flagged metadata, in order) is its security data (its length, aligned to 8), then the
 * DENTRIES: the root, and per folder a run of children (a dentry: its length, attributes, security ID, the offset of its
 * children's run, times, the SHA-1 of its data, reparse data, the number of extra streams, its short and long name's
 * lengths, its UTF-16 name; a run ends with a dentry of length 0).
 *
 * Over the shared engine (vgseg.h): every file whose data is an UNCOMPRESSED resource is a STORED piece and a member by
 * its path (with more than one image, under "<image number>/"); a file of no data (SHA-1 zero) a member of no bytes;
 * folders are listed by the members under them. Compressed resources (XPRESS, LZX, LZMS chunks) are not made by this
 * version: a file whose data is one is left in the gaps and listed nowhere (named in the report); the metadata, read
 * here to list (XPRESS chunks decoded by our own decoder, from MS-XCA's "Plain LZ77 + Huffman"; LZX and LZMS metadata
 * refuse the file), stays in the gaps as it is, as does everything else (header, lookup table, XML, integrity data).
 *
 * RECORD LAYOUT WIM/1: vgseg.h's record (magic "VGWIM001").
 *
 * Bounds: a metadata resource decoded at most WIM_META_MAX bytes; folders at most 256 deep. Recognised: "MSWIM\0\0\0",
 * a header of 208 bytes or more.
 */
#include "vgsegplug.h"

#define WHO "wim"
#define WIM_META_MAX (256u << 20)
#define DEPTH 256
static const char MAGIC[8] = { 'V', 'G', 'W', 'I', 'M', '0', '0', '1' };

static uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint64_t le56(const unsigned char *p) { uint64_t v = 0; for (int i = 6; i >= 0; --i) v = v << 8 | p[i]; return v; }

typedef struct res { uint64_t size, off, orig; unsigned flags; } res;
static void res_of(const unsigned char *p, res *r) { r->size = le56(p); r->flags = p[7]; r->off = le64(p + 8); r->orig = le64(p + 16); }

/* ---- XPRESS (Huffman) ---------------------------------------------------------------------------------------------- */

/* One chunk src[0, n) decoded to exactly dn bytes (at most 64 KiB: one table): 0, or -1. */
static int xpress_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn)
{
    if (n < 256 + 4 || dn > 65536) return -1;
    unsigned char len[512];
    for (int i = 0; i < 256; ++i) { len[2 * i] = src[i] & 15; len[2 * i + 1] = src[i] >> 4; }
    /* canonical codes: a table of 2^15 entries (symbol, length) */
    static const unsigned TB = 15;
    uint16_t *tab = malloc(sizeof *tab << TB);
    if (!tab) return -1;
    unsigned cnt[16] = { 0 };
    for (int i = 0; i < 512; ++i) cnt[len[i]]++;
    cnt[0] = 0;
    uint32_t code = 0, next[16];
    for (unsigned l = 1; l <= 15; ++l) { code = (code + cnt[l - 1]) << 1; next[l] = code; }
    /* (a code that overflows its length: an invalid table) */
    uint32_t left = 1;
    for (unsigned l = 1; l <= 15; ++l) { left <<= 1; if (cnt[l] > left) { free(tab); return -1; } left -= cnt[l]; }
    memset(tab, 0xFF, sizeof *tab << TB);
    for (int s = 0; s < 512; ++s) {
        const unsigned l = len[s];
        if (!l) continue;
        const uint32_t c = next[l]++;
        const uint32_t base = c << (TB - l), span = 1u << (TB - l);
        for (uint32_t k = 0; k < span; ++k) tab[base + k] = (uint16_t)(s << 4 | l);
    }
    size_t pos = 256;
    uint32_t bits = (uint32_t)le16(src + pos) << 16 | le16(src + pos + 2);
    int extra = 16;
    pos += 4;
    size_t o = 0;
    int rc = -1;
    int past = 0;   /* words read past the input's end (zeros, as the decoder's look-ahead sees them): at most 2 */
#define CONSUME(k) do { bits <<= (k); extra -= (int)(k); if (extra < 0) { if (pos + 2 > n) { if (++past > 2) goto out; } else { bits |= (uint32_t)le16(src + pos) << (-extra); pos += 2; } extra += 16; } } while (0)
    while (o < dn) {
        const uint16_t e = tab[bits >> (32 - TB)];
        if (e == 0xFFFF) goto out;
        const unsigned sym = e >> 4, l = e & 15;
        CONSUME(l);
        if (sym < 256) { dst[o++] = (unsigned char)sym; continue; }
        unsigned ml = (sym - 256) & 15, ob = (sym - 256) >> 4;
        size_t mlen = ml;
        if (ml == 15) {
            if (pos >= n) goto out;
            mlen = src[pos++];
            if (mlen == 255) {
                if (pos + 2 > n) goto out;
                mlen = le16(src + pos);
                pos += 2;
                if (mlen < 15) goto out;
                mlen -= 15;
            }
            mlen += 15;
        }
        mlen += 3;
        uint32_t off = 1u << ob;
        if (ob) { off |= bits >> (32 - ob); CONSUME(ob); }
        if (off > o || mlen > dn - o) goto out;
        for (size_t k = 0; k < mlen; ++k, ++o) dst[o] = dst[o - off];
    }
    rc = 0;
out:
#undef CONSUME
    free(tab);
    return rc;
}

/* ---- resources ----------------------------------------------------------------------------------------------------- */

typedef struct wim { uint32_t chunk, flags, images; res lookup, xml; unsigned char *lt; size_t nlt; } wim;

static int wim_head(const vg_reader *c, wim *W, char *err, size_t errlen)
{
    memset(W, 0, sizeof *W);
    unsigned char h[208];
    if (c->size < 208 || rd(c, 0, h, 208) != VG_OK || memcmp(h, "MSWIM\0\0\0", 8) != 0 || le32(h + 8) < 208) { seterr(err, errlen, WHO ": not a WIM file"); return VG_ERR; }
    W->flags = le32(h + 16);
    W->chunk = le32(h + 20);
    if (le16(h + 42) != 1) { seterr(err, errlen, WHO ": a split WIM (part %u of %u) is not read by this version", le16(h + 40), le16(h + 42)); return VG_ERR; }
    W->images = le32(h + 44);
    res_of(h + 48, &W->lookup);
    res_of(h + 72, &W->xml);
    if (W->lookup.flags & 4) { seterr(err, errlen, WHO ": a compressed lookup table is not read by this version"); return VG_ERR; }
    if (W->lookup.off > c->size || W->lookup.size > c->size - W->lookup.off || W->lookup.size % 50 || W->lookup.size > (uint64_t)VG_MAX_MEMBERS * 50) {
        seterr(err, errlen, WHO ": the lookup table lies outside the file");
        return VG_ERR;
    }
    W->nlt = (size_t)(W->lookup.size / 50);
    W->lt = malloc(W->lookup.size ? (size_t)W->lookup.size : 1);
    if (!W->lt || rd(c, W->lookup.off, W->lt, (size_t)W->lookup.size) != VG_OK) { free(W->lt); W->lt = NULL; seterr(err, errlen, WHO ": the lookup table does not read"); return VG_ERR; }
    return VG_OK;
}

/* a resource decoded whole (metadata) into a malloc'd buffer */
static unsigned char *res_read(const vg_reader *c, const wim *W, const res *r, char *err, size_t errlen)
{
    if (r->off > c->size || r->size > c->size - r->off || r->orig > WIM_META_MAX) { seterr(err, errlen, WHO ": a metadata resource lies outside the file or is too large"); return NULL; }
    unsigned char *out = malloc(r->orig ? (size_t)r->orig : 1), *in = malloc(r->size ? (size_t)r->size : 1);
    if (!out || !in) { free(out); free(in); seterr(err, errlen, WHO ": out of memory"); return NULL; }
    if (rd(c, r->off, in, (size_t)r->size) != VG_OK) goto bad;
    if (!(r->flags & 4)) {
        if (r->size != r->orig) goto bad;
        memcpy(out, in, (size_t)r->orig);
        free(in);
        return out;
    }
    if (!(W->flags & 0x20000) || (W->flags & (0x40000 | 0x200000))) { seterr(err, errlen, WHO ": metadata compressed with LZX or LZMS is not read by this version"); goto fail; }
    const uint64_t cs = W->chunk ? W->chunk : 32768;
    if (cs > 65536 || cs < 4096) goto bad;
    const uint64_t nch = (r->orig + cs - 1) / cs, ew = r->orig > 0xFFFFFFFFull ? 8 : 4, tn = nch ? (nch - 1) * ew : 0;
    if (tn > r->size) goto bad;
    for (uint64_t i = 0; i < nch; ++i) {
        const uint64_t a = i ? (ew == 8 ? le64(in + (i - 1) * 8) : le32(in + (i - 1) * 4)) : 0;
        const uint64_t b = i + 1 < nch ? (ew == 8 ? le64(in + i * 8) : le32(in + i * 4)) : r->size - tn;
        const uint64_t dn = i + 1 < nch ? cs : r->orig - i * cs;
        if (a > b || b > r->size - tn) goto bad;
        if (b - a == dn) memcpy(out + i * cs, in + tn + a, (size_t)dn);
        else if (xpress_decode(in + tn + a, (size_t)(b - a), out + i * cs, (size_t)dn) != 0) goto bad;
    }
    free(in);
    return out;
bad:
    seterr(err, errlen, WHO ": a metadata resource does not decode");
fail:
    free(in); free(out);
    return NULL;
}

/* the lookup entry of a SHA-1 (NULL: none) */
static const unsigned char *lookup(const wim *W, const unsigned char *sha)
{
    for (size_t i = 0; i < W->nlt; ++i) if (!memcmp(W->lt + 50 * i + 30, sha, 20)) return W->lt + 50 * i;
    return NULL;
}

/* ---- the dentry tree ---------------------------------------------------------------------------------------------- */

typedef struct walkst { const vg_reader *c; const wim *W; vgs_parse *P; const unsigned char *m; uint64_t mn; char *path; uint64_t unlisted; } walkst;

static int walk(walkst *S, uint64_t at, size_t pl, int depth, char *err, size_t errlen)
{
    if (depth > DEPTH) { seterr(err, errlen, WHO ": folders deeper than %d", DEPTH); return VG_ERR; }
    for (uint64_t guard = 0; guard < VG_MAX_MEMBERS; ++guard) {
        if (at > S->mn || S->mn - at < 8) { seterr(err, errlen, WHO ": a dentry lies outside its metadata"); return VG_ERR; }
        const uint64_t len = le64(S->m + at);
        if (!len) return VG_OK;   /* the run's end */
        if (len < 0x66 || len > S->mn - at) { seterr(err, errlen, WHO ": a dentry does not read"); return VG_ERR; }
        const unsigned char *d = S->m + at;
        const uint32_t attr = le32(d + 8);
        const uint64_t sub = le64(d + 16);
        const unsigned nb = le16(d + 0x64);
        if (0x66 + (uint64_t)nb > len || nb % 2) { seterr(err, errlen, WHO ": a dentry's name does not fit it"); return VG_ERR; }
        size_t q = pl;
        if (nb) {
            if (pl + 1 + (size_t)nb / 2 * 3 + 4 > VG_MAX_PATH) { seterr(err, errlen, WHO ": a path over %u bytes", VG_MAX_PATH); return VG_ERR; }
            if (pl) S->path[q++] = '/';
            q += vgs_utf16_to_utf8(d + 0x66, nb / 2, 0, S->path + q);
        }
        if (attr & 0x10) {   /* a folder */
            if (sub && walk(S, sub, q, depth + 1, err, errlen) != VG_OK) return VG_ERR;
        } else if (!(attr & 0x400) && nb) {   /* a file (reparse points: no member) */
            static const unsigned char zero[20] = { 0 };
            const unsigned char *sha = d + 0x40;   /* (the SHA-1 of its data) */
            if (!memcmp(sha, zero, 20)) vgs_add_file(S->P, S->path, q);
            else {
                const unsigned char *e = lookup(S->W, sha);
                res r;
                if (e) res_of(e, &r);
                if (!e || (r.flags & 4) || r.size != r.orig || r.off > S->c->size || r.size > S->c->size - r.off) ++S->unlisted;
                else {
                    vgs_add_file(S->P, S->path, q);
                    if (r.size) vgs_add_piece(S->P, r.off, r.size, r.size, VGS_STORED);
                }
            }
        }
        S->path[pl] = 0;
        at += (len + 7) & ~(uint64_t)7;
    }
    seterr(err, errlen, WHO ": a run of dentries does not end");
    return VG_ERR;
}

static int parse(const vg_reader *c, vgs_parse *P, uint64_t *unlisted, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    wim W;
    if (wim_head(c, &W, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    char *path = malloc(VG_MAX_PATH + 16);
    walkst S = { c, &W, P, NULL, 0, path, 0 };
    if (!path) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint32_t img = 0;
    for (size_t i = 0; i < W.nlt; ++i) {
        res r;
        res_of(W.lt + 50 * i, &r);
        if (!(r.flags & 2)) continue;
        ++img;
        unsigned char *m = res_read(c, &W, &r, err, errlen);
        if (!m) goto out;
        S.m = m;
        S.mn = r.orig;
        size_t pl = 0;
        if (W.images > 1) pl = (size_t)snprintf(path, 16, "%u", img);
        /* the security data's length, aligned to 8, then the root dentry */
        const uint64_t sec = S.mn >= 8 ? ((uint64_t)le32(m) + 7) & ~(uint64_t)7 : S.mn;
        int ok = sec + 0x66 <= S.mn;
        if (ok) {
            const uint64_t sub = le64(m + sec + 16);
            ok = !sub || walk(&S, sub, pl, 0, err, errlen) == VG_OK;
            if (!ok && sub) { free(m); goto out; }
        }
        free(m);
        if (!ok) { seterr(err, errlen, WHO ": an image's metadata does not read"); goto out; }
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (unlisted) *unlisted = S.unlisted;
    rc = VG_OK;
out:
    free(path);
    free(W.lt);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int wim_recognise(const vg_reader *c)
{
    unsigned char h[12];
    return c->size >= 208 && rd(c, 0, h, 12) == VG_OK && !memcmp(h, "MSWIM\0\0\0", 8) && le32(h + 8) >= 208;
}

static int wim_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int wim_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

VGS_ENCODERS(wim, MAGIC, WHO)

/* (for tests and reports) the files left unlisted (compressed data) */
int vg_wim_unlisted(const vg_reader *c, uint64_t *n, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, n, err, errlen) != VG_OK) return VG_ERR;
    vgs_parse_free(&P);
    return VG_OK;
}

const vg_plugin vg_plugin_wim = {
    VG_PLUGIN_ABI, "WIM", 1,
    "Windows Imaging file (.wim, one part): every file of uncompressed data by path (an image number first when there "
    "are several); compressed resources (XPRESS, LZX, LZMS) kept as they are, their files unlisted",
    wim_recognise, wim_list, wim_decode, wim_encoded_size, wim_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = wim_record_kept
};

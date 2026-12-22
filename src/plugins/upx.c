/* upx.c - the UPX format plugin, version 1 (vgplugin.h): programs packed by UPX, the Ultimate Packer for eXecutables
 * (an executable compressor, not a protector: RoguePatcher's Indeo codecs, the RAR self-extractor stub of Need for Speed:
 * Porsche Unleashed's patch, S.T.A.L.K.E.R.'s ColorPicker.dll, ...). A coded format over segrec.h: the content is the
 * program as the packer's stub unpacks it; the record keeps the rest. It reads no side inputs.
 *
 * CLEAN-ROOM. UPX and UCL are GPL: nothing here is read, copied or adapted from their sources. The format was read from
 * the packed files themselves (their pack header, and their decompressor stubs disassembled), and every real file is
 * checked against the Adler-32 sums its own pack header keeps. The NRV codecs are nrv.h's (also clean-room).
 *
 * THE FORMAT. A packed program keeps a 32-byte PACK HEADER, "UPX!" then: the header's version, the format (9: Win32
 * PE), the method (2 NRV2B, 5 NRV2D, 8 NRV2E with a 32-bit bit buffer; 3, 6, 9 with an 8-bit one; 4, 7, 10 with 16-bit
 * words), the level, the Adler-32 of the unpacked bytes, the Adler-32 of the packed stream, their lengths (u32 each),
 * the original file's size, the filter, its parameter (cto), a count, and a checksum byte. The packed stream follows
 * the pack header directly (in a PE: at the end of the header page, or at the start of the section UPX1). NetOpSystems'
 * FEAD Optimizer stubs (Adobe Reader 6.0's self-extractor) are UPX 1.23 with the magic renamed "NOS " and the sections
 * "NOS0" and "NOS1": read alike (the Adler-32 check holds them to the format). The rest of
 * the program (its headers, the stub, the import table it rebuilds from, the resources it keeps) is around them.
 * FILTER 0x26 (and 0x24, 0x16 alike: the stub's code is the same loop): before packing, each E8 or E9 byte whose 32-bit
 * operand at i, taken as rel + i, gives an address below the code's length A, in a scan of the first S bytes (after a
 * converted operand the scan goes on at its fifth byte), had its operand replaced by cto and the address's low 24 bits
 * big-endian. The stub undoes it.
 *
 * CONTENT: the unpacked bytes, with filter 0x26 undone (when its scan reproduces every conversion: S and A are found
 * from the stream; otherwise the bytes as the stub decompresses them, filter left in). MEMBER: "unpacked.bin".
 *
 * RECORD LAYOUT UPX/1 (segrec.h, trailer magic "VGUPX001", no head): SR_RAW (the bytes up to the packed stream), K_NRV
 * (3: the packed stream; arg = the method; record = a flags byte (1: filter 0x26 undone), then S, A (u32 each) and cto
 * when it was, the ops' count (u32) and the ops (nrv.h) as a zlib stream), or SR_KEEP; SR_RAW (the rest).
 *
 * METHOD 14 (LZMA, UPX 3.x's --lzma): two bytes ((lc + lp) << 3 | pb, lp << 4 | lc), then a raw LZMA stream that ends at
 * the unpacked size (no end mark). Decoded (the content as above), its stream KEPT (SR_KEEP): its encoder is close to the
 * LZMA SDK 4.x's at 64 fast bytes but differs from the first few KiB on (a pricing to find).
 *
 * Recognised: "UPX!" in the first 64 KiB of a PE with a known method and a packed stream whose Adler-32 is the header's.
 * Refused: other formats this version does not read; a stream past SR_MAX_SEG bytes or that unpacks to more.
 */
#include "lzmadec.h"
#include "nrv.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define WHO "upx"
#define K_NRV SR_CODED
#define SCAN (64u << 10)

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wle32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* a method's NRV kind and word size: VG_OK or VG_ERR */
static int method_of(unsigned m, int *kind, int *word)
{
    if (m < 2 || m > 10) return VG_ERR;
    static const int K[3] = { NRV_2B, NRV_2D, NRV_2E }, W[3] = { 32, 8, 16 };
    *kind = K[(m - 2) / 3];
    *word = W[(m - 2) % 3];
    return VG_OK;
}

typedef struct upx { uint64_t h; unsigned method; uint32_t ulen, clen, uad, cad; unsigned filter, cto; } upx;

/* the pack header: VG_OK with U filled */
static int find_upx(const vg_reader *c, upx *U)
{
    unsigned char h[2];
    if (c->size < 512 || sr_rd(c, 0, h, 2) != VG_OK || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    size_t n = c->size < SCAN ? (size_t)c->size : SCAN;
    unsigned char *b = malloc(n);
    if (!b || sr_rd(c, 0, b, n) != VG_OK) { free(b); return VG_ERR; }
    int rc = VG_ERR;
    for (size_t i = 0; i + 32 <= n && rc != VG_OK; ++i) {
        if (memcmp(b + i, "UPX!", 4) != 0 && memcmp(b + i, "NOS ", 4) != 0) continue;   /* (NetOpSystems renamed it) */
        const unsigned char *p = b + i;
        int kind, word;
        if (p[4] < 10 || (method_of(p[6], &kind, &word) != VG_OK && p[6] != 14)) continue;
        uint32_t clen = le32(p + 20), ulen = le32(p + 16);
        if (clen == 0 || clen > SR_MAX_SEG || ulen == 0 || ulen > SR_MAX_SEG || i + 32 + (uint64_t)clen > c->size) continue;
        /* the packed stream's Adler-32 */
        uLong a = adler32(0L, Z_NULL, 0);
        unsigned char buf[65536];
        int ok = 1;
        for (uint64_t at = i + 32, left = clen; left && ok;) {
            size_t k = left < sizeof buf ? (size_t)left : sizeof buf;
            if (sr_rd(c, at, buf, k) != VG_OK) ok = 0;
            else a = adler32(a, buf, (uInt)k);
            at += k; left -= k;
        }
        if (!ok || (uint32_t)a != le32(p + 12)) continue;
        U->h = i; U->method = p[6]; U->uad = le32(p + 8); U->cad = le32(p + 12); U->ulen = ulen; U->clen = clen;
        U->filter = p[28]; U->cto = p[29];
        rc = VG_OK;
    }
    free(b);
    return rc;
}

/* ---- filter 0x26 ----------------------------------------------------------------------------------------------- */

/* the conversions the stub undoes in f[0, n): their operand offsets into pos (room n / 5 + 1), undone into u (a copy) */
static size_t unfilter26(const unsigned char *f, size_t n, unsigned cto, unsigned char *u, uint32_t *pos)
{
    memcpy(u, f, n);
    size_t k = 0, i = 0;
    while (i + 5 <= n) {
        unsigned ch = u[i++];
        while (((ch - 0xE8) & 0xFF) <= 1 && i + 5 <= n && u[i] == cto) {
            uint32_t v = (uint32_t)u[i + 1] << 16 | (uint32_t)u[i + 2] << 8 | u[i + 3];
            ch = u[i + 4];
            wle32(u + i, v - (uint32_t)i);
            pos[k++] = (uint32_t)i;
            i += 5;
        }
    }
    return k;
}

/* the conversions the packer makes in u[0, n) with scan length S and address bound A (their operand offsets into pos,
 * at most max of them; more: SIZE_MAX); f gets the filtered bytes when not NULL */
static size_t filter26(const unsigned char *u, size_t n, uint32_t S, uint32_t A, unsigned cto, unsigned char *f, uint32_t *pos, size_t max)
{
    if (f) memcpy(f, u, n);
    size_t k = 0, i = 0, lim = S < n ? S : n;
    while (i + 4 < lim) {
        unsigned ch = u[i++];
        while (((ch - 0xE8) & 0xFF) <= 1 && i + 4 <= lim) {
            uint32_t a = le32(u + i) + (uint32_t)i;
            if (a >= A) break;
            if (k == max) return SIZE_MAX;
            if (pos) pos[k] = (uint32_t)i;
            k++;
            if (f) { f[i] = (unsigned char)cto; f[i + 1] = (unsigned char)(a >> 16); f[i + 2] = (unsigned char)(a >> 8); f[i + 3] = (unsigned char)a; }
            ch = u[i + 4];
            i += 5;
        }
    }
    return k;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int kind, word;
    if (s->kind != K_NRV || method_of(s->arg, &kind, &word) != VG_OK || s->r_n < 5) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

/* the packed stream (n bytes) from the unpacked bytes and the record's bytes */
static int make(unsigned method, const unsigned char *content, size_t cn, const unsigned char *rec, size_t rn, unsigned char *out, size_t n)
{
    int kind, word;
    if (method_of(method, &kind, &word) != VG_OK || rn < 5) return VG_ERR;
    size_t at = 1;
    const unsigned char *dec = content;
    unsigned char *tmp = NULL, *ops = NULL;
    int rc = VG_ERR;
    if (rec[0] & 1) {
        if (rn < 1 + 9 + 4) return VG_ERR;
        uint32_t S = le32(rec + 1), A = le32(rec + 5);
        unsigned cto = rec[9];
        if (A > (1u << 24) || !(tmp = malloc(cn ? cn : 1))) return VG_ERR;
        filter26(content, cn, S, A, cto, tmp, NULL, SIZE_MAX - 1);
        dec = tmp;
        at = 10;
    } else if (rec[0] != 0) return VG_ERR;
    if (rn - at < 4) goto out;
    uint32_t on = le32(rec + at);
    at += 4;
    if (on > n || !(ops = malloc(on ? on : 1))) goto out;
    uLongf got = on;
    if (on && (uncompress(ops, &got, rec + at, (uLong)(rn - at)) != Z_OK || got != on)) goto out;
    rc = nrv_rebuild(kind, word, ops, on, dec, cn, out, n) == 0 ? VG_OK : VG_ERR;
out:
    free(tmp); free(ops);
    return rc;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (make(s->arg, content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n) != VG_OK) {
        sr_seterr(err, errlen, WHO ": the packed stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'U', 'P', 'X', '0', '0', '1' }, 1, gen, NULL, NULL, g_check };

/* ---- decode and list ------------------------------------------------------------------------------------------- */

/* the packed stream decoded: *dec (unpacked, filter undone when it reproduces), its record bytes */
static int unpack(const vg_reader *c, const upx *U, unsigned char **sp, unsigned char **dec, unsigned char **rec, size_t *rn)
{
    int kind, word;
    int lz = U->method == 14;
    if (!lz) method_of(U->method, &kind, &word);
    unsigned char *s = malloc(U->clen), *d = malloc(U->ulen), *ops = malloc(U->clen), *u = NULL, *f = NULL, *z = NULL;
    uint32_t *pos = NULL, *pos2 = NULL;
    size_t dn, used, on = 0;
    int rc = VG_ERR;
    if (!s || !d || !ops || sr_rd(c, U->h + 32, s, U->clen) != VG_OK) goto out;
    if (lz) {
        /* UPX's LZMA: two bytes ((lc + lp) << 3 | pb, lp << 4 | lc), then the stream to exactly the unpacked size (the
         * whole unpacked size is its window) */
        if (U->clen < 3 || (s[0] & 7) > 4 || (s[1] & 15) > 8 || (s[1] >> 4) > 4 || (s[0] >> 3) != (s[1] & 15) + (s[1] >> 4)) goto out;
        uint8_t pr[5];
        pr[0] = (uint8_t)(((s[0] & 7) * 5 + (s[1] >> 4)) * 9 + (s[1] & 15));
        uint32_t dict = U->ulen < 4096 ? 4096 : U->ulen;
        for (int k = 0; k < 4; ++k) pr[1 + k] = (uint8_t)(dict >> (8 * k));
        int st;
        if (lzma1_decode_mem(pr, s + 2, U->clen - 2, d, U->ulen, LZ1_EXACT, &dn, &used, &st) != 0 || dn != U->ulen || used != U->clen - 2) goto out;
    } else if (nrv_decode(kind, word, s, U->clen, d, U->ulen, &dn, &used, ops, &on) != 0 || dn != U->ulen || used != U->clen) goto out;
    if ((uint32_t)adler32(adler32(0L, Z_NULL, 0), d, (uInt)dn) != U->uad) goto out;
    unsigned char head[10] = { 0 };
    size_t hn = 1;
    if (U->filter == 0x26 || U->filter == 0x24 || U->filter == 0x16) {
        size_t maxp = dn / 5 + 1;
        if (!(u = malloc(dn ? dn : 1)) || !(f = malloc(dn ? dn : 1)) || !(pos = malloc(maxp * sizeof *pos)) || !(pos2 = malloc(maxp * sizeof *pos2))) goto out;
        size_t k = unfilter26(d, dn, U->cto, u, pos);
        /* the scan and address bounds that make exactly these conversions (fewer: the last ones were not the packer's) */
        for (size_t tries = 0; k && tries < 64; ++tries, --k) {
            /* (undo only the first k) */
            memcpy(u, d, dn);
            for (size_t j = 0; j < k; ++j) { uint32_t p = pos[j]; uint32_t v = (uint32_t)u[p + 1] << 16 | (uint32_t)u[p + 2] << 8 | u[p + 3]; wle32(u + p, v - p); }
            uint32_t A = 0, S = pos[k - 1] + 5;
            for (size_t j = 0; j < k; ++j) { uint32_t a = le32(u + pos[j]) + pos[j]; if (a + 1 > A) A = a + 1; }
            if (A > (1u << 24)) continue;
            size_t k2 = filter26(u, dn, S, A, U->cto, f, pos2, k);
            if (k2 != k || memcmp(pos, pos2, k * sizeof *pos) != 0 || memcmp(f, d, dn) != 0) continue;
            head[0] = 1; wle32(head + 1, S); wle32(head + 5, A); head[9] = (unsigned char)U->cto; hn = 10;
            memcpy(d, u, dn);
            break;
        }
    }
    if (lz) {   /* (kept: no LZMA encoder here makes UPX's streams yet) */
        *rn = 0; *rec = NULL; *dec = d; d = NULL; *sp = s; s = NULL;
        rc = VG_OK;
        goto out;
    }
    uLongf zn = compressBound((uLong)on);
    if (!(z = malloc(hn + 4 + zn))) goto out;
    memcpy(z, head, hn);
    wle32(z + hn, (uint32_t)on);
    if (compress2(z + hn + 4, &zn, ops, (uLong)on, 9) != Z_OK) goto out;
    *rn = hn + 4 + zn;
    *rec = z; z = NULL;
    *dec = d; d = NULL;
    *sp = s; s = NULL;
    rc = VG_OK;
out:
    free(s); free(d); free(ops); free(u); free(f); free(z); free(pos); free(pos2);
    return rc;
}

static int upx_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    upx U;
    if (find_upx(c, &U) != VG_OK) { sr_seterr(err, errlen, WHO ": not a UPX-packed program this version reads"); return VG_ERR; }
    unsigned char *s = NULL, *d = NULL, *r = NULL;
    size_t rn = 0;
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto out;
    if (unpack(c, &U, &s, &d, &r, &rn) != VG_OK) { sr_seterr(err, errlen, WHO ": the packed stream does not unpack"); goto out; }
    if (sr_raw(b, c, 0, U.h + 32, err, errlen) != VG_OK) goto out;
    int ok = rn ? sr_check(b, sr_build_count(b), K_NRV, U.method, s, U.clen, d, U.ulen, r, rn, err, errlen) : 0;
    if (ok < 0) goto out;
    if (ok) { if (sr_put(b, K_NRV, U.method, U.clen, d, U.ulen, r, rn, err, errlen) != VG_OK) goto out; }
    else if (sr_keep(b, s, U.clen, d, U.ulen, err, errlen) != VG_OK) goto out;
    uint64_t end = U.h + 32 + U.clen;
    if (end < c->size && sr_raw(b, c, end, c->size - end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(b, c->size, err, errlen);
out:
    sr_build_free(b);
    free(s); free(d); free(r);
    return rc;
}

static int upx_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    upx U;
    if (find_upx(c, &U) != VG_OK) { sr_seterr(err, errlen, WHO ": not a UPX-packed program this version reads"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"unpacked.bin", 12, 0, U.ulen, err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

static int upx_recognise(const vg_reader *c)
{
    upx U;
    return find_upx(c, &U) == VG_OK;
}

static uint64_t upx_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *upx_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int upx_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void upx_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_upx = {
    VG_PLUGIN_ABI, "UPX", 1,
    "UPX-packed programs (NRV2B, NRV2D, NRV2E; filter 0x26 undone): the unpacked program as the stub unpacks it, the "
    "packed stream made again from its ops (clean-room codecs)",
    upx_recognise, upx_list, upx_decode, upx_encoded_size, upx_encoder_open, upx_encode, upx_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

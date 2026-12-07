/* flacxdec.c - FLAC frames decoded (flacx.h), and the CRCs every frame carries.
 *
 * Adapted from libFLAC 1.5.0 (stream_decoder.c: read_frame_header_, read_subframe_*, read_residual_partitioned_rice_,
 * undo_channel_coding; fixed.c and lpc.c: the signal restored from its residual; crc.c): one whole frame in memory,
 * every value checked against the format, the signal rebuilt in 64-bit arithmetic (exact for every valid frame, so the
 * samples are the ones libFLAC gives).
 *
 * libFLAC: Copyright (C) 2000-2009 Josh Coalson, Copyright (C) 2011-2025 Xiph.Org Foundation
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
 * following conditions are met:
 *
 * - Redistributions of source code must retain the above copyright notice, this list of conditions and the following
 *   disclaimer.
 *
 * - Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided with the distribution.
 *
 * - Neither the name of the Xiph.org Foundation nor the names of its contributors may be used to endorse or promote
 *   products derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include "flacx.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t kCrc8[256] = {
    0x00, 0x07, 0x0E, 0x09, 0x1C, 0x1B, 0x12, 0x15, 0x38, 0x3F, 0x36, 0x31, 0x24, 0x23, 0x2A, 0x2D,
    0x70, 0x77, 0x7E, 0x79, 0x6C, 0x6B, 0x62, 0x65, 0x48, 0x4F, 0x46, 0x41, 0x54, 0x53, 0x5A, 0x5D,
    0xE0, 0xE7, 0xEE, 0xE9, 0xFC, 0xFB, 0xF2, 0xF5, 0xD8, 0xDF, 0xD6, 0xD1, 0xC4, 0xC3, 0xCA, 0xCD,
    0x90, 0x97, 0x9E, 0x99, 0x8C, 0x8B, 0x82, 0x85, 0xA8, 0xAF, 0xA6, 0xA1, 0xB4, 0xB3, 0xBA, 0xBD,
    0xC7, 0xC0, 0xC9, 0xCE, 0xDB, 0xDC, 0xD5, 0xD2, 0xFF, 0xF8, 0xF1, 0xF6, 0xE3, 0xE4, 0xED, 0xEA,
    0xB7, 0xB0, 0xB9, 0xBE, 0xAB, 0xAC, 0xA5, 0xA2, 0x8F, 0x88, 0x81, 0x86, 0x93, 0x94, 0x9D, 0x9A,
    0x27, 0x20, 0x29, 0x2E, 0x3B, 0x3C, 0x35, 0x32, 0x1F, 0x18, 0x11, 0x16, 0x03, 0x04, 0x0D, 0x0A,
    0x57, 0x50, 0x59, 0x5E, 0x4B, 0x4C, 0x45, 0x42, 0x6F, 0x68, 0x61, 0x66, 0x73, 0x74, 0x7D, 0x7A,
    0x89, 0x8E, 0x87, 0x80, 0x95, 0x92, 0x9B, 0x9C, 0xB1, 0xB6, 0xBF, 0xB8, 0xAD, 0xAA, 0xA3, 0xA4,
    0xF9, 0xFE, 0xF7, 0xF0, 0xE5, 0xE2, 0xEB, 0xEC, 0xC1, 0xC6, 0xCF, 0xC8, 0xDD, 0xDA, 0xD3, 0xD4,
    0x69, 0x6E, 0x67, 0x60, 0x75, 0x72, 0x7B, 0x7C, 0x51, 0x56, 0x5F, 0x58, 0x4D, 0x4A, 0x43, 0x44,
    0x19, 0x1E, 0x17, 0x10, 0x05, 0x02, 0x0B, 0x0C, 0x21, 0x26, 0x2F, 0x28, 0x3D, 0x3A, 0x33, 0x34,
    0x4E, 0x49, 0x40, 0x47, 0x52, 0x55, 0x5C, 0x5B, 0x76, 0x71, 0x78, 0x7F, 0x6A, 0x6D, 0x64, 0x63,
    0x3E, 0x39, 0x30, 0x37, 0x22, 0x25, 0x2C, 0x2B, 0x06, 0x01, 0x08, 0x0F, 0x1A, 0x1D, 0x14, 0x13,
    0xAE, 0xA9, 0xA0, 0xA7, 0xB2, 0xB5, 0xBC, 0xBB, 0x96, 0x91, 0x98, 0x9F, 0x8A, 0x8D, 0x84, 0x83,
    0xDE, 0xD9, 0xD0, 0xD7, 0xC2, 0xC5, 0xCC, 0xCB, 0xE6, 0xE1, 0xE8, 0xEF, 0xFA, 0xFD, 0xF4, 0xF3,
};
static const uint16_t kCrc16[256] = {
    0x0000, 0x8005, 0x800F, 0x000A, 0x801B, 0x001E, 0x0014, 0x8011, 0x8033, 0x0036, 0x003C, 0x8039,
    0x0028, 0x802D, 0x8027, 0x0022, 0x8063, 0x0066, 0x006C, 0x8069, 0x0078, 0x807D, 0x8077, 0x0072,
    0x0050, 0x8055, 0x805F, 0x005A, 0x804B, 0x004E, 0x0044, 0x8041, 0x80C3, 0x00C6, 0x00CC, 0x80C9,
    0x00D8, 0x80DD, 0x80D7, 0x00D2, 0x00F0, 0x80F5, 0x80FF, 0x00FA, 0x80EB, 0x00EE, 0x00E4, 0x80E1,
    0x00A0, 0x80A5, 0x80AF, 0x00AA, 0x80BB, 0x00BE, 0x00B4, 0x80B1, 0x8093, 0x0096, 0x009C, 0x8099,
    0x0088, 0x808D, 0x8087, 0x0082, 0x8183, 0x0186, 0x018C, 0x8189, 0x0198, 0x819D, 0x8197, 0x0192,
    0x01B0, 0x81B5, 0x81BF, 0x01BA, 0x81AB, 0x01AE, 0x01A4, 0x81A1, 0x01E0, 0x81E5, 0x81EF, 0x01EA,
    0x81FB, 0x01FE, 0x01F4, 0x81F1, 0x81D3, 0x01D6, 0x01DC, 0x81D9, 0x01C8, 0x81CD, 0x81C7, 0x01C2,
    0x0140, 0x8145, 0x814F, 0x014A, 0x815B, 0x015E, 0x0154, 0x8151, 0x8173, 0x0176, 0x017C, 0x8179,
    0x0168, 0x816D, 0x8167, 0x0162, 0x8123, 0x0126, 0x012C, 0x8129, 0x0138, 0x813D, 0x8137, 0x0132,
    0x0110, 0x8115, 0x811F, 0x011A, 0x810B, 0x010E, 0x0104, 0x8101, 0x8303, 0x0306, 0x030C, 0x8309,
    0x0318, 0x831D, 0x8317, 0x0312, 0x0330, 0x8335, 0x833F, 0x033A, 0x832B, 0x032E, 0x0324, 0x8321,
    0x0360, 0x8365, 0x836F, 0x036A, 0x837B, 0x037E, 0x0374, 0x8371, 0x8353, 0x0356, 0x035C, 0x8359,
    0x0348, 0x834D, 0x8347, 0x0342, 0x03C0, 0x83C5, 0x83CF, 0x03CA, 0x83DB, 0x03DE, 0x03D4, 0x83D1,
    0x83F3, 0x03F6, 0x03FC, 0x83F9, 0x03E8, 0x83ED, 0x83E7, 0x03E2, 0x83A3, 0x03A6, 0x03AC, 0x83A9,
    0x03B8, 0x83BD, 0x83B7, 0x03B2, 0x0390, 0x8395, 0x839F, 0x039A, 0x838B, 0x038E, 0x0384, 0x8381,
    0x0280, 0x8285, 0x828F, 0x028A, 0x829B, 0x029E, 0x0294, 0x8291, 0x82B3, 0x02B6, 0x02BC, 0x82B9,
    0x02A8, 0x82AD, 0x82A7, 0x02A2, 0x82E3, 0x02E6, 0x02EC, 0x82E9, 0x02F8, 0x82FD, 0x82F7, 0x02F2,
    0x02D0, 0x82D5, 0x82DF, 0x02DA, 0x82CB, 0x02CE, 0x02C4, 0x82C1, 0x8243, 0x0246, 0x024C, 0x8249,
    0x0258, 0x825D, 0x8257, 0x0252, 0x0270, 0x8275, 0x827F, 0x027A, 0x826B, 0x026E, 0x0264, 0x8261,
    0x0220, 0x8225, 0x822F, 0x022A, 0x823B, 0x023E, 0x0234, 0x8231, 0x8213, 0x0216, 0x021C, 0x8219,
    0x0208, 0x820D, 0x8207, 0x0202,
};

uint8_t flacx_crc8(const uint8_t *p, size_t n) {
    uint8_t c = 0;
    while (n--) c = kCrc8[c ^ *p++];
    return c;
}
uint16_t flacx_crc16(const uint8_t *p, size_t n) {
    uint16_t c = 0;
    while (n--) c = (uint16_t)((c << 8) ^ kCrc16[(c >> 8) ^ *p++]);
    return c;
}

/* ================================================================================================ the bit reader */

typedef struct { const uint8_t *p; size_t n; uint64_t pos; int bad; } BitR;     /* pos in bits */

static inline uint32_t br_get(BitR *r, unsigned nb) {                    /* nb <= 32 */
    if (!nb) return 0;
    if (r->pos + nb > (uint64_t)r->n * 8) { r->bad = 1; r->pos = (uint64_t)r->n * 8; return 0; }
    uint64_t v = 0;
    size_t byte = (size_t)(r->pos >> 3);
    const unsigned skip = (unsigned)(r->pos & 7), need = skip + nb;
    for (unsigned got = 0; got < need; got += 8) v = (v << 8) | r->p[byte++];
    const unsigned have = (need + 7) & ~7u;
    v >>= have - need;
    r->pos += nb;
    return (uint32_t)(v & (nb == 32 ? 0xFFFFFFFFu : ((1u << nb) - 1)));
}
static inline int64_t br_sget(BitR *r, unsigned nb) {                    /* signed, nb <= 33 */
    if (!nb) return 0;
    uint64_t v;
    if (nb > 32) { v = (uint64_t)br_get(r, nb - 32) << 32; v |= br_get(r, 32); }
    else v = br_get(r, nb);
    const unsigned sh = 64 - nb;
    return (int64_t)(v << sh) >> sh;
}
static inline uint32_t br_unary(BitR *r) {                               /* zeros before a one */
    uint32_t q = 0;
    for (;;) {
        if (r->pos >= (uint64_t)r->n * 8) { r->bad = 1; return 0; }
        const uint8_t b = (uint8_t)(r->p[r->pos >> 3] << (r->pos & 7));
        const unsigned left = 8 - (unsigned)(r->pos & 7);
        if (b) { const unsigned z = (unsigned)__builtin_clz((uint32_t)b << 24); r->pos += z + 1; return q + z; }
        q += left; r->pos += left;
        if (q > 0x7FFFFFFFu) { r->bad = 1; return 0; }
    }
}

/* ================================================================================================ subframes */

/* residual of a subframe: partitioned Rice, n samples after `order` warm-up ones */
static int read_residual(BitR *r, uint32_t bs, uint32_t order, int64_t *res) {
    const uint32_t method = br_get(r, 2);
    if (method > 1) return -1;
    const uint32_t po = br_get(r, 4);
    if ((bs >> po) < order || (bs % (1u << po)) > 0) return -1;
    const unsigned plen = method ? 5 : 4, pesc = method ? 31 : 15;
    const uint32_t ps = bs >> po;
    uint32_t s = 0;
    for (uint32_t p = 0; p < (1u << po); ++p) {
        const uint32_t k = br_get(r, plen), cnt = p == 0 ? ps - order : ps;
        if (k < pesc) {
            for (uint32_t i = 0; i < cnt; ++i) {
                const uint32_t q = br_unary(r);
                if (k && q > (0xFFFFFFFFu >> k)) return -1;
                const uint32_t u = (q << k) | br_get(r, k);
                res[s++] = (int64_t)(int32_t)((u >> 1) ^ (0u - (u & 1)));
            }
        } else {
            const uint32_t raw = br_get(r, 5);
            for (uint32_t i = 0; i < cnt; ++i) res[s++] = raw ? br_sget(r, raw) : 0;
        }
        if (r->bad) return -1;
    }
    return 0;
}

/* one subframe of bps bits into out[0, bs) */
static int read_subframe(BitR *r, uint32_t bs, uint32_t bps, int64_t *out, int64_t *res) {
    uint32_t x = br_get(r, 8);
    const int has_wasted = (int)(x & 1);
    uint32_t wasted = 0;
    x &= 0xfe;
    if (has_wasted) {
        wasted = br_unary(r) + 1;
        if (wasted >= bps) return -1;
        bps -= wasted;
    }
    if (x & 0x80) return -1;
    if (x == 0) {                                                        /* CONSTANT */
        const int64_t v = br_sget(r, bps);
        for (uint32_t i = 0; i < bs; ++i) out[i] = v;
    } else if (x == 2) {                                                 /* VERBATIM */
        for (uint32_t i = 0; i < bs; ++i) out[i] = br_sget(r, bps);
    } else if (x < 16 || (x > 24 && x < 64)) return -1;                  /* (reserved) */
    else if (x <= 24) {                                                  /* FIXED */
        const uint32_t order = (x >> 1) & 7;
        if (order > 4 || bs <= order) return -1;
        for (uint32_t i = 0; i < order; ++i) out[i] = br_sget(r, bps);
        if (read_residual(r, bs, order, res) != 0) return -1;
        for (uint32_t i = order; i < bs; ++i) {
            const int64_t e = res[i - order];
            switch (order) {
                case 0: out[i] = e; break;
                case 1: out[i] = e + out[i - 1]; break;
                case 2: out[i] = e + 2 * out[i - 1] - out[i - 2]; break;
                case 3: out[i] = e + 3 * out[i - 1] - 3 * out[i - 2] + out[i - 3]; break;
                default: out[i] = e + 4 * out[i - 1] - 6 * out[i - 2] + 4 * out[i - 3] - out[i - 4]; break;
            }
        }
    } else {                                                             /* LPC */
        const uint32_t order = ((x >> 1) & 31) + 1;
        if (bs <= order) return -1;
        for (uint32_t i = 0; i < order; ++i) out[i] = br_sget(r, bps);
        const uint32_t prec = br_get(r, 4);
        if (prec == 15) return -1;
        const int64_t shift = br_sget(r, 5);
        if (shift < 0) return -1;
        int32_t qlp[32];
        for (uint32_t i = 0; i < order; ++i) qlp[i] = (int32_t)br_sget(r, prec + 1);
        if (read_residual(r, bs, order, res) != 0) return -1;
        for (uint32_t i = order; i < bs; ++i) {
            int64_t sum = 0;
            for (uint32_t j = 0; j < order; ++j) sum += (int64_t)qlp[j] * out[i - 1 - j];
            out[i] = res[i - order] + (sum >> shift);
        }
    }
    if (r->bad) return -1;
    if (wasted) for (uint32_t i = 0; i < bs; ++i) out[i] = (int64_t)((uint64_t)out[i] << wasted);
    return 0;
}

/* ================================================================================================ a frame */

static int utf8_number(const uint8_t *p, size_t n, size_t *at, uint64_t *v) {
    if (*at >= n) return -1;
    const uint8_t b = p[(*at)++];
    unsigned more;
    uint64_t x;
    if (!(b & 0x80)) { *v = b; return 0; }
    else if ((b & 0xE0) == 0xC0) { more = 1; x = b & 0x1F; }
    else if ((b & 0xF0) == 0xE0) { more = 2; x = b & 0x0F; }
    else if ((b & 0xF8) == 0xF0) { more = 3; x = b & 0x07; }
    else if ((b & 0xFC) == 0xF8) { more = 4; x = b & 0x03; }
    else if ((b & 0xFE) == 0xFC) { more = 5; x = b & 0x01; }
    else if (b == 0xFE) { more = 6; x = 0; }
    else return -1;
    for (unsigned i = 0; i < more; ++i) {
        if (*at >= n || (p[*at] & 0xC0) != 0x80) return -1;
        x = (x << 6) | (p[(*at)++] & 0x3F);
    }
    *v = x;
    return 0;
}

int flacx_decode_frame(const uint8_t *in, size_t n, unsigned si_bps, unsigned si_rate, int32_t *pcm, size_t cap, FlacxFrame *f) {
    memset(f, 0, sizeof *f);
    if (n < 6 || in[0] != 0xFF || (in[1] & 0xFE) != 0xF8) return -1;
    f->variable = in[1] & 1;
    const uint32_t bsc = in[2] >> 4, src = in[2] & 15, chc = in[3] >> 4, bpc = (in[3] >> 1) & 7;
    if (bsc == 0 || src == 15 || (in[3] & 1) || bpc == 3 || chc > 10) return -1;
    size_t at = 4;
    if (utf8_number(in, n, &at, &f->number) != 0) return -1;
    if (!f->variable && f->number > 0x7FFFFFFFu) return -1;
    uint32_t bs;
    if (bsc == 1) bs = 192;
    else if (bsc <= 5) bs = 576u << (bsc - 2);
    else if (bsc == 6) { if (at + 1 > n) return -1; bs = in[at++] + 1u; }
    else if (bsc == 7) { if (at + 2 > n) return -1; bs = ((uint32_t)in[at] << 8 | in[at + 1]) + 1u; at += 2; }
    else bs = 256u << (bsc - 8);
    if (bs > 65535) return -1;
    static const uint32_t rates[12] = { 0, 88200, 176400, 192000, 8000, 16000, 22050, 24000, 32000, 44100, 48000, 96000 };
    uint32_t rate;
    if (src == 0) { if (!si_rate) return -1; rate = si_rate; }
    else if (src < 12) rate = rates[src];
    else if (src == 12) { if (at + 1 > n) return -1; rate = in[at++] * 1000u; }
    else { if (at + 2 > n) return -1; rate = ((uint32_t)in[at] << 8 | in[at + 1]) * (src == 14 ? 10u : 1u); at += 2; }
    static const uint32_t bpss[8] = { 0, 8, 12, 0, 16, 20, 24, 32 };
    uint32_t bps = bpss[bpc];
    if (bpc == 0) { if (!si_bps) return -1; bps = si_bps; }
    if (at + 1 > n || flacx_crc8(in, at) != in[at]) return -1;
    at++;
    const uint32_t channels = chc < 8 ? chc + 1 : 2, assignment = chc < 8 ? 0 : chc - 7;
    if ((size_t)bs * channels > cap) return -1;
    f->blocksize = bs; f->rate = rate; f->channels = channels; f->bps = bps; f->assignment = assignment;

    int64_t *work = (int64_t *)malloc(sizeof(int64_t) * (size_t)bs * (channels + 1));
    if (!work) return -1;
    int64_t *res = work + (size_t)bs * channels;
    BitR r = { in, n, (uint64_t)at * 8, 0 };
    int ok = 1;
    for (uint32_t ch = 0; ok && ch < channels; ++ch) {
        uint32_t b = bps;                                                /* the side channel has one more bit */
        if ((assignment == 1 && ch == 1) || (assignment == 2 && ch == 0) || (assignment == 3 && ch == 1)) b++;
        ok = read_subframe(&r, bs, b, work + (size_t)ch * bs, res) == 0;
    }
    if (ok && (r.pos & 7)) ok = br_get(&r, 8 - (unsigned)(r.pos & 7)) == 0 && !r.bad;
    size_t end = (size_t)(r.pos >> 3);
    if (ok) ok = end + 2 <= n && flacx_crc16(in, end) == (uint16_t)(in[end] << 8 | in[end + 1]);
    if (ok) {
        int64_t *a = work, *b = work + bs;
        for (uint32_t i = 0; i < bs; ++i) {
            int64_t L = a[i], R = channels > 1 ? b[i] : 0;
            if (assignment == 1) R = L - R;
            else if (assignment == 2) L = L + R;
            else if (assignment == 3) { const int64_t mid = (int64_t)((uint64_t)L << 1) | (R & 1); L = (mid + R) >> 1; R = (mid - R) >> 1; }
            a[i] = L; if (channels > 1) b[i] = R;
        }
        const int64_t lo = -((int64_t)1 << (bps - 1)), hi = ((int64_t)1 << (bps - 1)) - 1;
        for (uint32_t ch = 0; ok && ch < channels; ++ch)
            for (uint32_t i = 0; i < bs; ++i) {
                const int64_t v = work[(size_t)ch * bs + i];
                if (v < lo || v > hi) { ok = 0; break; }
                pcm[(size_t)i * channels + ch] = (int32_t)v;
            }
        f->bytes = end + 2;
    }
    free(work);
    return ok ? 0 : -1;
}

int flacx_streaminfo(const uint8_t *b, FlacxInfo *si) {
    memset(si, 0, sizeof *si);
    si->min_blocksize = (unsigned)b[0] << 8 | b[1];
    si->max_blocksize = (unsigned)b[2] << 8 | b[3];
    si->min_framesize = (unsigned)b[4] << 16 | (unsigned)b[5] << 8 | b[6];
    si->max_framesize = (unsigned)b[7] << 16 | (unsigned)b[8] << 8 | b[9];
    si->rate = (unsigned)b[10] << 12 | (unsigned)b[11] << 4 | b[12] >> 4;
    si->channels = ((b[12] >> 1) & 7) + 1u;
    si->bps = (((unsigned)b[12] & 1) << 4 | b[13] >> 4) + 1u;
    si->total_samples = (uint64_t)(b[13] & 15) << 32 | (uint64_t)b[14] << 24 | (uint64_t)b[15] << 16 | (uint64_t)b[16] << 8 | b[17];
    memcpy(si->md5, b + 18, 16);
    if (si->min_blocksize < 16 || si->max_blocksize < si->min_blocksize || si->rate == 0 || si->bps < 4) return -1;
    return 0;
}

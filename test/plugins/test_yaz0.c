/* test_yaz0.c - the YAZ0 plugin, versions 1 and 2 (version 2: the ops as the LZ model's body): streams made here by a greedy encoder (2- and 3-byte matches, overlapping
 * copies, a last group cut short), one of literals only, one with padding after it and a Switch alignment word, an
 * empty one, a damaged one (kept RAW: still made again, zeros as its content): the member is the decoded bytes, the
 * record holds the ops (no literal byte), everything round-trips bit for bit; hostile files refused without a crash.
 * The engine's Yaz0 codec (vgs_yaz0_decode / vgs_yaz0_rebuild) is checked directly too.
 *
 * Extra arguments are real Yaz0 files to round-trip too (read only), their numbers printed.
 */
#include "pconsole.h"
#include "yaz0nx.h"

#define NX_KNOWN_ANSWER 0x09b84c163992d91aull  /* yaz0nx over nx_streams' input */

/* a greedy Yaz0 encoder: the longest match in the last 4096 bytes (at least 3), else a literal */
static ptest_buf yaz0_make(const unsigned char *d, size_t n, uint32_t align, int literals_only)
{
    ptest_buf b = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n,
                            (unsigned char)(align >> 24), (unsigned char)(align >> 16), (unsigned char)(align >> 8), (unsigned char)align, 0, 0, 0, 0 };
    ptest_buf_write(&b, h, 16);
    size_t i = 0;
    while (i < n) {
        size_t code_at = b.n;
        unsigned char code = 0;
        ptest_buf_write(&b, &code, 1);
        for (int k = 0; k < 8 && i < n; ++k) {
            size_t best = 0, dist = 0;
            if (!literals_only) {
                size_t lo = i > 4096 ? i - 4096 : 0;
                for (size_t j = lo; j < i; ++j) {
                    size_t L = 0;
                    while (L < 0x111 && i + L < n && d[j + L] == d[i + L]) ++L;
                    if (L > best) { best = L; dist = i - j; }
                }
            }
            if (best >= 3) {
                size_t dd = dist - 1;
                if (best >= 0x12) {
                    unsigned char m[3] = { (unsigned char)(dd >> 8), (unsigned char)dd, (unsigned char)(best - 0x12) };
                    ptest_buf_write(&b, m, 3);
                } else {
                    unsigned char m[2] = { (unsigned char)(((best - 2) << 4) | (dd >> 8)), (unsigned char)dd };
                    ptest_buf_write(&b, m, 2);
                }
                i += best;
            } else {
                code |= (unsigned char)(0x80 >> k);
                ptest_buf_write(&b, &d[i], 1);
                ++i;
            }
        }
        b.p[code_at] = code;
    }
    return b;
}

/* Nintendo's GameCube-era encoder as thakis' yaz0enc reproduces it, naively: the plugin must find its streams (and keep
 * no ops for them) */
static size_t nin_simple(const unsigned char *s, size_t n, size_t pos, size_t *mp)
{
    size_t start = pos > 0x1000 ? pos - 0x1000 : 0, nb = 1, m = 0;
    for (size_t i = start; i < pos; i++) {
        size_t j, lim = n - pos < 0x111 ? n - pos : 0x111;
        for (j = 0; j < lim; j++) if (s[i + j] != s[j + pos]) break;
        if (j > nb) { nb = j; m = i; }
    }
    *mp = m;
    return nb == 2 ? 1 : nb;
}

static ptest_buf yaz0_nintendo_ref(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n };
    ptest_buf_write(&b, h, 16);
    size_t pos = 0, nb1 = 0, mp1 = 0;
    int pending = 0;
    while (pos < n) {
        size_t ca = b.n;
        unsigned char code = 0;
        ptest_buf_write(&b, &code, 1);
        for (int k = 0; k < 8 && pos < n; ++k) {
            size_t nb, mp = 0;
            if (pending) { nb = nb1; mp = mp1; pending = 0; }
            else {
                nb = nin_simple(d, n, pos, &mp);
                if (nb >= 3) { nb1 = nin_simple(d, n, pos + 1, &mp1); if (nb1 >= nb + 2) { nb = 1; pending = 1; } }
            }
            if (nb < 3) { code |= (unsigned char)(0x80 >> k); ptest_buf_write(&b, &d[pos], 1); ++pos; }
            else {
                size_t dd = pos - mp - 1;
                if (nb >= 0x12) { unsigned char m[3] = { (unsigned char)(dd >> 8), (unsigned char)dd, (unsigned char)(nb - 0x12) }; ptest_buf_write(&b, m, 3); }
                else { unsigned char m[2] = { (unsigned char)(((nb - 2) << 4) | (dd >> 8)), (unsigned char)dd }; ptest_buf_write(&b, m, 2); }
                pos += nb;
            }
        }
        b.p[ca] = code;
    }
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "pikmin follow olimar across the distant planet ";
    uint64_t s = 0x777ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        d[i] = (i % 61 < 50) ? (unsigned char)words[(i / 2 + seed) % (sizeof words - 1)] : (unsigned char)s;
    }
    for (size_t i = n / 2; i < n / 2 + 600 && i < n; ++i) d[i] = 'z';   /* a long run: overlapping 3-byte matches */
    return d;
}

/* Nintendo's Wii U / Switch encoder (yaz0nx.h) over a fixed input of 300 KiB (words, repeats far and near, noise,
 * runs: every window slide, lazy match and chain limit): its stream's FNV-1a is a known answer (the encoder that made
 * Breath of the Wild's and Mario Kart 8 Deluxe's streams again bit for bit); version 3 keeps such a stream as no ops,
 * versions 1 and 2 never do; a stream one flag bit away is not the encoder's (version 3 keeps it by the model). */
static void nx_streams(void)
{
    size_t n = 300 * 1024;
    unsigned char *d = malloc(n);
    uint64_t s = 12345;
    static const char *const w[] = { "korok ", "seed ", "hyrule ", "castle ", "\r\n", "link ", "zelda ", "ganon " };
    for (size_t i = 0; i < n;) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        unsigned k = (unsigned)(s % 100);
        if (k < 60) { const char *x = w[s >> 40 & 7]; for (size_t j = 0; x[j] && i < n; ++j) d[i++] = (unsigned char)x[j]; }
        else if (k < 75 && i > 5000) { size_t from = i - 1 - (size_t)((s >> 20) % 4200), L = 3 + (s >> 33) % 300; for (size_t j = 0; j < L && i < n; ++j, ++i) d[i] = d[from + j]; }
        else if (k < 80) { size_t L = (s >> 30) % 600; for (size_t j = 0; j < L && i < n; ++j) d[i++] = 0; }
        else if (k < 90 && i > 70000) { size_t from = i - 1 - (size_t)((s >> 20) % 4095), L = 25 + (s >> 33) % 20; for (size_t j = 0; j < L && i < n; ++j, ++i) d[i] = d[from + j]; }
        else if (k < 97) { size_t L = 1 + (s >> 30) % 40; for (size_t j = 0; j < L && i < n; ++j) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i++] = (unsigned char)("ab\0"[s % 3]); } }
        else d[i++] = (unsigned char)(s >> 50);
    }
    {   /* runs of one byte, a tail after the farthest: a chain longer than a good match's quarter of max_chain */
        size_t at = n - 4000;
        for (int k = 0; k < 40; ++k) d[at++] = 'a';
        for (int k = 0; k < 60; ++k) d[at++] = (unsigned char)(0x80 + k);
        while (at < n - 300) {
            for (int k = 0; k < 35; ++k) d[at++] = 'a';
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            d[at++] = (unsigned char)(s | 1);
        }
        for (int k = 0; k < 40; ++k) d[at++] = 'a';
        for (int k = 0; k < 60; ++k) d[at++] = (unsigned char)(0x80 + k);
        while (at < n) d[at++] = 'q';
    }
    unsigned char hdr[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n };
    size_t cap = n + n / 8 + 64;
    unsigned char *o = malloc(cap);
    size_t m = yaz0nx_encode(hdr, d, n, o, cap, NULL);
    CHECK(m != SIZE_MAX && m < n);
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < m && m != SIZE_MAX; ++i) { h ^= o[i]; h *= 0x100000001b3ull; }
    fprintf(stderr, "  yaz0nx: %zu bytes, FNV-1a %016llx\n", m, (unsigned long long)h);
    CHECK(h == NX_KNOWN_ANSWER);
    /* with expect: the same length, stops at a byte that differs */
    unsigned char *o2 = malloc(cap);
    CHECK(yaz0nx_encode(hdr, d, n, o2, m, o) == m);
    o[m / 2] ^= 1;
    CHECK(yaz0nx_encode(hdr, d, n, o2, m, o) == SIZE_MAX);
    o[m / 2] ^= 1;
    CHECK(yaz0nx_encode(hdr, d, n, o2, m - 1, NULL) == SIZE_MAX);   /* no room */
    for (uint32_t v = 1; v <= 3; ++v) {
        ptest_buf c, r;
        P = vg_plugin_find("YAZ0", v);
        PMAGIC = v == 1 ? "VGYAZ01" : v == 2 ? "VGYAZ02" : "VGYAZ03";
        CHECK(P != NULL && round_trip(v == 3 ? "nx v3" : "nx v1/v2", o, m, NULL, &c, &r, 60));
        vgs_stats st = rec_stats(&r);
        CHECK(st.yaz0 == 1 && st.yaz0_nx == (v == 3) && c.n == n && memcmp(c.p, d, n) == 0);
        if (v == 3) { CHECK(r.n < 200); damaged_records(o, m, &c, &r, NULL); }
        free(c.p); free(r.p);
    }
    free(o2);
    free(o);
    free(d);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("YAZ0", 1);
    PMAGIC = "VGYAZ01";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    ptest_buf c, r;
    listing l;
    char err[256];
    size_t n = 50003;
    unsigned char *d = sample(n, 1);

    /* the codec: decode gives the bytes and ops without literals; rebuild gives the stream again */
    {
        ptest_buf s = yaz0_make(d, n, 0, 0);
        unsigned char *dst = malloc(n), *ops = malloc(s.n), *re = malloc(s.n);
        size_t opsn = 0, used = 0;
        CHECK(vgs_yaz0_decode(s.p, s.n, dst, n, ops, &opsn, &used) == VG_OK && used == s.n && memcmp(dst, d, n) == 0);
        CHECK(opsn < s.n - 16);
        CHECK(vgs_yaz0_rebuild(s.p, ops, opsn, dst, n, re, used) == VG_OK && memcmp(re, s.p, used) == 0);
        /* one op too few or too many, the wrong size: refused */
        CHECK(vgs_yaz0_rebuild(s.p, ops, opsn - 1, dst, n, re, used) == VG_ERR);
        CHECK(vgs_yaz0_rebuild(s.p, ops, opsn, dst, n - 1, re, used) == VG_ERR);
        CHECK(vgs_yaz0_decode(s.p, s.n, dst, n - 1, ops, &opsn, &used) == VG_ERR);
        CHECK(vgs_yaz0_decode(s.p, s.n - 5, dst, n, ops, &opsn, &used) == VG_ERR);
        free(dst); free(ops); free(re); free(s.p);
    }
    /* greedy matches, padding after the stream, the Switch alignment word */
    {
        ptest_buf a = yaz0_make(d, n, 0x80, 0);
        size_t sn = a.n;
        for (int i = 0; i < 13; ++i) { unsigned char z = 0; ptest_buf_write(&a, &z, 1); }
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, a.p, a.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(a.p, a.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("greedy", a.p, a.n, NULL, &c, &r, 200));
        CHECK(member_is(&l, &c, "data", d, n));
        vgs_stats st = rec_stats(&r);
        CHECK(st.yaz0 == 1 && st.raw == 0);
        /* the record holds the ops: less than the stream, no more than the stream less its literals */
        CHECK(r.n < sn);
        damaged_records(a.p, a.n, &c, &r, NULL);
        fuzz(a.p, a.n, NULL, 80);
        /* version 2: the ops as the LZ model's body, the stream made again bit for bit; each version refuses the
         * other's record */
        {
            const vg_plugin *P1 = P;
            ptest_buf c2, r2;
            P = vg_plugin_find("YAZ0", 2);
            PMAGIC = "VGYAZ02";
            CHECK(P != NULL && round_trip("greedy v2", a.p, a.n, NULL, &c2, &r2, 200));
            vgs_stats s2 = rec_stats(&r2);
            CHECK(s2.yaz0 == 1 && s2.yaz0_model == 1 && s2.raw == 0);
            CHECK(c2.n == c.n && memcmp(c2.p, c.p, c.n) == 0);
            CHECK(r2.n * 2 < r.n);
            fprintf(stderr, "  version 2: record %zu bytes (version 1: %zu)\n", r2.n, r.n);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr1 = ptest_reader(&rm, r.p, r.n);
            CHECK(enc_size(&cr, &rr1, NULL, err) == UINT64_MAX);
            damaged_records(a.p, a.n, &c2, &r2, NULL);
            P = P1;
            PMAGIC = "VGYAZ01";
            vg_reader rr2 = ptest_reader(&rm, r2.p, r2.n);
            CHECK(enc_size(&cr, &rr2, NULL, err) == UINT64_MAX);
            free(c2.p); free(r2.p);
            /* version 3: not Nintendo's encoder's stream: kept by the model as version 2 keeps it */
            P = vg_plugin_find("YAZ0", 3);
            PMAGIC = "VGYAZ03";
            CHECK(P != NULL && round_trip("greedy v3", a.p, a.n, NULL, &c2, &r2, 100));
            vgs_stats s3 = rec_stats(&r2);
            CHECK(s3.yaz0 == 1 && s3.yaz0_model == 1 && s3.yaz0_nx == 0 && s3.yaz0_family == 0);
            free(c2.p); free(r2.p);
            P = P1;
            PMAGIC = "VGYAZ01";
        }
        free_listing(&l); free(c.p); free(r.p); free(a.p);
    }
    /* Nintendo's GameCube-era encoder: found, no ops kept (the record is the header and trailer), made again exactly */
    {
        ptest_buf a = yaz0_nintendo_ref(d, n);
        CHECK(round_trip("nintendo", a.p, a.n, NULL, &c, &r, 100));
        vgs_stats st = rec_stats(&r);
        CHECK(st.yaz0 == 1 && st.yaz0_family == 1);
        CHECK(r.n < 300);
        free(c.p); free(r.p); free(a.p);
        /* a long run and a 3-byte match at the window's far end */
        size_t m = 9000;
        unsigned char *e = malloc(m);
        for (size_t i = 0; i < m; ++i) e[i] = i < 4000 ? (unsigned char)(i * 7 % 251) : i < 4100 ? (unsigned char)(i % 3) : 0;
        a = yaz0_nintendo_ref(e, m);
        CHECK(round_trip("nintendo-runs", a.p, a.n, NULL, &c, &r, 50));
        CHECK(rec_stats(&r).yaz0_family == 1);
        free(c.p); free(r.p); free(a.p); free(e);
        /* ties: short tokens planted at many places among random bytes, so that the longest match (shorter than the
         * longest allowed) is found at several places: the earliest is Nintendo's */
        e = malloc(m);
        uint64_t q = 99;
        for (size_t i = 0; i < m; ++i) { q ^= q << 13; q ^= q >> 7; q ^= q << 17; e[i] = (unsigned char)q; }
        for (size_t i = 0; i + 40 < m; i += 37 + (i % 5)) memcpy(e + i, i % 3 ? "TOKEN-ABCDEFG" : "TOKEN-ABCDXYZ", 13);
        a = yaz0_nintendo_ref(e, m);
        CHECK(round_trip("nintendo-ties", a.p, a.n, NULL, &c, &r, 50));
        CHECK(rec_stats(&r).yaz0_family == 1);
        free(c.p); free(r.p); free(a.p); free(e);
        /* the greedy encoder's streams are not taken for Nintendo's */
        a = yaz0_make(d, n, 0, 0);
        CHECK(round_trip("greedy-not-nintendo", a.p, a.n, NULL, &c, &r, 10));
        CHECK(rec_stats(&r).yaz0_family == 0);
        free(c.p); free(r.p); free(a.p);
    }
    /* literals only: the ops are the flag bytes alone */
    {
        ptest_buf a = yaz0_make(d, 1001, 0, 1);
        CHECK(round_trip("literals", a.p, a.n, NULL, &c, &r, 50));
        CHECK(rec_stats(&r).yaz0 == 1);
        CHECK(memcmp(c.p, d, 1001) == 0);
        free(c.p); free(r.p); free(a.p);
    }
    /* empty */
    {
        ptest_buf a = yaz0_make(d, 0, 0, 0);
        CHECK(do_list(a.p, a.n, NULL, &l, err) == VG_OK && l.n == 1 && l.m[0].size == 0);
        CHECK(round_trip("empty", a.p, a.n, NULL, &c, &r, 10));
        free_listing(&l); free(c.p); free(r.p); free(a.p);
    }
    /* damaged: a match reaching before the start → RAW, still made again, zeros as content */
    {
        ptest_buf a = yaz0_make(d, n, 0, 0);
        a.p[16] = 0x00;                       /* the first chunk a match: nothing to copy from */
        CHECK(round_trip("damaged", a.p, a.n, NULL, &c, &r, 50));
        vgs_stats st = rec_stats(&r);
        CHECK(st.raw == 1 && st.yaz0 == 0 && c.n == n);
        int zeros = 1;
        for (size_t i = 0; i < c.n; ++i) zeros &= c.p[i] == 0;
        CHECK(zeros);
        free(c.p); free(r.p);
        /* hostile: too short, not Yaz0, a size past the plugin's bound */
        CHECK(do_decode(a.p, 10, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        a.p[0] = 'X';
        CHECK(do_decode(a.p, a.n, NULL, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
        a.p[0] = 'Y'; a.p[4] = 0xFF;
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, a.p, a.n);
        CHECK(!P->recognise(&rr));
        free(a.p);
    }
    free(d);
    nx_streams();
    if (getenv("YAZ0_REAL_V2")) { P = vg_plugin_find("YAZ0", 2); PMAGIC = "VGYAZ02"; }   /* real files by version 2 */
    else { P = vg_plugin_find("YAZ0", 3); PMAGIC = "VGYAZ03"; }                         /* else by version 3 */
    real_files(argc, argv);
    return PTEST_DONE();
}

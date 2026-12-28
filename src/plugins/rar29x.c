/* rar29x.c - exact encoders for the RAR 2.9 compression format (rar29x.h). Our own code; every rule below was found by
 * differential testing against RARLAB's programs run as black boxes (rar29x.h says how). The Huffman code length builder
 * follows Haruhiko Okumura's public-domain ar002 (LHA): make_tree and make_len, which WinRAR's lengths match exactly.
 *
 * ---- THE ENTROPY CODING (all profiles; found on FIFA 12's 180 first blocks, then every block of its first volume) -----
 * A block is 16,384 tokens (the file's first block 16,383), then the end-of-block symbol (256) with "new tables" (bit 1),
 * or, after the file's last token, 256 with "new file" and "new tables" (bits 0, 1). Its tables are written first, at a
 * byte boundary (zero bits pad), flag bits 0 (LZ) and "keep the old table" (1 for every block but the file's first):
 *  - CODE LENGTHS: each of the four alphabets (299 main, 60 distance, 17 low distance, 28 repeat length) from its symbol
 *    counts in the block (the end-of-block symbol counted once) by ar002's make_tree/make_len, 15 bits at most (a heap
 *    whose ties keep their place, the lengths dealt out in the order the leaves left the heap, the longest first). An
 *    alphabet with one symbol used gives it and symbol 0 length 1.
 *  - THE TABLE SEQUENCE over the 404 lengths: a run of 3 or more zeros as 18 (3-10, 3 bits) or 19 (11-138, 7 bits),
 *    zeros first; else a run of 3 or more lengths equal to the one before as 16 (3-10) or 17 (11-138); else the length's
 *    difference from the old table's, modulo 16. Its 20-symbol code by ar002 too, written as 4-bit lengths where a run
 *    of 3 to 17 zero lengths is 15 then the run less 2, and a length of 15 is 15, 0.
 *  - TOKENS: a match whose distance is one of the last four is coded as that repeat (259-262, its length less 2 by the
 *    repeat length table), as 258 when it is the last distance and the last length again; any other as 271 + the slot of
 *    its length (less 3, less one more from 0x2000 and from 0x40000 back), its distance slot, the distance's high bits and,
 *    for slots over 9, its low 4 bits by the low distance table, or the code 16 (repeat the previous low value for this
 *    match and the next 15 that read one) when this match's low value is the previous one and the next 15 matches of the
 *    block that read a low value have it too. A table read starts the previous low value at 0 and the count at 0.
 *
 * ---- PROFILE R29X_M1 (-m1, 64 KiB dictionary) ------------------------------------------------------------------------
 * GREEDY over a hash chain: at each token start the chain of the position's hash is walked 3 entries deep (no further)
 * while the distance is at most 32,495 (= 32,768 - 273; found exactly by planting copies at every distance near it); the
 * longest match wins, the nearest on ties, of 3 bytes or more (4 or more from 0x2000 back), at most 257 bytes (the file's
 * end limits it). No lazy evaluation (a 3-byte match is taken even when the next position has a 17-byte one). Every
 * position is inserted, inside matches too (found by planting a string inside an earlier match). THE HASH (found by
 * single- and double-bit flips of colliding strings): ((b0 << 10) ^ (b1 << 5) ^ b2) & 0x7FFF over the position's 3 bytes.
 * THE INPUT BUFFER: the file is read 32 KiB at a time, and the reads leave a mark on the parse (found from FIFA's stream,
 * then pinned with planted strings and byte runs around 32 KiB boundaries). With B the end of the bytes read so far: at
 * the first token start p0 with p0 + 273 > B the next 32 KiB are read, and the hashes of positions p0 and p0 + 1 are
 * taken as if the byte at p0 + 1 were the byte at p0: p0's is H(d[p0], d[p0], d[p0+2]) and p0 + 1's H(d[p0], d[p0+2],
 * d[p0+3]) (both for the search and the insertion; the matches themselves compare the real bytes). When B is the file's
 * end, every token start p with p + 273 > B, and every position inserted from there, hashes as H(d[p], d[p], d[p+2]).
 */
#include "rar29x.h"

#include <stdlib.h>
#include <string.h>
#ifdef R29X_DEBUG
#include <stdio.h>
#endif

#define NC 299
#define DC 60
#define LDC 17
#define RC 28
#define HT (NC + DC + LDC + RC)
#define BTOK 16384u
#define HB 15
#define HMASK ((1u << HB) - 1)
#define RING 65536u            /* prev[] ring: distances stay under 32 KiB */
#define LOOK 273u
#define MAXLEN 257u

static const uint8_t LBITS[28] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5 };
static const uint16_t LBASE[28] = { 0,1,2,3,4,5,6,7,8,10,12,14,16,20,24,28,32,40,48,56,64,80,96,112,128,160,192,224 };
static const uint8_t DBITS[DC] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15,
    16,16,16,16,16,16,16,16,16,16,16,16,16,16,18,18,18,18,18,18,18,18,18,18,18,18 };
static const uint32_t DBASE[DC] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360,
    720896, 786432, 851968, 917504, 983040, 1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728,
    3407872, 3670016, 3932160 };

typedef struct tok { uint16_t sym; uint16_t len; uint32_t dist; } tok;   /* sym < 256: a literal (the byte) */

struct r29x {
    int profile;
    uint32_t dict, maxdist;
    uint64_t size;
    uint8_t *buf; size_t cap, len;      /* buf[0] is the file's byte at base */
    uint64_t base;
    uint64_t pos;                       /* the parse position (a token start) */
    uint64_t bound;                     /* the end of the bytes the original had read */
    uint64_t zp, zp2;                   /* the last zone start and the one before (UINT64_MAX: none) */
    uint64_t eofz;                      /* first position hashed the end-of-file way (UINT64_MAX: none yet) */
    uint64_t head[1u << HB];            /* position + 1 (0: none) */
    uint64_t *prev;                     /* [RING] */
    tok *t; size_t nt, want;
    /* block state */
    uint8_t old[HT]; int first;
    uint32_t od[4], lastlen;
    /* bit writer */
    uint8_t *ob; size_t on, ocap; uint32_t acc; int na;
    uint64_t outn;
    int stopblk, stopped; size_t used;
    int8_t *lsym;
    uint64_t ipend;                     /* (resumed) the first window position whose insertion waits for bytes */
    uint32_t h;                         /* the rolling hash of pos */
    uint64_t lastb;                     /* where the last read began */
};

/* ---- bits ---------------------------------------------------------------------------------------------------------- */

static int bput(r29x *e, uint32_t v, int k)
{
    while (k > 0) {
        int t = k > 16 ? 16 : k;
        k -= t;
        e->acc = (e->acc << t) | ((v >> k) & ((1u << t) - 1));
        e->na += t;
        while (e->na >= 8) {
            if (e->on == e->ocap) {
                size_t c = e->ocap ? e->ocap * 2 : 1u << 16;
                uint8_t *q = realloc(e->ob, c);
                if (!q) return -1;
                e->ob = q; e->ocap = c;
            }
            e->ob[e->on++] = (uint8_t)(e->acc >> (e->na - 8));
            e->na -= 8;
        }
        e->acc &= (1u << e->na) - 1;
    }
    return 0;
}

static int bflush(r29x *e, r29x_out_fn out, void *ctx)
{
    if (e->on) {
        if (out && out(ctx, e->ob, e->on)) return -1;
        e->outn += e->on;
        e->on = 0;
    }
    return 0;
}

/* ---- Huffman lengths (ar002's make_tree / make_len, public domain) -------------------------------------------------- */

/* ar002's downheap: a parent moves down only past a strictly smaller child (ties keep their place) */
static void downheap(int *heap, int hs, const uint32_t *F, int i)
{
    int k = heap[i], j;
    while ((j = 2 * i) <= hs) {
        if (j < hs && F[heap[j]] > F[heap[j + 1]]) j++;
        if (F[k] <= F[heap[j]]) break;
        heap[i] = heap[j];
        i = j;
    }
    heap[i] = k;
}

static void mklens(const uint32_t *freq, int n, uint8_t *len)
{
    enum { MAXLEN_BITS = 15 };
    uint32_t F[2 * NC];
    int left[2 * NC], right[2 * NC], heap[NC + 2], order[NC];
    int hs = 0, no = 0;
    for (int i = 0; i < n; ++i) { F[i] = freq[i]; len[i] = 0; if (F[i]) heap[++hs] = i; }
    if (hs == 0) return;
    if (hs == 1) { len[heap[1]] = 1; len[heap[1] ? 0 : 1] = 1; return; }
    for (int i = hs / 2; i >= 1; --i) downheap(heap, hs, F, i);
    int avail = n, k = 0;
    do {
        int i = heap[1];
        if (i < n) order[no++] = i;
        heap[1] = heap[hs--];
        downheap(heap, hs, F, 1);
        int j = heap[1];
        if (j < n) order[no++] = j;
        k = avail++;
        F[k] = F[i] + F[j];
        heap[1] = k;
        downheap(heap, hs, F, 1);
        left[k] = i; right[k] = j;
    } while (hs > 1);
    int cnt[MAXLEN_BITS + 1] = { 0 };
    int stack[2 * NC], dep[2 * NC], sp = 0;
    stack[sp] = k; dep[sp++] = 0;
    while (sp) {
        --sp;
        int x = stack[sp], d = dep[sp];
        if (x < n) cnt[d < MAXLEN_BITS ? d : MAXLEN_BITS]++;
        else { stack[sp] = left[x]; dep[sp++] = d + 1; stack[sp] = right[x]; dep[sp++] = d + 1; }
    }
    uint32_t cum = 0;
    for (int i = MAXLEN_BITS; i > 0; --i) cum += (uint32_t)cnt[i] << (MAXLEN_BITS - i);
    while (cum != (1u << MAXLEN_BITS)) {
        cnt[MAXLEN_BITS]--;
        for (int i = MAXLEN_BITS - 1; i > 0; --i) if (cnt[i]) { cnt[i]--; cnt[i + 1] += 2; break; }
        cum--;
    }
    int p = 0;
    for (int i = MAXLEN_BITS; i > 0; --i) for (int c = 0; c < cnt[i]; ++c) len[order[p++]] = (uint8_t)i;
}

static void mkcodes(const uint8_t *len, int n, uint16_t *code)
{
    uint32_t c = 0;
    for (int l = 1; l <= 15; ++l) { for (int s = 0; s < n; ++s) if (len[s] == l) code[s] = (uint16_t)c++; c <<= 1; }
}

static int lslot(uint32_t v) { int s = 27; while (LBASE[s] > v) s--; return s; }
static int dslot(uint32_t v) { int s = DC - 1; while (DBASE[s] > v) s--; return s; }

/* ---- a block ------------------------------------------------------------------------------------------------------- */

static int write_block(r29x *e, int endfile)
{
#ifdef R29X_DEBUG
    { static long long blo = -2; if (blo == -2) blo = getenv("R29X_BLK") ? atoll(getenv("R29X_BLK")) : -1;
      if (blo >= 0 && (long long)(e->outn + e->on) >= blo - 200000 && (long long)(e->outn + e->on) <= blo + 50000)
        fprintf(stderr, "B outn %llu na %d pos %llu nt %zu\n", (unsigned long long)(e->outn + e->on), e->na, (unsigned long long)e->pos, e->nt); }
#endif
    const tok *t = e->t;
    size_t nt = e->nt;
    int8_t *lsym = e->lsym;
    uint32_t f[HT];
    memset(f, 0, sizeof f);
    {
        int pld = 0, ldrc = 0;
        for (size_t i = 0; i < nt; ++i) {
            const tok *x = &t[i];
            lsym[i] = -1;
            if (x->sym < 271) continue;
            uint32_t d = x->dist - 1;
            if (dslot(d) <= 9) continue;
            int low = (int)(d & 15);
            if (ldrc > 0) { ldrc--; continue; }
            if (low == pld) {
                int n = 0;
                for (size_t j = i + 1; j < nt && n < 15; ++j) {
                    const tok *y = &t[j];
                    if (y->sym < 271 || dslot(y->dist - 1) <= 9) continue;
                    if ((int)((y->dist - 1) & 15) != pld) break;
                    n++;
                }
                if (n == 15) { lsym[i] = 16; ldrc = 15; continue; }
            }
            lsym[i] = (int8_t)low;
            pld = low;
        }
    }
    for (size_t i = 0; i < nt; ++i) {
        const tok *x = &t[i];
        f[x->sym]++;
        if (x->sym >= 271) {
            f[NC + dslot(x->dist - 1)]++;
            if (lsym[i] >= 0) f[NC + DC + lsym[i]]++;
        } else if (x->sym >= 259 && x->sym <= 262) {
            f[NC + DC + LDC + lslot(x->len - 2u)]++;
        }
    }
    f[256]++;
    uint8_t L[HT];
    mklens(f, NC, L); mklens(f + NC, DC, L + NC); mklens(f + NC + DC, LDC, L + NC + DC); mklens(f + NC + DC + LDC, RC, L + NC + DC + LDC);
    if (e->na && bput(e, 0, 8 - e->na)) return -1;
    int keep = !e->first;
    if (bput(e, 0, 1) || bput(e, (uint32_t)keep, 1)) return -1;
    int seq[2 * HT], ns = 0;
    for (int i = 0; i < HT;) {
        int v = L[i];
        if (v == 0) {
            int r = 0;
            while (i + r < HT && L[i + r] == 0 && r < 138) r++;
            if (r >= 3) { seq[ns++] = r <= 10 ? 18 : 19; seq[ns++] = -r; i += r; continue; }
        }
        if (i > 0 && v == L[i - 1]) {
            int r = 0;
            while (i + r < HT && L[i + r] == v && r < 138) r++;
            if (r >= 3) { seq[ns++] = r <= 10 ? 16 : 17; seq[ns++] = -r; i += r; continue; }
        }
        seq[ns++] = (v - (keep ? e->old[i] : 0)) & 15;
        i++;
    }
    uint32_t bf[20] = { 0 };
    for (int j = 0; j < ns; ++j) if (seq[j] >= 0) bf[seq[j]]++;
    uint8_t bl[20]; uint16_t bc[20];
    mklens(bf, 20, bl);
    for (int i = 0; i < 20;) {
        if (bl[i] == 0) {
            int z = 0;
            while (i + z < 20 && bl[i + z] == 0) z++;
            if (z >= 3) { if (z > 17) z = 17; if (bput(e, 15, 4) || bput(e, (uint32_t)(z - 2), 4)) return -1; i += z; continue; }
            if (bput(e, 0, 4)) return -1;
            i++;
            continue;
        }
        if (bl[i] == 15) { if (bput(e, 15, 4) || bput(e, 0, 4)) return -1; }
        else if (bput(e, bl[i], 4)) return -1;
        i++;
    }
    mkcodes(bl, 20, bc);
    for (int j = 0; j < ns; ++j) {
        int s = seq[j];
        if (bput(e, bc[s], bl[s])) return -1;
        if (s >= 16) {
            int k = -seq[++j];
            if (bput(e, (uint32_t)((s == 16 || s == 18) ? k - 3 : k - 11), (s == 16 || s == 18) ? 3 : 7)) return -1;
        }
    }
    memcpy(e->old, L, HT);
    e->first = 0;
    uint16_t mc[NC], dc[DC], lc[LDC], rc[RC];
    const uint8_t *ML = L, *DL = L + NC, *LL = L + NC + DC, *RL = L + NC + DC + LDC;
    mkcodes(ML, NC, mc); mkcodes(DL, DC, dc); mkcodes(LL, LDC, lc); mkcodes(RL, RC, rc);
    for (size_t i = 0; i < nt; ++i) {
        const tok *x = &t[i];
        if (bput(e, mc[x->sym], ML[x->sym])) return -1;
        if (x->sym <= 258) continue;
        if (x->sym <= 262) {
            int s = lslot(x->len - 2u);
            if (bput(e, rc[s], RL[s]) || bput(e, x->len - 2u - LBASE[s], LBITS[s])) return -1;
            continue;
        }
        if (x->sym < 271) continue;
        int s = x->sym - 271;
        if (bput(e, x->len - 3u - (x->dist >= 0x2000) - (x->dist >= 0x40000) - LBASE[s], LBITS[s])) return -1;
        uint32_t d = x->dist - 1;
        int ds = dslot(d);
        if (bput(e, dc[ds], DL[ds])) return -1;
        uint32_t v = d - DBASE[ds];
        int bits = DBITS[ds];
        if (bits) {
            if (ds > 9) {
                if (bits > 4 && bput(e, v >> 4, bits - 4)) return -1;
                if (lsym[i] >= 0 && bput(e, lc[lsym[i]], LL[lsym[i]])) return -1;
            } else if (bput(e, v, bits)) return -1;
        }
    }
    if (bput(e, mc[256], ML[256])) return -1;
    if (endfile) { if (bput(e, 1, 2)) return -1; }
    else if (bput(e, 1, 1)) return -1;
    e->nt = 0;
    e->want = BTOK;
    return 0;
}

/* ---- the -m1 parse ------------------------------------------------------------------------------------------------- */

static inline uint8_t B_(const r29x *e, uint64_t p) { return p < e->base + e->len ? e->buf[p - e->base] : 0; }

static uint32_t hx(const r29x *e, uint64_t p)
{
    uint32_t a = B_(e, p), b = B_(e, p + 1), c = B_(e, p + 2);
    if (p >= e->eofz || p == e->zp) b = a;                       /* H(d[p], d[p], d[p+2]) */
    else if (e->zp != UINT64_MAX && p == e->zp + 1) a = B_(e, e->zp);   /* H(d[zp], d[p+1], d[p+2]) */
    else if (e->zp2 != UINT64_MAX && p == e->zp2) b = a;
    else if (e->zp2 != UINT64_MAX && p == e->zp2 + 1) a = B_(e, e->zp2);
    return ((a << 10) ^ (b << 5) ^ c) & HMASK;
}

static void ins(r29x *e, uint64_t p, uint32_t h)
{
    e->prev[p & (RING - 1)] = e->head[h];
    e->head[h] = p + 1;
}

/* one token at e->pos (the bytes it reads are there: LOOK past it, or the file's end) */
static void step(r29x *e)
{
    uint64_t pos = e->pos;
    if (pos == 0)   /* position 0 goes in under its own hash first, then again as the first read's zone start */
        ins(e, 0, ((uint32_t)B_(e, 0) << 10 ^ (uint32_t)B_(e, 1) << 5 ^ B_(e, 2)) & HMASK);
    if (pos + LOOK > e->bound) {                    /* a read */
        if (e->bound < e->size) {
            e->zp2 = e->zp;
            e->zp = pos;
            e->lastb = e->bound;
            e->bound = e->bound + 32768 < e->size ? e->bound + 32768 : e->size;
        } else if (e->eofz == UINT64_MAX) {
            /* the end: a read finds nothing more, and the last read's first position goes in again, swapped */
            e->eofz = pos;
            uint64_t b = e->lastb;
            if (b) ins(e, b, ((uint32_t)B_(e, b + 1) << 10 ^ (uint32_t)B_(e, b) << 5 ^ B_(e, b + 2)) & HMASK);
        }
        /* the hash primed again with its first two bytes swapped: H(d[pos+1], d[pos], d[pos+2]) */
        e->h = ((uint32_t)B_(e, pos + 1) << 10 ^ (uint32_t)B_(e, pos) << 5 ^ B_(e, pos + 2)) & HMASK;
    }
    uint32_t h = e->h;
    uint64_t maxl = e->size - pos < MAXLEN ? e->size - pos : MAXLEN;
    uint64_t q = e->head[h];
    uint32_t bl = 0, bd = 0;
    const uint8_t *cur = e->buf + (pos - e->base);
    for (int k = 0; k < 3 && q; ++k) {
        uint64_t qq = q - 1;
        uint64_t dist = pos - qq;
        if (dist > e->maxdist || dist == 0) break;
        const uint8_t *src = e->buf + (qq - e->base);
        uint32_t l = 0;
        while (l < maxl && src[l] == cur[l]) l++;
        if (l >= (dist < 0x2000 ? 3u : 4u) && l > bl) { bl = l; bd = (uint32_t)dist; }
#ifdef R29X_DEBUG
        if (getenv("R29X_AT") && (uint64_t)atoll(getenv("R29X_AT")) == pos) fprintf(stderr, "pos %llu h %u cand %llu len %u\n", (unsigned long long)pos, h, (unsigned long long)qq, l);
#endif
        q = e->prev[qq & (RING - 1)];
    }
    tok *x = &e->t[e->nt++];
    uint32_t n = 1;
    if (bl) {
        int k;
        for (k = 0; k < 4; ++k) if (e->od[k] == bd) break;
        if (k == 0 && bl == e->lastlen) x->sym = 258;
        else if (k < 4) {
            x->sym = (uint16_t)(259 + k);
            for (int j = k; j > 0; --j) e->od[j] = e->od[j - 1];
            e->od[0] = bd;
        } else {
            x->sym = (uint16_t)(271 + lslot(bl - 3u - (bd >= 0x2000) - (bd >= 0x40000)));
            e->od[3] = e->od[2]; e->od[2] = e->od[1]; e->od[1] = e->od[0]; e->od[0] = bd;
        }
        x->len = (uint16_t)bl; x->dist = bd;
        e->lastlen = bl;
        n = bl;
    } else {
        x->sym = cur[0]; x->len = 1; x->dist = 0;
    }
#ifdef R29X_DEBUG
    {
        static long long lo = -1, hi = -1;
        if (lo < 0) { lo = getenv("R29X_LO") ? atoll(getenv("R29X_LO")) : (long long)1 << 62; hi = getenv("R29X_HI") ? atoll(getenv("R29X_HI")) : 0; }
        if ((long long)pos >= lo && (long long)pos < hi) {
            if (bl) fprintf(stderr, "M %llu %u %u %u\n", (unsigned long long)pos, bl, bd, x->sym);
            else fprintf(stderr, "L %llu %u\n", (unsigned long long)pos, cur[0]);
        }
    }
#endif
    ins(e, pos, h);
    for (uint32_t j = 1; j < n; ++j) {
        h = ((h << 5) ^ B_(e, pos + j + 2)) & HMASK;
        ins(e, pos + j, h);
    }
    e->h = ((h << 5) ^ B_(e, pos + n + 2)) & HMASK;
    e->pos = pos + n;
}

/* ---- the stream ---------------------------------------------------------------------------------------------------- */

int r29x_supported(int profile, uint32_t dict) { return profile == R29X_M1 && dict == (64u << 10); }

static r29x *alloc_enc(int profile, uint32_t dict, uint64_t size)
{
    if (!r29x_supported(profile, dict)) return NULL;
    r29x *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->profile = profile; e->dict = dict; e->size = size;
    e->maxdist = 32768 - LOOK;
    e->cap = 4u << 20;
    e->buf = malloc(e->cap);
    e->prev = calloc(RING, sizeof *e->prev);
    e->t = malloc(sizeof *e->t * BTOK);
    e->lsym = malloc(BTOK);
    if (!e->buf || !e->prev || !e->t || !e->lsym) { r29x_free(e); return NULL; }
    e->zp = e->zp2 = e->eofz = e->ipend = UINT64_MAX;
    e->bound = 0;                       /* nothing read yet: the first token starts a zone */
    e->first = 1;
    e->want = BTOK - 1;
    return e;
}

r29x *r29x_new(int profile, uint32_t dict, uint64_t size) { return alloc_enc(profile, dict, size); }

void r29x_free(r29x *e)
{
    if (!e) return;
    free(e->buf); free(e->prev); free(e->t); free(e->lsym); free(e->ob);
    free(e);
}

uint64_t r29x_in(const r29x *e) { return e->base + e->len; }
uint64_t r29x_outn(const r29x *e) { return e->outn + e->on; }
void r29x_stop_at_blocks(r29x *e, int on) { e->stopblk = on; }
size_t r29x_used(const r29x *e) { return e->used; }

/* parse while the bytes are there; 1 when it stopped after a block (stop_at_blocks), 0 when it needs more, -1 error */
static int run(r29x *e, r29x_out_fn out, void *ctx)
{
    uint64_t have = e->base + e->len;
    while (e->ipend < e->pos && (e->ipend + 2 < have || have == e->size)) { ins(e, e->ipend, hx(e, e->ipend)); e->ipend++; }
    if (e->ipend < e->pos) return 0;
    while (e->pos < e->size && (have == e->size || e->pos + LOOK + 3 <= have)) {
        step(e);
        if (e->nt == e->want) {
            if (write_block(e, 0) || bflush(e, out, ctx)) return -1;
            if (e->stopblk) return 1;
        }
    }
    return 0;
}

static int keep_window(r29x *e)
{
    /* keep the bytes from pos - 64 KiB on */
    uint64_t keepfrom = e->pos > R29X_WINDOW ? e->pos - R29X_WINDOW : 0;
    if (keepfrom > e->base + (e->cap >> 1)) {
        size_t drop = (size_t)(keepfrom - e->base);
        memmove(e->buf, e->buf + drop, e->len - drop);
        e->len -= drop;
        e->base += drop;
    }
    return 0;
}

int r29x_put(r29x *e, const uint8_t *p, size_t n, r29x_out_fn out, void *ctx)
{
    size_t done = 0;
    e->used = 0;
    if (e->base + e->len + n > e->size) return -1;
    while (done < n) {
        keep_window(e);
        size_t room = e->cap - e->len;
        if (room < 4096) {
            size_t c = e->cap * 2;
            uint8_t *q = realloc(e->buf, c);
            if (!q) return -1;
            e->buf = q; e->cap = c;
            room = e->cap - e->len;
        }
        size_t k = n - done < room ? n - done : room;
        if (k > (1u << 20)) k = 1u << 20;
        memcpy(e->buf + e->len, p + done, k);
        e->len += k;
        done += k;
        int r = run(e, out, ctx);
        if (r < 0) return -1;
        if (r == 1) {
            /* give back what the parse has not reached beyond LOOK: keep it (the bytes are already buffered) */
            e->used = done;
            return 1;
        }
    }
    e->used = done;
    return 0;
}

int r29x_end(r29x *e, r29x_out_fn out, void *ctx)
{
    if (e->base + e->len != e->size) return -1;
    for (;;) {
        int r = run(e, out, ctx);
        if (r < 0) return -1;
        if (r == 0) break;
    }
    if (write_block(e, 1)) return -1;
    if (e->na && bput(e, 0, 8 - e->na)) return -1;
    return bflush(e, out, ctx);
}

/* ---- restart points ------------------------------------------------------------------------------------------------ */

static size_t pv(uint8_t *p, uint64_t v) { size_t i = 0; do { uint8_t b = v & 0x7F; v >>= 7; p[i++] = (uint8_t)(b | (v ? 0x80 : 0)); } while (v); return i; }
static int gv(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0; int sh = 0;
    while (*i < n && sh < 64) { uint8_t b = p[(*i)++]; r |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) { *v = r; return 0; } sh += 7; }
    return -1;
}

/* layout: "X1", varints pos, outn (whole bytes out), carry bits count, carry bits, first, nt (0) want, od[4], lastlen,
 * bound, zp+1, zp2+1, eofz+1, then the 404 old lengths two to a byte */
size_t r29x_state(const r29x *e, uint8_t *st)
{
    if (e->nt) return 0;
    size_t i = 0;
    st[i++] = 'X'; st[i++] = '1';
    i += pv(st + i, e->pos);
    i += pv(st + i, e->outn + e->on);
    i += pv(st + i, (uint64_t)e->na);
    i += pv(st + i, e->acc);
    i += pv(st + i, (uint64_t)e->first);
    i += pv(st + i, e->want);
    for (int k = 0; k < 4; ++k) i += pv(st + i, e->od[k]);
    i += pv(st + i, e->lastlen);
    i += pv(st + i, e->bound);
    i += pv(st + i, e->zp + 1);
    i += pv(st + i, e->zp2 + 1);
    i += pv(st + i, e->eofz + 1);
    for (int k = 0; k < HT; k += 2) st[i++] = (uint8_t)(e->old[k] | e->old[k + 1] << 4);
    return i;
}

static int read_state(const uint8_t *st, size_t n, uint64_t *v, uint8_t *old)
{
    size_t i = 2;
    if (n < 2 || st[0] != 'X' || st[1] != '1') return -1;
    for (int k = 0; k < 15; ++k) if (gv(st, n, &i, &v[k])) return -1;
    if (n - i != HT / 2) return -1;
    for (int k = 0; k < HT; k += 2) { old[k] = st[i] & 15; old[k + 1] = st[i] >> 4; i++; }
    return 0;
}

uint64_t r29x_state_pos(const uint8_t *st, size_t stn)
{
    uint64_t v[15]; uint8_t old[HT];
    return read_state(st, stn, v, old) ? UINT64_MAX : v[0];
}

uint64_t r29x_state_out(const uint8_t *st, size_t stn)
{
    uint64_t v[15]; uint8_t old[HT];
    return read_state(st, stn, v, old) ? UINT64_MAX : v[1];
}

r29x *r29x_resume(int profile, uint32_t dict, uint64_t size, const uint8_t *st, size_t stn, const uint8_t *win, size_t winn)
{
    uint64_t v[15]; uint8_t old[HT];
    if (read_state(st, stn, v, old)) return NULL;
    uint64_t pos = v[0];
    if (pos > size || v[2] > 7 || v[3] >= (1u << v[2]) || v[4] > 1 || v[5] == 0 || v[5] > BTOK) return NULL;
    if (winn != (pos < R29X_WINDOW ? pos : R29X_WINDOW)) return NULL;
    r29x *e = alloc_enc(profile, dict, size);
    if (!e) return NULL;
    e->pos = pos;
    e->outn = v[1];
    e->na = (int)v[2]; e->acc = (uint32_t)v[3];
    e->first = (int)v[4]; e->want = (size_t)v[5];
    for (int k = 0; k < 4; ++k) e->od[k] = (uint32_t)v[6 + k];
    e->lastlen = (uint32_t)v[10];
    e->bound = v[11];
    e->zp = v[12] - 1; e->zp2 = v[13] - 1; e->eofz = v[14] - 1;
    memcpy(e->old, old, HT);
    e->base = pos - winn;
    memcpy(e->buf, win, winn);
    e->len = winn;
    /* the chains: every position of the window again, oldest first, hashed as the original hashed it */
    for (uint64_t p = e->base; p < pos; ++p) {
        if (p + 2 >= pos && pos < size) { e->ipend = p; break; }   /* its hash reads bytes not given yet: r29x_put */
        ins(e, p, hx(e, p));
    }
    return e;
}

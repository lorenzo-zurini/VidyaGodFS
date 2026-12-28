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
 *    match and the next 15 that read one) when the previous low-distance match of the block was coded explicitly with the
 *    same low value, the next 15 share it too, and another low-distance match follows them in the block (all three found
 *    on FIFA's stream). A table read starts the previous low value at 0 and the count at 0.
 *
 * ---- PROFILE R29X_M1 (-m1, 64 KiB dictionary) ------------------------------------------------------------------------
 * GREEDY over a hash chain: at each token start the chain of the position's hash is walked 3 entries deep (no further)
 * while the distance is at most 32,495 (= 32,768 - 273; found exactly by planting copies at every distance near it); the
 * longest match wins, the nearest on ties, of 3 bytes or more (4 or more from 0x2000 back), at most 257 bytes (the file's
 * end limits it), and none is looked for in the file's last 3 bytes (runs of zeros at the end). No lazy evaluation (a
 * 3-byte match is taken even when the next position has a 17-byte one). Every position is inserted, inside matches too
 * (found by planting a string inside an earlier match). THE HASH (found by single- and double-bit flips of colliding
 * strings): ((b0 << 10) ^ (b1 << 5) ^ b2) & 0x7FFF over the position's 3 bytes, kept as a rolling value.
 * THE TABLES hold positions modulo 64 KiB and are never cleared (zero at first): an entry is read as the nearest position
 * with its low 16 bits, so one written 64 KiB or more ago, or never (zero), stands for a recent position. This single
 * rule produced every odd match first seen near the file's start and end and at 64 KiB multiples (found when FIFA's own
 * bytes replayed through the oracle at a 32 KiB-aligned offset made a choice no history-free model gave).
 * THE INPUT BUFFER: the file is read 32 KiB at a time, and the reads leave a mark on the parse (found from FIFA's stream,
 * then pinned with planted strings and byte runs around 32 KiB boundaries). With B the end of the bytes read so far
 * (nothing at first): at the first token start p with p + 273 > B the next 32 KiB are read and the rolling hash is primed
 * again with its first two bytes swapped, H(d[p+1], d[p], d[p+2]), then rolls on (p + 1 hashes H(d[p], d[p+2], d[p+3]));
 * found from a FIFA block whose extra chain entry only that formula explains. When B is already the file's end, every
 * token start primes the hash that way. Position 0 is primed so too (the first read).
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
    uint16_t head[1u << HB];            /* positions modulo 64 KiB, zero at first (as the original's tables are) */
    uint16_t *prev;                     /* [RING], the same */
    tok *t; size_t nt, want;
    /* block state */
    uint8_t old[HT]; int first;
    uint32_t od[4], lastlen;
    /* bit writer */
    uint8_t *ob; size_t on, ocap; uint32_t acc; int na;
    uint64_t outn;
    int stopblk, stopped; size_t used;
    int8_t *lsym;
    /* restart points (stop_at_blocks): the head table as it was at block starts (snapshots), and every position the
       rolling hash was primed again at (zones' first tokens, end-of-file tokens), to replay the tables from a snapshot */
    struct snap { uint64_t pos; uint32_t h; uint16_t *head; } snaps[8];
    int nsnap;
    uint64_t *rp; size_t nrp, crp;
    uint64_t ipend;                     /* (unused) */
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
        int pld = 0, ldrc = 0, prevx = 0;   /* prevx: the low value of the previous low-distance match when it was coded
                                               explicitly (-1 after an implied one: a run is not started again at once) */
        for (size_t i = 0; i < nt; ++i) {
            const tok *x = &t[i];
            lsym[i] = -1;
            if (x->sym < 271) continue;
            uint32_t d = x->dist - 1;
            if (dslot(d) <= 9) continue;
            int low = (int)(d & 15);
            if (ldrc > 0) { ldrc--; prevx = -1; continue; }
            if (low == pld && low == prevx) {
                int n = 0;
                int more = 0;
                for (size_t j = i + 1; j < nt; ++j) {
                    const tok *y = &t[j];
                    if (y->sym < 271 || dslot(y->dist - 1) <= 9) continue;
                    if (n == 15) { more = 1; break; }
                    if ((int)((y->dist - 1) & 15) != pld) break;
                    n++;
                }
                /* the next 15 must share the value, and another low-distance match must follow them in the block: a
                   run ending at the block's last one is not taken (found on FIFA's stream) */
                if (n == 15 && more) { lsym[i] = 16; ldrc = 15; continue; }
            }
            lsym[i] = (int8_t)low;
            pld = low;
            prevx = low;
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
#ifdef R29X_DEBUG
    { static long long db = -2; if (db == -2) db = getenv("R29X_DUMPBLK") ? atoll(getenv("R29X_DUMPBLK")) : -1;
      if (db >= 0 && (long long)(e->outn + e->on) <= db && db < (long long)(e->outn + e->on) + 40000) {
        FILE *o = fopen("/home/lorenzo-zurini/.fastwork/simtest/arc-rarexact/tmp/blkdump.txt", "a");
        fprintf(o, "%llu %d %d\n", (unsigned long long)(e->outn + e->on), e->na, e->first);
        for (int k = 0; k < HT; ++k) fprintf(o, "%d ", e->old[k]); fprintf(o, "\n");
        for (int k = 0; k < HT; ++k) fprintf(o, "%d ", L[k]); fprintf(o, "\n");
        for (int k = 0; k < HT; ++k) fprintf(o, "%u ", f[k]); fprintf(o, "\n");
        for (size_t k = 0; k < nt; ++k) fprintf(o, "%u %u %u %d;", t[k].sym, t[k].len, t[k].dist, lsym[k]); fprintf(o, "\n");
        fclose(o); } }
#endif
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

static void ins(r29x *e, uint64_t p, uint32_t h)
{
    e->prev[p & (RING - 1)] = e->head[h];
    e->head[h] = (uint16_t)p;
}

/* one token at e->pos (the bytes it reads are there: LOOK past it, or the file's end) */
static void step(r29x *e)
{
    uint64_t pos = e->pos;
    if (pos + LOOK > e->bound) {                    /* a read */
        if (e->bound < e->size) {
            e->zp2 = e->zp;
            e->zp = pos;
            e->lastb = e->bound;
            e->bound = e->bound + 32768 < e->size ? e->bound + 32768 : e->size;
        } else if (e->eofz == UINT64_MAX) {
            /* the end: a read finds nothing more, and the last read's first position goes in again, swapped */
            e->eofz = pos;
        }
        /* the hash primed again with its first two bytes swapped: H(d[pos+1], d[pos], d[pos+2]) */
        e->h = ((uint32_t)B_(e, pos + 1) << 10 ^ (uint32_t)B_(e, pos) << 5 ^ B_(e, pos + 2)) & HMASK;
        if (e->stopblk) {
            if (e->nrp == e->crp) { size_t c = e->crp ? e->crp * 2 : 64; uint64_t *q = realloc(e->rp, c * sizeof *q); if (q) { e->rp = q; e->crp = c; } }
            if (e->nrp < e->crp) e->rp[e->nrp++] = pos;
        }
    }
    uint32_t h = e->h;
    uint64_t maxl = e->size - pos < MAXLEN ? e->size - pos : MAXLEN;
    uint32_t q = e->head[h];
    uint32_t bl = 0, bd = 0;
    const uint8_t *cur = e->buf + (pos - e->base);
    /* the last 3 bytes are literals (no search: found with runs of zeros at the file's end) */
    for (int k = 0; k < 3 && e->size - pos > 3; ++k) {
        /* the tables hold positions modulo 64 KiB and are never cleared: an entry is taken as the nearest position
           with its low 16 bits, so one written 64 KiB or more ago (or never: zero) can stand for a recent position */
        uint64_t dist = (pos - q) & (RING - 1);
        if (dist > e->maxdist || dist == 0 || dist > pos) break;
        uint64_t qq = pos - dist;
        const uint8_t *src = e->buf + (qq - e->base);
        uint32_t l = 0;
        while (l < maxl && src[l] == cur[l]) l++;
        if (l >= (dist < 0x2000 ? 3u : 4u) && l > bl) { bl = l; bd = (uint32_t)dist; }
#ifdef R29X_DEBUG
        { static long long at = -2; if (at == -2) at = getenv("R29X_AT") ? atoll(getenv("R29X_AT")) : -1;
          if (at >= 0 && (uint64_t)at == pos) fprintf(stderr, "pos %llu h %u cand %llu len %u\n", (unsigned long long)pos, h, (unsigned long long)qq, l); }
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
    free(e->buf); free(e->prev); free(e->t); free(e->lsym); free(e->ob); free(e->rp);
    for (int k = 0; k < e->nsnap; ++k) free(e->snaps[k].head);
    free(e);
}

uint64_t r29x_in(const r29x *e) { return e->base + e->len; }
uint64_t r29x_outn(const r29x *e) { return e->outn + e->on; }
void r29x_stop_at_blocks(r29x *e, int on) { e->stopblk = on; }
size_t r29x_used(const r29x *e) { return e->used; }

static int snap_take(r29x *e);

/* parse while the bytes are there; 1 when it stopped after a block (stop_at_blocks), 0 when it needs more, -1 error */
static int run(r29x *e, r29x_out_fn out, void *ctx)
{
    uint64_t have = e->base + e->len;
    while (e->pos < e->size && (have == e->size || e->pos + LOOK + 3 <= have)) {
        step(e);
        if (e->nt == e->want) {
            if (write_block(e, 0) || bflush(e, out, ctx)) return -1;
            if (e->stopblk) { if (snap_take(e)) return -1; return 1; }
        }
    }
    return 0;
}

static int keep_window(r29x *e)
{
    /* keep the bytes from pos - 64 KiB on */
    uint64_t keepfrom = e->pos > RING ? e->pos - RING : 0;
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
    /* (stopping at blocks: the bytes already here are parsed first, so the buffer never runs ahead) */
    int r = run(e, out, ctx);
    if (r < 0) return -1;
    if (r == 1) return 1;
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
        e->used = done;
        r = run(e, out, ctx);
        if (r < 0) return -1;
        if (r == 1) return 1;
    }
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

/* keeps a snapshot of the head table at this block start; drops those no restart point can still use (one at least
 * 64 KiB before the newest is kept) */
static int snap_take(r29x *e)
{
    if (e->nsnap == 8) {
        free(e->snaps[0].head);
        memmove(e->snaps, e->snaps + 1, 7 * sizeof e->snaps[0]);
        e->nsnap = 7;
    }
    while (e->nsnap >= 2 && e->snaps[1].pos + RING <= e->pos) {
        free(e->snaps[0].head);
        memmove(e->snaps, e->snaps + 1, (size_t)(e->nsnap - 1) * sizeof e->snaps[0]);
        e->nsnap--;
    }
    struct snap *k = &e->snaps[e->nsnap];
    if (!(k->head = malloc(sizeof e->head))) return -1;
    memcpy(k->head, e->head, sizeof e->head);
    k->pos = e->pos; k->h = e->h;
    e->nsnap++;
    /* re-primes older than every snapshot are no longer needed, once the oldest snapshot is old enough to be chosen (until
       then a restart point replays from the start, S = 0, and needs them all) */
    size_t keep = 0;
    if (e->snaps[0].pos + RING <= e->pos)
        while (keep < e->nrp && e->rp[keep] < e->snaps[0].pos) keep++;
    memmove(e->rp, e->rp + keep, (e->nrp - keep) * sizeof *e->rp);
    e->nrp -= keep;
    return 0;
}

static size_t pv(uint8_t *p, uint64_t v) { size_t i = 0; do { uint8_t b = v & 0x7F; v >>= 7; p[i++] = (uint8_t)(b | (v ? 0x80 : 0)); } while (v); return i; }
static int gv(const uint8_t *p, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0; int sh = 0;
    while (*i < n && sh < 64) { uint8_t b = p[(*i)++]; r |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) { *v = r; return 0; } sh += 7; }
    return -1;
}

/* layout X2: "X2", varints P (the block's first position), the whole packed bytes before it, the carry's bit count and
 * bits, first, want, the last four distances, the last length, the end of the bytes read (bound), zp + 1, eofz + 1, the
 * rolling hash at P, S (the snapshot's position, at most P, at least 64 KiB before P unless 0), the rolling hash at S,
 * the number of re-prime positions in [S, P) and each as a gap from the one before (from S); then the 404 old code
 * lengths two to a byte, then (unless S is 0: the tables start zeroed) the head table at S, 32768 16-bit little-endian
 * values. Replaying [S, P) from the snapshot gives every table entry the original had at P. */
size_t r29x_state(const r29x *e, uint8_t *st)
{
    if (e->nt) return 0;
    /* the newest snapshot at least 64 KiB before P, else S = 0 (the zeroed tables) when P is under 64 KiB */
    const struct snap *k = NULL;
    for (int i = e->nsnap - 1; i >= 0; --i) if (e->snaps[i].pos + RING <= e->pos) { k = &e->snaps[i]; break; }
    const uint64_t S = k ? k->pos : 0;     /* (none: the zeroed tables at the start, replayed from 0) */
    size_t i = 0;
    st[i++] = 'X'; st[i++] = '2';
    i += pv(st + i, e->pos);
    i += pv(st + i, e->outn + e->on);
    i += pv(st + i, (uint64_t)e->na);
    i += pv(st + i, e->acc);
    i += pv(st + i, (uint64_t)e->first);
    i += pv(st + i, e->want);
    for (int j = 0; j < 4; ++j) i += pv(st + i, e->od[j]);
    i += pv(st + i, e->lastlen);
    i += pv(st + i, e->bound);
    i += pv(st + i, e->zp + 1);
    i += pv(st + i, e->eofz + 1);
    i += pv(st + i, e->h);
    i += pv(st + i, S);
    i += pv(st + i, k ? k->h : 0);
    size_t n = 0;
    for (size_t j = 0; j < e->nrp; ++j) if (e->rp[j] >= S && e->rp[j] < e->pos) n++;
    if (n > 4096) return 0;
    i += pv(st + i, n);
    uint64_t prevp = S;
    for (size_t j = 0; j < e->nrp; ++j) if (e->rp[j] >= S && e->rp[j] < e->pos) { i += pv(st + i, e->rp[j] - prevp); prevp = e->rp[j]; }
    for (int j = 0; j < HT; j += 2) st[i++] = (uint8_t)(e->old[j] | e->old[j + 1] << 4);
    if (k) for (int j = 0; j < (1 << HB); ++j) { st[i++] = (uint8_t)k->head[j]; st[i++] = (uint8_t)(k->head[j] >> 8); }
    return i;
}

typedef struct rstate {
    uint64_t v[17];
    uint64_t nrp;
    const uint8_t *rp; size_t rpn;   /* the re-prime gaps' bytes */
    const uint8_t *old, *head;
} rstate;

static int read_state(const uint8_t *st, size_t n, rstate *R)
{
    size_t i = 2;
    if (n < 2 || st[0] != 'X' || st[1] != '2') return -1;
    for (int k = 0; k < 17; ++k) if (gv(st, n, &i, &R->v[k])) return -1;
    if (gv(st, n, &i, &R->nrp) || R->nrp > 4096) return -1;
    R->rp = st + i;
    for (uint64_t k = 0; k < R->nrp; ++k) { uint64_t g; if (gv(st, n, &i, &g)) return -1; }
    R->rpn = (size_t)(st + i - R->rp);
    const size_t tail = HT / 2 + (R->v[15] ? 2u << HB : 0);
    if (n - i != tail) return -1;
    R->old = st + i;
    R->head = R->v[15] ? st + i + HT / 2 : NULL;
    if (R->v[15] > R->v[0] || (R->v[15] && R->v[15] + RING > R->v[0])) return -1;
    return 0;
}

uint64_t r29x_state_pos(const uint8_t *st, size_t stn) { rstate R; return read_state(st, stn, &R) ? UINT64_MAX : R.v[0]; }
uint64_t r29x_state_out(const uint8_t *st, size_t stn) { rstate R; return read_state(st, stn, &R) ? UINT64_MAX : R.v[1]; }
uint64_t r29x_state_from(const uint8_t *st, size_t stn) { rstate R; return read_state(st, stn, &R) ? UINT64_MAX : R.v[15]; }

r29x *r29x_resume(int profile, uint32_t dict, uint64_t size, const uint8_t *st, size_t stn, const uint8_t *win, size_t winn)
{
    rstate R;
    if (read_state(st, stn, &R)) return NULL;
    const uint64_t P = R.v[0], S = R.v[15];
    if (P > size || R.v[2] > 7 || R.v[3] >= (1u << R.v[2]) || R.v[4] > 1 || R.v[5] == 0 || R.v[5] > BTOK || R.v[14] > HMASK || R.v[16] > HMASK) return NULL;
    /* win: the bytes from S to P and three more (fewer at the file's end) */
    if (winn != (size_t)(P - S) + (size - P < 3 ? size - P : 3)) return NULL;
    r29x *e = alloc_enc(profile, dict, size);
    if (!e) return NULL;
    if (e->cap < winn + (1u << 20)) {
        uint8_t *q = realloc(e->buf, winn + (1u << 20));
        if (!q) { r29x_free(e); return NULL; }
        e->buf = q; e->cap = winn + (1u << 20);
    }
    e->base = S;
    memcpy(e->buf, win, winn);
    e->len = winn;
    if (R.head) for (int j = 0; j < (1 << HB); ++j) e->head[j] = (uint16_t)(R.head[2 * j] | R.head[2 * j + 1] << 8);
    /* replay [S, P): every position inserted as the original inserted it */
    uint32_t h = (uint32_t)R.v[16];
    size_t ri = 0;
    uint64_t nextrp = UINT64_MAX, left = R.nrp, prevp = S;
    if (left) { uint64_t g = 0; gv(R.rp, R.rpn, &ri, &g); nextrp = prevp + g; }
    for (uint64_t q = S; q < P; ++q) {
        if (q == nextrp) {
            h = ((uint32_t)B_(e, q + 1) << 10 ^ (uint32_t)B_(e, q) << 5 ^ B_(e, q + 2)) & HMASK;
            prevp = q;
            if (--left) { uint64_t g = 0; gv(R.rp, R.rpn, &ri, &g); nextrp = prevp + g; } else nextrp = UINT64_MAX;
        } else if (q == 0) h = ((uint32_t)B_(e, 0) << 10 ^ (uint32_t)B_(e, 1) << 5 ^ B_(e, 2)) & HMASK;
        ins(e, q, h);
        h = ((h << 5) ^ B_(e, q + 3)) & HMASK;
    }
    if (left || (P > S && h != R.v[14])) { r29x_free(e); return NULL; }
    e->pos = P;
    e->h = (uint32_t)R.v[14];
    e->outn = R.v[1];
    e->na = (int)R.v[2]; e->acc = (uint32_t)R.v[3];
    e->first = (int)R.v[4]; e->want = (size_t)R.v[5];
    for (int k = 0; k < 4; ++k) e->od[k] = (uint32_t)R.v[6 + k];
    e->lastlen = (uint32_t)R.v[10];
    e->bound = R.v[11];
    e->zp = R.v[12] - 1; e->eofz = R.v[13] - 1;
    for (int k = 0; k < HT; k += 2) { e->old[k] = R.old[k / 2] & 15; e->old[k + 1] = R.old[k / 2] >> 4; }
    /* the bytes past P are fed again by the caller (r29x_put): keep only those before P plus none after */
    e->len = (size_t)(P - S);
    return e;
}

uint32_t r29x_table_sum(const r29x *e)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < (1u << HB); ++i) h = (h ^ e->head[i]) * 16777619u;
    for (size_t i = 0; i < RING; ++i) h = (h ^ e->prev[i]) * 16777619u;
    return h;
}

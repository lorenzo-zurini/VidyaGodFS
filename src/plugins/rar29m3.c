/* rar29m3.c - an exact encoder for WinRAR 3.x's -m3 to -m5 (rar29m3.h). Our own code; every rule below was found by
 * differential testing against RARLAB's rar 3.93 for Linux run as a black box (= WinRAR 3.60-4.11 with one thread), with
 * the oracle's output tokenized by our decoder (rar3.h) and compared with a model; the experiment that showed each rule is
 * written beside it. The Huffman code lengths follow Haruhiko Okumura's public-domain ar002 (LHA), as rar29x.c's do;
 * the table writer is rar29x.c's (WinRAR writes every method's tables the same way).
 *
 * ---- THE MATCH FINDER ---------------------------------------------------------------------------------------------
 * Four structures over the group's bytes (positions counted from the group's first byte):
 *  - H2, 16,384 entries: the last position whose 2 bytes hash to ((b0 | b1 << 8) & 0x3FFF). Found by planting 2-byte
 *    matches in random data: 3,013 cases, the 20 that WinRAR did not take all had a pair with that hash in between, and
 *    no other form of 8 to 16 bits fits them all. It gives 2-byte matches at most 256 back (the short-distance codes).
 *  - H3, 262,144 entries: the last position of hash (b0 + (crc[b1] << 3) + (crc[b2] << 7)) & 0x3FFFF, crc the CRC-32
 *    table (polynomial 0xEDB88320). Found by bisecting random regions for the one triple that hides a planted 3-byte
 *    match (colliders), then: the colliders keep b0's low 3 bits; a collider pair stays one when one byte is set to the
 *    same new value in both (the hash is a sum of one term per byte); the CRC table with those shifts fits 46 colliders
 *    and 3,885 planted matches (every one WinRAR declined either has a collider in between or lost to the parse).
 *  - H4, 262,144 entries: (b0 + (crc[b1] << 3) + (crc[b2] << 7) + crc[b3]) & 0x3FFFF, found the same way (35 colliders).
 *  - THE CHAIN of 5-byte strings: every position but the group's first, walked nearest first. Decoys sharing 5 or more
 *    bytes with a target hide it after 66 of them (found at 66, not at 67, whatever the shared length 5 to 12), decoys
 *    sharing 4 never do (65,536 tried); a run of growing matches is walked past 66 steps (THESIMS_COMPLETE_Mini_Image's
 *    zero runs): the walk stops after 66 steps that do not lengthen the best match so far. WinRAR's chain is keyed by a
 *    hash whose colliding entries count as steps too (found by bisecting a region that, beside 66 decoys, hides the
 *    target); this model keys it by the 5 bytes themselves, and so may look further than WinRAR where many colliding
 *    strings stand in a chain (then the stream comes out different and is refused).
 * The tables give matches of exactly 2, 3 and 4 bytes (they are not extended: a match from the group's first byte, which
 * is in the tables but not in the chain, is 4 bytes at most, found with 'XYZWVUTS' twice); the chain gives the full
 * length, at most 257. Every position is put in every structure, inside matches too.
 * Validity: 2 bytes at most 256 back, 3 bytes less than 0x2000 back, 4 bytes less than 0x40000 back (the format's longer
 * lengths for far distances), at most the dictionary back.
 *
 * ---- CHOOSING A MATCH AT ONE POSITION -------------------------------------------------------------------------------
 * The candidates are taken in the order: the repeat distances 0, 1 and 2 (rep 3 is used only when a table or the chain
 * gives its distance: a rep 3 tie at ru-s3gnp.rar's position 470 went to rep 2), H2, H3, H4, the chain; one replaces the
 * best so far when (found by planting two matches at one position and moving one's distance until the choice flips):
 *  - the best is 2 bytes and the new one longer;
 *  - both are repeats: the new one is longer;
 *  - the best is a repeat, the new one not: 3 or more bytes longer; 2 longer and less than 2,048 back; 1 longer and less
 *    than 256 back or nearer than the repeat; as long, both 257 bytes, and nearer;
 *  - else with lengths counted one more for a repeat: 2 or more longer; 1 longer and (its distance >> 5) <= the best's
 *    distance (Db <= 32 Da + 31, exact from 20 to 2,000 back); as long and nearer.
 * A repeat candidate is 3 bytes or more, or 2 bytes at most 256 back that is not rep 0 unless the last match was 2 bytes
 * (ru-s3gnp.rar declines a 2-byte rep 0 after a 3-byte match and takes a 2-byte rep 2).
 *
 * ---- LAZY EVALUATION (one step) -------------------------------------------------------------------------------------
 * After the best match A at P (not a repeat: a repeat is taken at once, found with B up to 40 bytes longer), the best B at
 * P + 1 (its length one more when a repeat) is looked for; a literal is coded at P instead of A when (planted A and B,
 * distances moved until the choice flips; P + 2 is never looked at):
 *  - A is 2 bytes: B is 5 or more, or B is 4 and Db < 4 Da;
 *  - A is 3 or more: B is 2 or more longer; or 1 longer and Db <= Da (A of 3), Db < 2 Da (A of 4 or more).
 *
 * ---- SYMBOLS, BLOCKS AND FILE ENDS -----------------------------------------------------------------------------------
 * A match whose distance is one of the four last is coded as that repeat (259 + k), as 258 when it is rep 0 and the last
 * length again; a 2-byte match otherwise as a short distance (263 + slot); else 271 + its length slot. An LZ file is one
 * block: its table (rar29x.c's writer; "keep the old table" when the group wrote one before), its tokens, the end-of-block
 * code 256 and "new file" with "new table" 1 when no file of the group follows (01), 0 when one does (00); then zeros to
 * a byte (tnttssd1.rar's TNTSLS_1.EXE, then the same file alone).
 * A PPM file after an LZ file begins with code 256 of the LZ table and "new table" (1), zeros to a byte, then the PPM
 * block's header: flags 0x80 | 0x20 | (order - 1) and the memory byte (MB - 1) for the group's first PPM block (-m5: order
 * 8, 24; -m4: order 6, 19; found with rar 3.93 on text files), 0x80 | (order - 1) for later ones (No One Lives Forever's
 * readmes); the bytes, the escape (2) coded as escape then 1, a run of R >= 8 equal bytes as its first byte, then the
 * escape and 5 and R - 5 (R - 1 more bytes; found on TNT.NFO, ReUnion.nfo and THESIMS_COMPLETE_Mini_Image.mds: runs of 7
 * stay literals); the escape and 2 (the file's end), the range coder's four flush bytes; then an EMPTY LZ BLOCK as junk the
 * decoder never reads: its table (keep flag and differences against the group's last LZ table, which it does not change),
 * code 256 and 01, zeros to a byte (every PPM file of No One Lives Forever ends 00 bf 88 67 f6 a9 ff d4, the table of an
 * empty block; TNT.NFO's ends with that table written against TNTSLS_1.EXE's).
 *
 * Seeking: a group is made from its start; there is no restart point inside it (rar.c makes each group whole).
 */
#include "rar29m3.h"
#include "rar3ppm.h"

#include <stdlib.h>
#include <string.h>

#define NC 299
#define DC 60
#define LDC 17
#define RC 28
#define HT (NC + DC + LDC + RC)
#define MAXLEN 257
#define H34BITS 18
#define CHBITS 22
#define CHAIN_STEPS 66
#define CHAIN_GUARD 4096
#define BTOK 16384u           /* entries of other strings passed over in one walk at most */

static const uint8_t LBITS[28] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5 };
static const uint16_t LBASE[28] = { 0,1,2,3,4,5,6,7,8,10,12,14,16,20,24,28,32,40,48,56,64,80,96,112,128,160,192,224 };
static const uint8_t DBITS[DC] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15,
    16,16,16,16,16,16,16,16,16,16,16,16,16,16,18,18,18,18,18,18,18,18,18,18,18,18 };
static const uint8_t SBITS[8] = { 2,2,3,4,5,6,6,6 };
static const uint8_t SBASE[8] = { 0,4,8,16,32,64,128,192 };

typedef struct tok { uint16_t sym, len; uint32_t dist; } tok;   /* sym FILEEND: a file of the group ends here */
#define FILEEND 0xFFFFu
typedef struct cand { int len; uint32_t dist; int rep; } cand;

struct m3e {
    int method;
    uint32_t dict, ring;
    uint32_t crc[256], dbase[DC];
    uint8_t *buf; size_t n, cap;           /* the group's bytes so far */
    size_t fend;                           /* the end of the file being made */
    int32_t h2[16384];
    int32_t *h3, *h4, *chh, *chp;          /* chh: our bucket heads; chp: links, a ring of `ring` entries */
    uint32_t reps[4], lastlen;
    uint8_t old[HT]; int have_table, last_mode;
    uint64_t blocks;                       /* LZ blocks the group has written */
    unsigned weight;                       /* the pending block's entries */
    size_t cur;                            /* the file whose packed bytes are being written */
    m3e_put_fn put; void *pctx; int perr;
    uint16_t c256; int l256;
    r3ppm *pm; int ppm_started;
    uint8_t *ob; size_t on, ocap; uint32_t acc; int na; int fail;
    tok *t; size_t nt, ct;
};

/* ---- bits ---------------------------------------------------------------------------------------------------------- */

static void bput(m3e *e, uint32_t v, int k)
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
                if (!q) { e->fail = 1; e->na = 0; return; }
                e->ob = q; e->ocap = c;
            }
            e->ob[e->on++] = (uint8_t)(e->acc >> (e->na - 8));
            e->na -= 8;
        }
        e->acc &= (1u << e->na) - 1;
    }
}

static void balign(m3e *e) { if (e->na) bput(e, 0, 8 - e->na); }

/* ---- Huffman lengths (ar002's make_tree / make_len, public domain), as rar29x.c ---------------------------------- */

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
    int cnt[16] = { 0 };
    int stack[2 * NC], dep[2 * NC], sp = 0;
    stack[sp] = k; dep[sp++] = 0;
    while (sp) {
        --sp;
        int x = stack[sp], d = dep[sp];
        if (x < n) cnt[d < 15 ? d : 15]++;
        else { stack[sp] = left[x]; dep[sp++] = d + 1; stack[sp] = right[x]; dep[sp++] = d + 1; }
    }
    uint32_t cum = 0;
    for (int i = 15; i > 0; --i) cum += (uint32_t)cnt[i] << (15 - i);
    while (cum != (1u << 15)) {
        cnt[15]--;
        for (int i = 14; i > 0; --i) if (cnt[i]) { cnt[i]--; cnt[i + 1] += 2; break; }
        cum--;
    }
    int p = 0;
    for (int i = 15; i > 0; --i) for (int c = 0; c < cnt[i]; ++c) len[order[p++]] = (uint8_t)i;
}

static void mkcodes(const uint8_t *len, int n, uint16_t *code)
{
    uint32_t c = 0;
    for (int l = 1; l <= 15; ++l) { for (int s = 0; s < n; ++s) if (len[s] == l) code[s] = (uint16_t)c++; c <<= 1; }
}

static int lslot(uint32_t v) { int s = 27; while (LBASE[s] > v) s--; return s; }
static int dslot(const m3e *e, uint32_t v) { int s = DC - 1; while (e->dbase[s] > v) s--; return s; }
static int sslot(uint32_t v) { int s = 7; while (SBASE[s] > v) s--; return s; }

/* ---- a block: rar29x.c's writer, with the short-distance codes; endbits: 2 bits (0: 00, 1: 01); save: keep the table
   as the group's last (the junk block after a PPM file does not) ------------------------------------------------- */

static void file_done(m3e *e);
static void write_block(m3e *e, const tok *t, size_t nt, int endbits, int save)
{
    int8_t *lsym = malloc(nt ? nt : 1);
    if (!lsym) { e->fail = 1; return; }
    uint32_t f[HT];
    memset(f, 0, sizeof f);
    {
        int pld = 0, ldrc = 0, prevx = 0;
        for (size_t i = 0; i < nt; ++i) {
            const tok *x = &t[i];
            lsym[i] = -1;
            if (x->sym < 271 || x->sym == FILEEND) continue;
            uint32_t d = x->dist - 1;
            if (dslot(e, d) <= 9) continue;
            int low = (int)(d & 15);
            if (ldrc > 0) { ldrc--; prevx = -1; continue; }
            if (low == pld && low == prevx) {
                int n = 0, more = 0;
                for (size_t j = i + 1; j < nt; ++j) {
                    const tok *y = &t[j];
                    if (y->sym < 271 || y->sym == FILEEND || dslot(e, y->dist - 1) <= 9) continue;
                    if (n == 15) { more = 1; break; }
                    if ((int)((y->dist - 1) & 15) != pld) break;
                    n++;
                }
                if (n == 15 && more) { lsym[i] = 16; ldrc = 15; continue; }
            }
            lsym[i] = (int8_t)low;
            pld = low;
            prevx = low;
        }
    }
    for (size_t i = 0; i < nt; ++i) {
        const tok *x = &t[i];
        if (x->sym == FILEEND) continue;
        f[x->sym]++;
        if (x->sym >= 271) {
            f[NC + dslot(e, x->dist - 1)]++;
            if (lsym[i] >= 0) f[NC + DC + lsym[i]]++;
        } else if (x->sym >= 259 && x->sym <= 262) f[NC + DC + LDC + lslot(x->len - 2u)]++;
    }
    f[256]++;   /* the end-of-block code counted once, whatever file ends the block holds (two random files, solid) */
    uint8_t L[HT];
    mklens(f, NC, L); mklens(f + NC, DC, L + NC); mklens(f + NC + DC, LDC, L + NC + DC); mklens(f + NC + DC + LDC, RC, L + NC + DC + LDC);
    balign(e);
    int keep = e->have_table;
    bput(e, 0, 1); bput(e, (uint32_t)keep, 1);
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
            if (z >= 3) { if (z > 17) z = 17; bput(e, 15, 4); bput(e, (uint32_t)(z - 2), 4); i += z; continue; }
            bput(e, 0, 4);
            i++;
            continue;
        }
        if (bl[i] == 15) { bput(e, 15, 4); bput(e, 0, 4); }
        else bput(e, bl[i], 4);
        i++;
    }
    mkcodes(bl, 20, bc);
    for (int j = 0; j < ns; ++j) {
        int s = seq[j];
        bput(e, bc[s], bl[s]);
        if (s >= 16) {
            int k = -seq[++j];
            bput(e, (uint32_t)((s == 16 || s == 18) ? k - 3 : k - 11), (s == 16 || s == 18) ? 3 : 7);
        }
    }
    uint16_t mc[NC], dc[DC], lc[LDC], rc[RC];
    const uint8_t *ML = L, *DL = L + NC, *LL = L + NC + DC, *RL = L + NC + DC + LDC;
    mkcodes(ML, NC, mc); mkcodes(DL, DC, dc); mkcodes(LL, LDC, lc); mkcodes(RL, RC, rc);
    if (save) { memcpy(e->old, L, HT); e->have_table = 1; e->c256 = mc[256]; e->l256 = ML[256]; }
    else e->have_table = 0;   /* after a PPM file's junk block the next block's table is written whole (an LZ file, two PPM files, solid: the second junk block is the fresh one) */
    for (size_t i = 0; i < nt; ++i) {
        const tok *x = &t[i];
        if (x->sym == FILEEND) {   /* 256, "new file", "new table" only for the group's last file; zeros to a byte */
            bput(e, mc[256], ML[256]);
            bput(e, x->len ? 1u : 0u, 2);
            balign(e);
            file_done(e);
            continue;
        }
        bput(e, mc[x->sym], ML[x->sym]);
        if (x->sym <= 258) continue;
        if (x->sym <= 262) {
            int s = lslot(x->len - 2u);
            bput(e, rc[s], RL[s]); bput(e, x->len - 2u - LBASE[s], LBITS[s]);
            continue;
        }
        if (x->sym < 271) { int s = x->sym - 263; bput(e, x->dist - 1 - SBASE[s], SBITS[s]); continue; }
        int s = x->sym - 271;
        bput(e, x->len - 3u - (x->dist >= 0x2000) - (x->dist >= 0x40000) - LBASE[s], LBITS[s]);
        uint32_t d = x->dist - 1;
        int ds = dslot(e, d);
        bput(e, dc[ds], DL[ds]);
        uint32_t v = d - e->dbase[ds];
        int bits = DBITS[ds];
        if (bits) {
            if (ds > 9) {
                if (bits > 4) bput(e, v >> 4, bits - 4);
                if (lsym[i] >= 0) bput(e, lc[lsym[i]], LL[lsym[i]]);
            } else bput(e, v, bits);
        }
    }
    if (nt && t[nt - 1].sym == FILEEND) { free(lsym); return; }
    bput(e, mc[256], ML[256]);
    if (endbits == 2) bput(e, 1, 1);          /* another block of the file follows: "new table" */
    else bput(e, (uint32_t)endbits, 2);
    free(lsym);
}

/* ---- the match finder ----------------------------------------------------------------------------------------------- */

static inline uint32_t hh3(const m3e *e, size_t q)
{
    const uint8_t *b = e->buf + q;
    return (b[0] + (e->crc[b[1]] << 3) + (e->crc[b[2]] << 7)) & ((1u << H34BITS) - 1);
}
static inline uint32_t hh4(const m3e *e, size_t q)
{
    const uint8_t *b = e->buf + q;
    return (b[0] + (e->crc[b[1]] << 3) + (e->crc[b[2]] << 7) + e->crc[b[3]]) & ((1u << H34BITS) - 1);
}
static inline uint32_t hch(const m3e *e, size_t q)    /* our own bucket hash of the 5 bytes (any spreads them) */
{
    const uint8_t *b = e->buf + q;
    uint64_t v = (uint64_t)b[0] | (uint64_t)b[1] << 8 | (uint64_t)b[2] << 16 | (uint64_t)b[3] << 24 | (uint64_t)b[4] << 32;
    return (uint32_t)((v * 0x9E3779B97F4A7C15ull) >> (64 - CHBITS));
}

static void insert(m3e *e, size_t q)
{
    const uint8_t *b = e->buf;
    if (q + 2 <= e->fend) e->h2[(b[q] | b[q + 1] << 8) & 0x3FFF] = (int32_t)q;
    if (q + 3 <= e->fend) e->h3[hh3(e, q)] = (int32_t)q;
    if (q + 4 <= e->fend) e->h4[hh4(e, q)] = (int32_t)q;
    if (q + 5 <= e->fend && q > 0) {
        uint32_t h = hch(e, q);
        e->chp[q & (e->ring - 1)] = e->chh[h];
        e->chh[h] = (int32_t)q;
    }
}

static size_t mlen(const m3e *e, size_t p, size_t q, size_t mx)
{
    const uint8_t *b = e->buf;
    size_t n = 0;
    while (n < mx && b[p + n] == b[q + n]) n++;
    return n;
}

static int valid(int l, uint32_t d) { return l >= 2 && (l == 2 ? d <= 256 : l == 3 ? d < 0x2000 : l == 4 ? d < 0x40000 : 1); }

static int better(const cand *c, const cand *b)
{
    if (!b->len) return 1;
    if (b->len == 2 && c->len > 2) return 1;
    if (c->rep && b->rep) return c->len > b->len;
    if (b->rep && !c->rep) {
        int dd = c->len - b->len;
        if (dd >= 3) return 1;
        if (dd == 2) return c->dist < 2048;
        if (dd == 1) return c->dist < 256 || c->dist < b->dist;
        if (dd == 0 && c->len == MAXLEN) return c->dist < b->dist;
        return 0;
    }
    int lc = c->len + (c->rep ? 1 : 0), lb = b->len + (b->rep ? 1 : 0);
    if (lc >= lb + 2) return 1;
    if (lc == lb + 1) return (c->dist >> 5) <= b->dist;
    if (lc == lb) return c->dist < b->dist;
    return 0;
}

static cand best_at(const m3e *e, size_t p)
{
    cand b = { 0, 0, 0 };
    if (p + 2 > e->fend) return b;
    size_t mx = e->fend - p;
    if (mx > MAXLEN) mx = MAXLEN;
    const uint8_t *B = e->buf;
    for (int k = 0; k < 3; ++k) {
        uint32_t rd = e->reps[k];
        if (!rd || rd > p || rd > e->dict) continue;
        size_t l = mlen(e, p, p - rd, mx);
        if (l >= 3 || (l == 2 && rd <= 256 && (k > 0 || e->lastlen == 2))) {
            cand c = { (int)l, rd, 1 };
            if (better(&c, &b)) b = c;
        }
    }
    int32_t q = e->h2[(B[p] | B[p + 1] << 8) & 0x3FFF];
    if (q >= 0 && p - (size_t)q <= 256 && B[q] == B[p] && B[q + 1] == B[p + 1]) {
        cand c = { 2, (uint32_t)(p - (size_t)q), 0 };
        if (better(&c, &b)) b = c;
    }
    if (mx >= 3) {
        q = e->h3[hh3(e, p)];
        if (q >= 0 && mlen(e, p, (size_t)q, 3) == 3 && valid(3, (uint32_t)(p - (size_t)q)) && p - (size_t)q <= e->dict) {
            cand c = { 3, (uint32_t)(p - (size_t)q), 0 };
            if (better(&c, &b)) b = c;
        }
    }
    if (mx >= 4) {
        q = e->h4[hh4(e, p)];
        if (q >= 0 && mlen(e, p, (size_t)q, 4) == 4 && valid(4, (uint32_t)(p - (size_t)q)) && p - (size_t)q <= e->dict) {
            cand c = { 4, (uint32_t)(p - (size_t)q), 0 };
            if (better(&c, &b)) b = c;
        }
    }
    if (mx >= 5) {
        int32_t x = e->chh[hch(e, p)];
        int steps = 0, guard = 0, bestl = 0;
        while (x >= 0 && steps < CHAIN_STEPS) {
            size_t qq = (size_t)x;
            uint32_t d = (uint32_t)(p - qq);
            if (d > e->dict || d >= e->ring) break;
            if (memcmp(B + qq, B + p, 5) != 0) {     /* another string in our bucket: not WinRAR's, passed over */
                if (++guard > CHAIN_GUARD) break;
                x = e->chp[qq & (e->ring - 1)];
                continue;
            }
            size_t l = mlen(e, p, qq, mx);
            if ((int)l > bestl) bestl = (int)l; else steps++;
            if (valid((int)l, d)) { cand c = { (int)l, d, 0 }; if (better(&c, &b)) b = c; }
            x = e->chp[qq & (e->ring - 1)];
        }
    }
    return b;
}

static int lazy(const cand *A, const cand *B)
{
    int la = A->len, lb = B->len + (B->rep ? 1 : 0);
    uint64_t da = A->dist, db = B->dist;
    if (la == 2) { if (lb >= 5) return 1; if (lb == 4) return db < 4 * da; return 0; }
    if (lb >= la + 2) return 1;
    if (lb == la + 1) return la == 3 ? db <= da : db < 2 * da;
    return 0;
}

static int put_tok(m3e *e, uint16_t sym, uint16_t len, uint32_t dist)
{
    if (e->nt == e->ct) {
        size_t c = e->ct ? e->ct * 2 : 1u << 14;
        tok *t = realloc(e->t, c * sizeof *t);
        if (!t) return -1;
        e->t = t; e->ct = c;
    }
    e->t[e->nt++] = (tok){ sym, len, dist };
    return 0;
}

/* ---- files ---------------------------------------------------------------------------------------------------------- */

/* the pending block: its tokens written with the table they give (a block of 16,384 entries, the group's first 16,383;
   a token is one entry and a file's end two: random files of 10,000 bytes, solid, put the first block's end 6,464
   bytes into the second, after 16,381 tokens and one file end) */
static void flush_block(m3e *e, int more)
{
    if (!e->nt) return;
    write_block(e, e->t, e->nt, more ? 2 : 0, 1);
    e->blocks++;
    e->nt = 0; e->weight = 0;
}

static int add_entry(m3e *e, uint16_t sym, uint16_t len, uint32_t dist, unsigned w)
{
    if (put_tok(e, sym, len, dist)) return -1;
    e->weight += w;
    if (e->weight >= (e->blocks ? BTOK : BTOK - 1)) flush_block(e, sym != FILEEND);
    return e->fail ? -1 : 0;
}

static int lz_file(m3e *e, size_t start, int last)
{
    const uint8_t *B = e->buf;
    size_t p = start, end = e->fend;
    while (p < end) {
        cand A = best_at(e, p);
        insert(e, p);
        if (A.len && !A.rep && p + 1 < end) {
            cand Bc = best_at(e, p + 1);
            if (Bc.len && lazy(&A, &Bc)) { if (add_entry(e, B[p], 1, 0, 1)) return -1; p++; continue; }
        }
        if (!A.len) { if (add_entry(e, B[p], 1, 0, 1)) return -1; p++; continue; }
        int k = -1;
        for (int i = 0; i < 4; ++i) if (e->reps[i] == A.dist) { k = i; break; }
        uint16_t sym;
        if (k == 0 && (uint32_t)A.len == e->lastlen) sym = 258;
        else if (k >= 0) sym = (uint16_t)(259 + k);
        else if (A.len == 2) sym = (uint16_t)(263 + sslot(A.dist - 1));
        else sym = (uint16_t)(271 + lslot((uint32_t)A.len - 3u - (A.dist >= 0x2000) - (A.dist >= 0x40000)));
        if (k >= 0) { for (int i = k; i > 0; --i) e->reps[i] = e->reps[i - 1]; }
        else { e->reps[3] = e->reps[2]; e->reps[2] = e->reps[1]; e->reps[1] = e->reps[0]; }
        e->reps[0] = A.dist;
        e->lastlen = (uint32_t)A.len;
        for (size_t q = p + 1; q < p + (size_t)A.len; ++q) insert(e, q);
        p += (size_t)A.len;
        if (add_entry(e, sym, (uint16_t)A.len, A.dist, 1)) return -1;
    }
    return add_entry(e, FILEEND, (uint16_t)(last ? 1 : 0), 0, 2);
}

static void ppm_put(void *ctx, uint8_t c) { bput((m3e *)ctx, c, 8); }

static int ppm_file(m3e *e, size_t start)
{
    const uint8_t *B = e->buf;
    size_t end = e->fend;
    int order = e->method == 5 ? 8 : 6, mem = e->method == 5 ? 24 : 19;
    flush_block(e, 0);   /* the LZ block before ends with the last LZ file */
    if (e->last_mode == M3_LZ && e->have_table) { bput(e, e->c256, e->l256); bput(e, 1, 1); }
    balign(e);
    int flags = 0x80 | (order - 1) | (e->ppm_started ? 0 : 0x20);
    bput(e, (uint32_t)flags, 8);
    if (flags & 0x20) bput(e, (uint32_t)mem, 8);
    if (!e->pm && !(e->pm = r3ppm_new())) return -1;
    if (r3ppm_enc_start(e->pm, flags, mem, ppm_put, e)) return -1;
    e->ppm_started = 1;
    const int esc = 2;
    for (size_t i = start; i < end;) {
        if ((i & 15) == 0) {   /* group positions: a solid group's later file keeps the first's grid (two NFOs, solid) */
            /* every 16th byte: a match of 128 bytes or more, the longest the chain gives (nearest on ties), is coded as the
               escape's match code (No One Lives Forever's readme: four, all at multiples of 16, the longest of 137 to 257
               bytes; 127 and less stay PPM; ReUnion.nfo: one over a run) */
            size_t mx = end - i > MAXLEN ? MAXLEN : end - i, bl = 0;
            uint32_t bd = 0;
            if (mx >= 128) {
                int32_t x = e->chh[hch(e, i)];
                int steps = 0, guard = 0;
                while (x >= 0 && steps < CHAIN_STEPS) {
                    size_t qq = (size_t)x;
                    uint32_t d = (uint32_t)(i - qq);
                    if (d > e->dict || d >= e->ring) break;
                    if (memcmp(B + qq, B + i, 5) != 0) { if (++guard > CHAIN_GUARD) break; x = e->chp[qq & (e->ring - 1)]; continue; }
                    size_t l = mlen(e, i, qq, mx);
                    if (l > bl) { bl = l; bd = d; } else steps++;
                    x = e->chp[qq & (e->ring - 1)];
                }
            }
            if (bl >= 128 && bd >= 2) {
                uint32_t dd = bd - 2;
                if (r3ppm_enc_char(e->pm, esc) || r3ppm_enc_char(e->pm, 4) || r3ppm_enc_char(e->pm, (int)(dd >> 16 & 255)) ||
                    r3ppm_enc_char(e->pm, (int)(dd >> 8 & 255)) || r3ppm_enc_char(e->pm, (int)(dd & 255)) || r3ppm_enc_char(e->pm, (int)(bl - 32))) return -1;
                for (size_t q = i; q < i + bl; ++q) insert(e, q);
                i += bl;
                continue;
            }
        }
        size_t r = 1;
        while (i + r < end && B[i + r] == B[i] && r < 260) r++;
        if (r3ppm_enc_char(e->pm, B[i])) return -1;
        if (B[i] == esc && r3ppm_enc_char(e->pm, 1)) return -1;
        if (r >= 8) {
            if (r3ppm_enc_char(e->pm, esc) || r3ppm_enc_char(e->pm, 5) || r3ppm_enc_char(e->pm, (int)(r - 5))) return -1;
            for (size_t q = i; q < i + r; ++q) insert(e, q);
            i += r;
        } else { insert(e, i); i++; }
    }
    if (r3ppm_enc_char(e->pm, esc) || r3ppm_enc_char(e->pm, 2)) return -1;
    r3ppm_enc_flush(e->pm);
    write_block(e, NULL, 0, 1, 0);
    balign(e);
    file_done(e);
    return e->fail ? -1 : 0;
}

static void m3e_free(m3e *e);

static void file_done(m3e *e)
{
    if (!e->fail && !e->perr && e->put && e->put(e->pctx, e->cur, e->ob, e->on)) e->perr = 1;
    e->on = 0; e->na = 0; e->acc = 0;
    e->cur++;
}

static m3e *m3e_new(int method, uint32_t dict)
{
    if (method < 3 || method > 5 || dict < (64u << 10) || dict > (4u << 20) || (dict & (dict - 1))) return NULL;
    m3e *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->method = method; e->dict = dict; e->ring = dict;
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c >> 1) ^ ((c & 1) ? 0xEDB88320u : 0);
        e->crc[i] = c;
    }
    e->dbase[0] = 0;
    for (int i = 1; i < DC; ++i) e->dbase[i] = e->dbase[i - 1] + (1u << DBITS[i - 1]);
    e->h3 = malloc((sizeof *e->h3) << H34BITS);
    e->h4 = malloc((sizeof *e->h4) << H34BITS);
    e->chh = malloc((sizeof *e->chh) << CHBITS);
    e->chp = malloc(sizeof *e->chp * (size_t)e->ring);
    if (!e->h3 || !e->h4 || !e->chh || !e->chp) { m3e_free(e); return NULL; }
    memset(e->h2, 0xff, sizeof e->h2);
    memset(e->h3, 0xff, (sizeof *e->h3) << H34BITS);
    memset(e->h4, 0xff, (sizeof *e->h4) << H34BITS);
    memset(e->chh, 0xff, (sizeof *e->chh) << CHBITS);
    e->last_mode = -1;
    return e;
}

static void m3e_free(m3e *e)
{
    if (!e) return;
    free(e->buf); free(e->h3); free(e->h4); free(e->chh); free(e->chp); free(e->ob); free(e->t);
    r3ppm_free(e->pm);
    free(e);
}

int m3e_group(int method, uint32_t dict, size_t nf, const uint8_t *const *data, const size_t *n, const int *mode,
              m3e_put_fn put, void *ctx)
{
    uint64_t total = 0;
    for (size_t i = 0; i < nf; ++i) {
        if ((mode[i] != M3_LZ && mode[i] != M3_PPM) || (mode[i] == M3_PPM && method < 4)) return -1;
        total += n[i];
    }
    if (!nf || total > M3E_MAX_GROUP) return -1;
    m3e *e = m3e_new(method, dict);
    if (!e) return -1;
    e->put = put; e->pctx = ctx;
    e->buf = malloc((size_t)total + 8);
    if (!e->buf) { m3e_free(e); return -1; }
    int rc = 0;
    for (size_t i = 0; i < nf && !rc; ++i) {
        if (n[i]) memcpy(e->buf + e->n, data[i], n[i]);
        size_t start = e->n;
        e->n += n[i];
        e->fend = e->n;
        rc = mode[i] == M3_LZ ? lz_file(e, start, i + 1 == nf) : ppm_file(e, start);
        e->last_mode = mode[i];
    }
    if (!rc) flush_block(e, 0);
    if (e->fail || e->perr || e->cur != nf) rc = -1;
    m3e_free(e);
    return rc;
}

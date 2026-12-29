/* winhelp.c - the WINHELP format plugin, version 1 (vgplugin.h): Windows Help files (.HLP, WinHelp 3.0, 3.1 and 4),
 * their internal file system decoded to its internal files, the LZ77-compressed ones (|TOPIC, |Phrases) decoded. It
 * reads no side inputs.
 *
 * THE FORMAT (as Pete Davis's and Manfred Winterhoff's descriptions of the Help file format give it). A 16-byte header:
 * the magic 0x00035F3F, the directory's offset, the first free block's (or -1) and the file's size (all 32-bit
 * little-endian; a file may be longer than it says: Claw's CLAW.HLP has 72 bytes more, kept as they are). Every internal file, the directory too, is a 9-byte FILEHEADER (its reserved space, the header
 * included; its used bytes; a flags byte) and its bytes, then unused space up to the reserved size. The directory is a
 * B+ tree ("z4": 0x293B, flags, a page size, the structure, the root page, the number of pages and levels and entries,
 * 38 bytes, then the pages): its leaf pages (an unused count, an entry count, the previous and the next leaf) hold each
 * file's name (NUL-terminated: "|SYSTEM", "|TOPIC", "|Phrases", "|bm0", ...) and the offset of its FILEHEADER; its index
 * pages lead to the first leaf. Bytes no file reserves (freed blocks) lie between them.
 *
 * COMPRESSION. |SYSTEM's header (0x036C, minor, major, a date, flags) says whether the help compiler compressed it: minor
 * above 16 and flags 4 (blocks of 4096 bytes) or 8 (2048). Then |TOPIC is blocks of that size (the last one shorter),
 * each a 12-byte header (the last and first topic links and the last topic header, as decoded positions) and an LZ77
 * stream to the block's end (mslz.h: MSLZ_HELP; the stream states no decoded size: it is all the block's bytes, padding
 * included), and |Phrases (minor above 16) is its phrase count, 0x0100, the phrases' decoded size, the count + 1
 * offsets (16-bit), then one LZ77 stream of that size. WinHelp 4's Hall compression keeps the phrases in |PhrImage
 * instead, one LZ77 stream when |PhrIndex's header (1, the phrase count, its own size, |PhrImage's decoded size and its
 * stored size) states a stored size smaller than the decoded one. Other internal files are kept as they are (bitmaps, |FONT, the
 * keyword trees: images and indexes, plain under the 12-18 line).
 *
 * CONTENT: every internal file's bytes in the container's order, |TOPIC as its blocks' headers and decoded streams,
 * |Phrases as its header, offsets and decoded phrases, a compressed |PhrImage as its decoded phrases. MEMBERS: each directory name (VG_IN_CONTENT), "|" kept: "|TOPIC",
 * "|bm12". Listing decodes |TOPIC's blocks to learn their sizes (no header states them; a block decodes in microseconds).
 *
 * RECORD LAYOUT WINHELP/1 (segrec.h: blobs, table, head, trailer magic "VGWHLP01"; no head). Segments in the container's
 * order: SR_RAW (the file header, every FILEHEADER, the directory whole, unused space, free blocks, a byte after a
 * block's last item); SR_STORED (an internal file's bytes, a |TOPIC block's header, |Phrases' header and offsets);
 * K_HELP (3): an LZ77 stream made again by mslz_encode_lit from its decoded bytes and its fixes (the segment's record
 * bytes: mslz.h), its arg where a |TOPIC block's held-out bytes are (below; 0 for |Phrases: none); SR_KEEP: a stream whose fixes
 * would be no smaller than it, kept. A |TOPIC with a block that does not decode (a cut item, a match before the start)
 * is kept whole as SR_STORED, its member the bytes as they are.
 *
 * VERSION 2 (arc-codecs2-b, 12-22; RECORD LAYOUT WINHELP/2, trailer magic "VGWHLP02"): WINHELP/1's segments, each
 * K_HELP stream's fixes against MSLZ_HELP2's predictor (the Help compiler's own tree: a 4,096-byte window and equal
 * 18-byte strings kept side by side), about half the fixes. Version 1 is unchanged and reads only its own records.
 *
 * VERSION 3 (arc-winhelp, 12-29; RECORD LAYOUT WINHELP/3, trailer magic "VGWHLP03"): no fixes, no kept streams (the
 * no-fallback ruling of 12-28). The layout is WINHELP/1's but for its coded kind K_HELP3 (3): an LZ77 stream that one of
 * the predictors of the versions before it makes with NO fix, then zeros to the stream's end. Its arg: WINHELP/1's
 * held-out places (bits 0-21), bit 24 set: MSLZ_HELP (version 1's predictor), clear: MSLZ_HELP2 (version 2's). Its record
 * bytes: one unsigned LEB128 varint Z, the number of decoded bytes at the end that are the zero padding (the Help
 * compiler filled each |TOPIC block to its end with zero bytes, which decode as literal zeros): the predictor codes the
 * first c_n - Z decoded bytes, the rest of the stream's n bytes are zeros. A stream neither predictor makes exactly, or a
 * stream kept by version 1 or 2, is a refusal of the whole file: version 3 carries every exact path of versions 1 and 2
 * (their streams with no fix, the files with nothing compressed, |TOPIC kept whole when a block does not decode: damaged
 * as shipped) and adds the padding as layout. Every real Help compiler (HCW 4.0x) stream met still differs from both
 * predictors (about 2% of its items); what HCW's tree does was found by black-box differential testing and is written
 * in the arc-winhelp report (~/Storage/tmp/gen10/archives_1221/winhelp.md); it is not complete, so real compressed files
 * are refused. record_kept: 0 (layout only).
 *
 * VERSION 4 (arc-winhelp, 12-29; RECORD LAYOUT WINHELP/4, trailer magic "VGWHLP04"): version 3 plus the Help
 * Workshop's own encoder (hcwlz.h: hcrtf.exe 4.0x's rules, found by black-box differential testing), so the files the
 * Windows 95 Help compiler wrote are made again with no fix. Kind K_HELP4 (4): arg = the held-out places (bits 0-21),
 * bits 24-25 the predictor (0 MSLZ_HELP2, 1 MSLZ_HELP, 2 hcwlz), bit 26 hcwlz's end (set: no match within 18 bytes of
 * 16,384, a |TOPIC block that is not the last; clear: of the coded data's end); record bytes: the padding count Z as in
 * WINHELP/3. Every exact path of versions 1 to 3 is kept (the same predictors, the same padding). A stream none of the
 * three makes is a refusal of the file. record_kept: 0.
 *
 * VERSION 5 (arc-winhelp2, 12-29; RECORD LAYOUT WINHELP/5, trailer magic "VGWHLP05"): version 4 plus the Help Workshop's
 * encoder with its second set of rules (hcwlz.h: hcwlz_encode5: what the compiler can read past the inserted position,
 * its held-out bytes in the tree, the type byte of a topic header record held out too, the match chosen by its compared
 * length), which makes the EA registration help files (System Shock 2, American McGee's Alice, Harry Potter Quidditch
 * World Cup, SimCity 4), Morrowind's TES Construction Set.hlp and Microsoft's HCW.HLP. Kind K_HELP5 (6): arg as
 * WINHELP/4's, bits 24-25 the predictor (0 MSLZ_HELP2, 1 MSLZ_HELP, 2 hcwlz_encode, 3 hcwlz_encode5), bit 26 the end
 * (predictors 2 and 3); bits 0-21 the held-out places, for predictor 3 counted with the type bytes of topic header records
 * held too (help_mask5); record bytes: the padding count Z. Every exact path of versions 1 to 4 is kept (their
 * predictors, their held-out places, the padding). A stream none of the four makes is a refusal of the file.
 * record_kept: 0.
 *
 * Bounds: at most VG_MAX_MEMBERS files, a directory of at most 64 MiB, an LZ77 stream's decoded bytes at most 16 times
 * its block size (|TOPIC) or SR_MAX_SEG (|Phrases). Recognised: the magic, a stated size of at most the file's, a directory
 * whose B+ tree magic reads.
 */
#include "hcwlz.h"
#include "mslz.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

enum { K_HELP = SR_CODED, K_HELP3 = SR_CODED + 1, K_HELP4 = SR_CODED + 2, K_HELP5 = SR_CODED + 3 };
#define ARG4_PRED(a) (((a) >> 24) & 3u)   /* WINHELP/4: 0 MSLZ_HELP2, 1 MSLZ_HELP, 2 the Help Workshop's encoder (hcwlz.h) */
#define ARG4_CAP (1u << 26)               /* WINHELP/4, the Help Workshop's encoder: no match within 18 of 16,384 (else of the data's end) */
#define ARG_V1 (1u << 24)   /* WINHELP/3: the segment's predictor is MSLZ_HELP (version 1's) */
enum { P_RAW = 0, P_STORED = 1, P_HELP = 2 };

typedef struct wpiece { uint64_t at, n, dn; uint32_t kind, arg, arg5; } wpiece;   /* dn: content bytes (STORED n, HELP decoded); arg: K_HELP's; arg5: help_mask5's */
typedef struct wfile { uint64_t at, reserved, used; size_t name_at, name_n; } wfile;
typedef struct wparse {
    wpiece *p;
    size_t np, capp;
    wfile *f;
    size_t nf;
    unsigned char *names;
    uint64_t *member_at;        /* each file's place in the content (file order), and its size */
    uint64_t *member_n;
    int oom;
} wparse;

static uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void wp_free(wparse *P)
{
    free(P->p); free(P->f); free(P->names); free(P->member_at); free(P->member_n);
    memset(P, 0, sizeof *P);
}

static void piece_a(wparse *P, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind, uint32_t arg)
{
    if (!n || P->oom) return;
    if (P->np == P->capp) {
        size_t c = P->capp ? P->capp * 2 : 64;
        wpiece *q = realloc(P->p, c * sizeof *q);
        if (!q) { P->oom = 1; return; }
        P->p = q;
        P->capp = c;
    }
    P->p[P->np++] = (wpiece){ at, n, dn, kind, arg, arg };
}

static void piece(wparse *P, uint64_t at, uint64_t n, uint64_t dn, uint32_t kind) { piece_a(P, at, n, dn, kind, 0); }

static int by_at(const void *a, const void *b)
{
    const wfile *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : 0;
}

#define DIR_MAX (64u << 20)
#define HELP_RATIO 16u

/* the directory's files; VG_OK or VG_ERR with err set */
static int read_dir(const vg_reader *c, uint64_t dir_at, wparse *P, uint64_t *dir_res, char *err, size_t errlen)
{
    unsigned char fh[9 + 38];
    if (dir_at > c->size || c->size - dir_at < sizeof fh || sr_rd(c, dir_at, fh, sizeof fh) != VG_OK) { sr_seterr(err, errlen, "winhelp: the directory does not read"); return VG_ERR; }
    uint64_t res = le32(fh), used = le32(fh + 4);
    const unsigned char *b = fh + 9;
    unsigned psize = le16(b + 4), root = le16(b + 26), npages = le16(b + 30), nlev = le16(b + 32);
    uint32_t nent = le32(b + 34);
    if (le16(b) != 0x293B || res < 9 + used || res > c->size - dir_at || used > DIR_MAX || used < 38 || psize < 16 ||
        nlev < 1 || nlev > 16 || root >= npages || (uint64_t)npages * psize > used - 38 || nent > VG_MAX_MEMBERS) {
        sr_seterr(err, errlen, "winhelp: the directory's B+ tree header does not read");
        return VG_ERR;
    }
    *dir_res = res;
    unsigned char *d = malloc((size_t)used);
    if (!d) { sr_seterr(err, errlen, "winhelp: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (sr_rd(c, dir_at + 9, d, (size_t)used) != VG_OK) { sr_seterr(err, errlen, "winhelp: the directory does not read"); goto done; }
    const unsigned char *pages = d + 38;
    /* down to the first leaf */
    unsigned pg = root;
    for (unsigned l = 1; l < nlev; ++l) {
        const unsigned char *q = pages + (size_t)pg * psize;
        int16_t first = (int16_t)le16(q + 4);
        if (first < 0 || (unsigned)first >= npages) { sr_seterr(err, errlen, "winhelp: an index page leads nowhere"); goto done; }
        pg = (unsigned)first;
    }
    P->f = calloc(nent ? nent : 1, sizeof *P->f);
    P->names = malloc((size_t)used);
    if (!P->f || !P->names) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
    size_t names_n = 0;
    for (unsigned seen = 0; seen < npages; ++seen) {
        const unsigned char *q = pages + (size_t)pg * psize;
        unsigned cnt = le16(q + 2);
        int16_t next = (int16_t)le16(q + 6);
        size_t p = 8;
        for (unsigned i = 0; i < cnt; ++i) {
            size_t e = p;
            while (e < psize && q[e]) ++e;
            if (e + 5 > psize || e == p || P->nf >= nent) { sr_seterr(err, errlen, "winhelp: a directory entry does not read"); goto done; }
            memcpy(P->names + names_n, q + p, e - p);
            P->f[P->nf].name_at = names_n;
            P->f[P->nf].name_n = e - p;
            P->f[P->nf].at = le32(q + e + 1);
            names_n += e - p;
            P->nf++;
            p = e + 5;
        }
        if (next < 0) break;
        if ((unsigned)next >= npages) { sr_seterr(err, errlen, "winhelp: a leaf page leads nowhere"); goto done; }
        pg = (unsigned)next;
    }
    if (P->nf != nent) { sr_seterr(err, errlen, "winhelp: the directory holds %zu files, its header says %u", P->nf, (unsigned)nent); goto done; }
    rc = VG_OK;
done:
    free(d);
    return rc;
}

static const wfile *find_file(const wparse *P, const char *name)
{
    size_t L = strlen(name);
    for (size_t i = 0; i < P->nf; ++i)
        if (P->f[i].name_n == L && memcmp(P->names + P->f[i].name_at, name, L) == 0) return &P->f[i];
    return NULL;
}

/* ---- the Help compiler's held-out bytes ----------------------------------------------------------------------------
 * It wrote each |TOPIC record's TOPICLINK head (its first 20 bytes: the record's size, the second data's size, the
 * previous and the next record, the first data's size) and a topic header record's (type 2) TOPICHEADER (the rest of
 * its first data: the browse sequence, the topic number, the scroll regions, the next topic) as literals, kept out of
 * its dictionary: it filled them in afterwards. A block's arg says where they are: bits 0-6 the held-out bytes at the
 * block's start (a record begun in an earlier block), bits 7 and up 1 + the place of the first record that begins in
 * the block (0: none); from there the records follow one another by their sizes. Only the record bytes depend on it:
 * a wrong guess costs fixes, never exactness. */
#define ARG_PREFIX_MAX 127u
#define TOPIC_DEC_MAX (256u << 20)

static void help_mask(const unsigned char *dec, size_t dn, uint32_t arg, unsigned char *lit)
{
    memset(lit, 0, dn);
    size_t pre = arg & ARG_PREFIX_MAX;
    for (size_t i = 0; i < pre && i < dn; ++i) lit[i] = 1;
    if (!(arg >> 7)) return;
    size_t r = (arg >> 7) - 1;
    for (unsigned guard = 0; r < dn && guard < 1u << 20; ++guard) {
        for (size_t i = r; i < r + 20 && i < dn; ++i) lit[i] = 1;
        if (r + 21 > dn) break;
        uint32_t bs = le32(dec + r), dl1 = le32(dec + r + 16);
        if (dec[r + 20] == 2 && dl1 > 21 && dl1 < 0x10000)
            for (size_t i = r + 21; i < r + dl1 && i < dn; ++i) lit[i] = 1;
        if (bs < 21 || bs > dn) break;
        r += bs;
    }
}

/* WINHELP 5's held-out places (hcwlz.h, rule 6'): as help_mask's, and a topic header record's type byte (the 2 after its
 * TOPICLINK head) held out with the 28 bytes after it: the compiler writes the whole first data of such a record later */
static void help_mask5(const unsigned char *dec, size_t dn, uint32_t arg, unsigned char *lit)
{
    memset(lit, 0, dn);
    size_t pre = arg & ARG_PREFIX_MAX;
    for (size_t i = 0; i < pre && i < dn; ++i) lit[i] = 1;
    if (!(arg >> 7)) return;
    size_t r = (arg >> 7) - 1;
    for (unsigned guard = 0; r < dn && guard < 1u << 20; ++guard) {
        for (size_t i = r; i < r + 20 && i < dn; ++i) lit[i] = 1;
        if (r + 21 > dn) break;
        uint32_t bs = le32(dec + r), dl1 = le32(dec + r + 16);
        if (dec[r + 20] == 2 && dl1 > 21 && dl1 < 0x10000)
            for (size_t i = r + 20; i < r + dl1 && i < dn; ++i) lit[i] = 1;
        if (bs < 21 || bs > dn) break;
        r += bs;
    }
}

/* |TOPIC's blocks as pieces (0), or 1 when one does not decode (the caller keeps the file as it is); -1 out of memory */
static int topic_pieces(const vg_reader *c, wparse *P, uint64_t at, uint64_t used, unsigned bsize)
{
    size_t nb = (size_t)((used + bsize - 1) / bsize);
    unsigned char *blk = malloc(bsize), **dec = calloc(nb ? nb : 1, sizeof *dec), *gl = NULL, *gl5 = NULL;
    size_t *dn = calloc(nb ? nb : 1, sizeof *dn), *u = calloc(nb ? nb : 1, sizeof *u), *base = calloc(nb + 1, sizeof *base);
    uint32_t *first = calloc(nb ? nb : 1, sizeof *first);
    int rc = 0;
    if (!blk || !dec || !dn || !u || !base || !first) rc = -1;
    uint64_t total = 0;
    for (size_t b = 0; b < nb && !rc; ++b) {
        uint64_t o = (uint64_t)b * bsize;
        size_t n = used - o < bsize ? (size_t)(used - o) : bsize;
        unsigned char *out = malloc((size_t)bsize * HELP_RATIO);
        if (!out) { rc = -1; break; }
        dec[b] = out;
        if (n <= 12 || sr_rd(c, at + o, blk, n) != VG_OK) { rc = 1; break; }
        first[b] = le32(blk + 4);
        if (mslz_decode_all(MSLZ_HELP, blk + 12, n - 12, out, (size_t)bsize * HELP_RATIO, &dn[b]) == SIZE_MAX) { rc = 1; break; }
        u[b] = mslz_decode(MSLZ_HELP, blk + 12, n - 12, out, dn[b]);   /* (stops before a last flag byte with no item) */
        unsigned char *fit = realloc(out, dn[b] ? dn[b] : 1);   /* (only what it holds is kept) */
        if (fit) dec[b] = fit;
        total += dn[b];
        if (total > TOPIC_DEC_MAX) { rc = 1; break; }
    }
    /* the held-out bytes: the records followed from block 0's first one by their next-record places (block << 14 |
     * 12 + offset), each head possibly running on into the next block */
    if (!rc) {
        for (size_t b = 0; b < nb; ++b) base[b + 1] = base[b] + dn[b];
        gl = calloc(base[nb] ? base[nb] : 1, 1);
        gl5 = calloc(base[nb] ? base[nb] : 1, 1);
        if (!gl || !gl5) rc = -1;
    }
    if (!rc && nb) {
        uint32_t pos = first[0];
        for (unsigned guard = 0; guard < (1u << 22); ++guard) {
            size_t b = pos >> 14, x = (pos & 0x3FFF);
            if (b >= nb || x < 12 || x - 12 >= dn[b]) break;
            size_t g = base[b] + x - 12;   /* its place in the blocks' bytes back to back */
            if (g + 21 > base[nb]) break;
            unsigned char h[21];
            for (int i = 0; i < 21; ++i) h[i] = 0;
            for (size_t i = 0; i < 21; ++i) {
                size_t q = g + i, bb = b;
                while (bb < nb && q >= base[bb + 1]) ++bb;
                h[i] = dec[bb][q - base[bb]];
            }
            for (size_t i = 0; i < 20; ++i) gl[g + i] = gl5[g + i] = 1;
            uint32_t dl1 = le32(h + 16), nxt = le32(h + 12);
            if (h[20] == 2 && dl1 > 21 && dl1 < 0x10000)
                for (size_t i = 20; i < dl1 && g + i < base[nb]; ++i) { gl5[g + i] = 1; if (i > 20) gl[g + i] = 1; }
            if (nxt == 0xFFFFFFFFu || nxt <= pos) break;
            pos = nxt;
        }
    }
    size_t np0 = P->np;
    for (size_t b = 0; b < nb && !rc; ++b) {
        uint64_t o = (uint64_t)b * bsize;
        size_t n = used - o < bsize ? (size_t)(used - o) : bsize;
        /* the arg: the held-out bytes at the start, the first record beginning in the block (its place by the walk) */
        size_t pre = 0;
        while (pre < dn[b] && pre < ARG_PREFIX_MAX && gl[base[b] + pre]) ++pre;
        size_t pre5 = 0;
        while (pre5 < dn[b] && pre5 < ARG_PREFIX_MAX && gl5[base[b] + pre5]) ++pre5;
        uint32_t arg = (uint32_t)pre, arg5 = (uint32_t)pre5;
        uint32_t f = first[b];
        if (f != 0xFFFFFFFFu && (f >> 14) == b && (f & 0x3FFF) >= 12 && (f & 0x3FFF) - 12 < dn[b]) { arg |= ((f & 0x3FFF) - 12 + 1) << 7; arg5 |= ((f & 0x3FFF) - 12 + 1) << 7; }
        piece(P, at + o, 12, 12, P_STORED);
        piece_a(P, at + o + 12, u[b], dn[b], P_HELP, arg);
        if (!P->oom) P->p[P->np - 1].arg5 = arg5;
        piece(P, at + o + 12 + u[b], n - 12 - u[b], 0, P_RAW);
    }
    for (size_t b = 0; b < nb; ++b) free(dec ? dec[b] : NULL);
    free(blk); free(dec); free(dn); free(u); free(base); free(first); free(gl); free(gl5);
    if (rc) P->np = np0;
    return P->oom ? -1 : rc;
}

/* |Phrases' pieces (0), or 1 when it is not an LZ77 one that decodes */
static int phrase_pieces(const vg_reader *c, wparse *P, uint64_t at, uint64_t used)
{
    unsigned char h[8];
    if (used < 8 || sr_rd(c, at, h, 8) != VG_OK || le16(h + 2) != 0x0100) return 1;
    uint64_t head = 8 + 2 * ((uint64_t)le16(h) + 1), dn = le32(h + 4);
    if (head >= used || dn > SR_MAX_SEG || used - head > SR_MAX_SEG) return 1;
    size_t n = (size_t)(used - head);
    unsigned char *s = malloc(n), *out = malloc(dn ? (size_t)dn : 1);
    size_t u = SIZE_MAX;
    if (s && out && sr_rd(c, at + head, s, n) == VG_OK) u = mslz_decode(MSLZ_HELP, s, n, out, (size_t)dn);
    free(s); free(out);
    if (u == SIZE_MAX || (dn && !u)) return 1;
    piece(P, at, head, head, P_STORED);
    piece(P, at + head, u, dn, P_HELP);
    piece(P, at + head + u, n - u, 0, P_RAW);
    return P->oom ? -1 : 0;
}

/* |PhrImage's pieces (Hall compression): one LZ77 stream of dn bytes (0), or 1 when it does not decode to them */
static int image_pieces(const vg_reader *c, wparse *P, uint64_t at, uint64_t used, uint64_t dn)
{
    unsigned char *s = malloc((size_t)used), *out = malloc((size_t)dn);
    size_t u = SIZE_MAX;
    if (s && out && sr_rd(c, at, s, (size_t)used) == VG_OK) u = mslz_decode(MSLZ_HELP, s, (size_t)used, out, (size_t)dn);
    free(s); free(out);
    if (u == SIZE_MAX || !u) return 1;
    piece(P, at, u, dn, P_HELP);
    piece(P, at + u, used - u, 0, P_RAW);
    return P->oom ? -1 : 0;
}

static int parse(const vg_reader *c, wparse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[16];
    if (c->size < 16 || sr_rd(c, 0, h, 16) != VG_OK || le32(h) != 0x00035F3Fu || le32(h + 12) > c->size || le32(h + 12) < 16) {
        sr_seterr(err, errlen, "winhelp: not a Windows Help file (its magic and size)");
        return VG_ERR;
    }
    uint64_t dir_at = le32(h + 4), dir_res = 0;
    if (read_dir(c, dir_at, P, &dir_res, err, errlen) != VG_OK) { wp_free(P); return VG_ERR; }
    /* every file's header; sorted by place, none overlapping another or the directory */
    for (size_t i = 0; i < P->nf; ++i) {
        unsigned char fh[9];
        wfile *f = &P->f[i];
        if (f->at > c->size || c->size - f->at < 9 || sr_rd(c, f->at, fh, 9) != VG_OK) { sr_seterr(err, errlen, "winhelp: an internal file's header does not read"); wp_free(P); return VG_ERR; }
        f->reserved = le32(fh);
        f->used = le32(fh + 4);
        if (f->reserved < 9 || f->used > f->reserved - 9 || f->reserved > c->size - f->at) { sr_seterr(err, errlen, "winhelp: an internal file does not fit its space"); wp_free(P); return VG_ERR; }
    }
    qsort(P->f, P->nf, sizeof *P->f, by_at);
    /* |SYSTEM: compressed? */
    int minor = 0, sflags = 0;
    const wfile *sy = find_file(P, "|SYSTEM");
    if (sy && sy->used >= 12) {
        unsigned char s[12];
        if (sr_rd(c, sy->at + 9, s, 12) == VG_OK && le16(s) == 0x036C) { minor = le16(s + 2); sflags = le16(s + 10); }
    }
    int compressed = minor > 16 && (sflags == 4 || sflags == 8);
    /* Hall compression (WinHelp 4): |PhrIndex states |PhrImage's decoded and stored sizes; stored smaller: LZ77 */
    uint64_t phr_dn = 0, phr_n = 0;
    const wfile *pi = find_file(P, "|PhrIndex");
    if (pi && pi->used >= 24) {
        unsigned char s[24];
        if (sr_rd(c, pi->at + 9, s, 24) == VG_OK && le32(s) == 1) { phr_dn = le32(s + 12); phr_n = le32(s + 16); }
    }
    unsigned bsize = sflags == 8 ? 2048 : 4096;
    P->member_at = malloc((P->nf ? P->nf : 1) * sizeof *P->member_at);
    P->member_n = malloc((P->nf ? P->nf : 1) * sizeof *P->member_n);
    if (!P->member_at || !P->member_n) { sr_seterr(err, errlen, "winhelp: out of memory"); wp_free(P); return VG_ERR; }
    uint64_t pos = 0, content = 0;
    int dir_done = 0;
    piece(P, 0, 16, 0, P_RAW);
    pos = 16;
    for (size_t i = 0; i <= P->nf; ++i) {
        /* the directory, where it lies among the files */
        if (!dir_done && (i == P->nf || P->f[i].at > dir_at)) {
            if (dir_at < pos) break;
            piece(P, pos, dir_at - pos, 0, P_RAW);
            piece(P, dir_at, dir_res, 0, P_RAW);
            pos = dir_at + dir_res;
            dir_done = 1;
        }
        if (i == P->nf) break;
        wfile *f = &P->f[i];
        if (f->at < pos) {
            /* two names of one file: the same bytes */
            if (i && f->at == P->f[i - 1].at) { P->member_at[i] = P->member_at[i - 1]; P->member_n[i] = P->member_n[i - 1]; continue; }
            break;
        }
        piece(P, pos, f->at - pos, 0, P_RAW);
        piece(P, f->at, 9, 0, P_RAW);
        uint64_t d = f->at + 9;
        size_t np0 = P->np;
        int r = 1;
        if (compressed && f->name_n == 6 && memcmp(P->names + f->name_at, "|TOPIC", 6) == 0) r = topic_pieces(c, P, d, f->used, bsize);
        else if (minor > 16 && f->name_n == 8 && memcmp(P->names + f->name_at, "|Phrases", 8) == 0) r = phrase_pieces(c, P, d, f->used);
        else if (f->name_n == 9 && memcmp(P->names + f->name_at, "|PhrImage", 9) == 0 && phr_n == f->used && phr_n < phr_dn && phr_dn <= SR_MAX_SEG)
            r = image_pieces(c, P, d, f->used, phr_dn);
        if (r < 0) P->oom = 1;
        if (r) piece(P, d, f->used, f->used, P_STORED);
        uint64_t mn = 0;
        for (size_t k = np0; k < P->np; ++k) mn += P->p[k].kind == P_RAW ? 0 : P->p[k].dn;
        P->member_at[i] = content;
        P->member_n[i] = mn;
        content += mn;
        piece(P, d + f->used, f->reserved - 9 - f->used, 0, P_RAW);
        pos = f->at + f->reserved;
    }
    if (!dir_done || pos > c->size) { sr_seterr(err, errlen, "winhelp: internal files overlap"); wp_free(P); return VG_ERR; }
    piece(P, pos, c->size - pos, 0, P_RAW);
    if (P->oom) { sr_seterr(err, errlen, "winhelp: out of memory"); wp_free(P); return VG_ERR; }
    return VG_OK;
}

/* ---- segments ------------------------------------------------------------------------------------------------------ */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_HELP || (s->arg >> 7) > 0x4000) { sr_seterr(err, errlen, "winhelp: a segment's kind or arg is not WINHELP/1's"); return VG_ERR; }
    return VG_OK;
}

static int gen_f(int fmt, void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                 unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    unsigned char *lit = NULL;
    if (s->arg && !(lit = malloc(s->c_n ? (size_t)s->c_n : 1))) { sr_seterr(err, errlen, "winhelp: out of memory"); return VG_ERR; }
    if (lit) help_mask(content, (size_t)s->c_n, s->arg, lit);
    size_t m = mslz_encode_lit(state, fmt, content, lit, (size_t)s->c_n, s->r_n ? rec : NULL, (size_t)s->r_n, out, (size_t)s->n);
    free(lit);
    if (m != s->n) { sr_seterr(err, errlen, "winhelp: an LZ77 stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static void *g_new(const unsigned char *h, size_t hn, char *err, size_t errlen)
{
    (void)h;
    if (hn) { sr_seterr(err, errlen, "winhelp: the record's head does not read"); return NULL; }
    mslz *w = mslz_new();
    if (!w) sr_seterr(err, errlen, "winhelp: out of memory");
    return w;
}

static void g_free(void *s) { mslz_free(s); }

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{ return gen_f(MSLZ_HELP, state, src, i, s, content, rec, out, err, errlen); }
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{ return gen_f(MSLZ_HELP2, state, src, i, s, content, rec, out, err, errlen); }

/* WINHELP/3: the record bytes' padding count */
static int pad_read(const unsigned char *rec, uint64_t r_n, uint64_t c_n, uint64_t *z)
{
    uint64_t v = 0;
    size_t i = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (i >= r_n) return -1;
        unsigned char x = rec[i++];
        v |= (uint64_t)(x & 0x7F) << sh;
        if (!(x & 0x80)) break;
        if (sh == 63) return -1;
    }
    if (i != r_n || v > c_n) return -1;
    *z = v;
    return 0;
}

static size_t pad_put(unsigned char *o, uint64_t v)
{
    size_t n = 0;
    do { unsigned char x = v & 0x7F; v >>= 7; o[n++] = x | (v ? 0x80 : 0); } while (v);
    return n;
}

static int g_check3(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_HELP3 || (s->arg & 0x3FFFFFu) >> 7 > 0x4000 || (s->arg & ~(0x3FFFFFu | ARG_V1)) || s->r_n < 1 || s->r_n > 10) {
        sr_seterr(err, errlen, "winhelp: a segment's kind or arg is not WINHELP/3's");
        return VG_ERR;
    }
    return VG_OK;
}

/* the stream of segment s again: its predictor's stream of the first c_n - Z decoded bytes, zeros to n */
static size_t gen3_make(mslz *w, uint32_t arg, const unsigned char *content, uint64_t c_n, uint64_t z, unsigned char *out, uint64_t n)
{
    size_t k = (size_t)(c_n - z);
    uint32_t hold = arg & 0x3FFFFFu;
    unsigned char *lit = NULL;
    if (hold) {
        if (!(lit = malloc(c_n ? (size_t)c_n : 1))) return SIZE_MAX;
        help_mask(content, (size_t)c_n, hold, lit);
    }
    size_t m = mslz_encode_lit(w, arg & ARG_V1 ? MSLZ_HELP : MSLZ_HELP2, content, lit, k, NULL, 0, out, (size_t)n);
    free(lit);
    if (m == SIZE_MAX || m > n) return SIZE_MAX;
    memset(out + m, 0, (size_t)(n - m));
    return m;
}

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    uint64_t z;
    if (pad_read(rec, s->r_n, s->c_n, &z) != 0) { sr_seterr(err, errlen, "winhelp: a stream's padding count does not read"); return VG_ERR; }
    if (gen3_make(state, s->arg, content, s->c_n, z, out, s->n) == SIZE_MAX) { sr_seterr(err, errlen, "winhelp: an LZ77 stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static int g_check4(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_HELP4 || (s->arg & 0x3FFFFFu) >> 7 > 0x4000 || ARG4_PRED(s->arg) > 2 || (s->arg & ~(0x3FFFFFu | (3u << 24) | ARG4_CAP)) ||
        (ARG4_PRED(s->arg) != 2 && (s->arg & ARG4_CAP)) || s->r_n < 1 || s->r_n > 10) {
        sr_seterr(err, errlen, "winhelp: a segment's kind or arg is not WINHELP/4's");
        return VG_ERR;
    }
    return VG_OK;
}

static size_t gen4_make(mslz *w, uint32_t arg, const unsigned char *content, uint64_t c_n, uint64_t z, unsigned char *out, uint64_t n)
{
    unsigned pred = ARG4_PRED(arg);
    if (pred != 2) return gen3_make(w, (arg & 0x3FFFFFu) | (pred == 1 ? ARG_V1 : 0), content, c_n, z, out, n);
    size_t k = (size_t)(c_n - z);
    uint32_t hold = arg & 0x3FFFFFu;
    unsigned char *lit = NULL;
    if (hold) {
        if (!(lit = malloc(c_n ? (size_t)c_n : 1))) return SIZE_MAX;
        help_mask(content, (size_t)c_n, hold, lit);
    }
    size_t m = hcwlz_encode(content, lit, k, arg & ARG4_CAP ? 16384 : k, out, (size_t)n);
    free(lit);
    if (m == SIZE_MAX || m > n) return SIZE_MAX;
    memset(out + m, 0, (size_t)(n - m));
    return m;
}

static int gen4(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    uint64_t z;
    if (pad_read(rec, s->r_n, s->c_n, &z) != 0) { sr_seterr(err, errlen, "winhelp: a stream's padding count does not read"); return VG_ERR; }
    if (gen4_make(state, s->arg, content, s->c_n, z, out, s->n) == SIZE_MAX) { sr_seterr(err, errlen, "winhelp: an LZ77 stream is not made again"); return VG_ERR; }
    return VG_OK;
}

/* ---- WINHELP/5 ---- */
static int g_check5(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_HELP5 || (s->arg & 0x3FFFFFu) >> 7 > 0x4000 || (s->arg & ~(0x3FFFFFu | (3u << 24) | ARG4_CAP)) ||
        (ARG4_PRED(s->arg) < 2 && (s->arg & ARG4_CAP)) || s->r_n < 1 || s->r_n > 10) {
        sr_seterr(err, errlen, "winhelp: a segment's kind or arg is not WINHELP/5's");
        return VG_ERR;
    }
    return VG_OK;
}

static size_t gen5_make(mslz *w, uint32_t arg, const unsigned char *content, uint64_t c_n, uint64_t z, unsigned char *out, uint64_t n)
{
    if (ARG4_PRED(arg) != 3) return gen4_make(w, arg, content, c_n, z, out, n);
    size_t k = (size_t)(c_n - z);
    uint32_t hold = arg & 0x3FFFFFu;
    unsigned char *lit = NULL;
    if (hold) {
        if (!(lit = malloc(c_n ? (size_t)c_n : 1))) return SIZE_MAX;
        help_mask5(content, (size_t)c_n, hold, lit);
    }
    size_t m = hcwlz_encode5(content, lit, k, arg & ARG4_CAP ? 16384 : k, out, (size_t)n);
    free(lit);
    if (m == SIZE_MAX || m > n) return SIZE_MAX;
    memset(out + m, 0, (size_t)(n - m));
    return m;
}

static int gen5(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)src; (void)i;
    uint64_t z;
    if (pad_read(rec, s->r_n, s->c_n, &z) != 0) { sr_seterr(err, errlen, "winhelp: a stream's padding count does not read"); return VG_ERR; }
    if (gen5_make(state, s->arg, content, s->c_n, z, out, s->n) == SIZE_MAX) { sr_seterr(err, errlen, "winhelp: an LZ77 stream is not made again"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { "winhelp", { 'V', 'G', 'W', 'H', 'L', 'P', '0', '1' }, 1, gen, g_new, g_free, g_check };
static const sr_plugin SP2 = { "winhelp", { 'V', 'G', 'W', 'H', 'L', 'P', '0', '2' }, 1, gen2, g_new, g_free, g_check };
static const sr_plugin SP3 = { "winhelp", { 'V', 'G', 'W', 'H', 'L', 'P', '0', '3' }, 2, gen3, g_new, g_free, g_check3 };
static const sr_plugin SP4 = { "winhelp", { 'V', 'G', 'W', 'H', 'L', 'P', '0', '4' }, 3, gen4, g_new, g_free, g_check4 };
static const sr_plugin SP5 = { "winhelp", { 'V', 'G', 'W', 'H', 'L', 'P', '0', '5' }, 4, gen5, g_new, g_free, g_check5 };

static int winhelp_recognise(const vg_reader *c)
{
    unsigned char h[16], b[2];
    if (c->size < 16 + 9 + 38 || sr_rd(c, 0, h, 16) != VG_OK || le32(h) != 0x00035F3Fu || le32(h + 12) > c->size || le32(h + 12) < 16) return 0;
    uint64_t d = le32(h + 4);
    return d <= c->size - 9 - 38 && sr_rd(c, d + 9, b, 2) == VG_OK && le16(b) == 0x293B;
}

static int winhelp_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    wparse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
    for (size_t i = 0; i < P.nf; ++i)
        if (sr_list_add(l, P.names + P.f[i].name_at, P.f[i].name_n, P.member_at[i], P.member_n[i], err, errlen) != VG_OK) goto done;
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    wp_free(&P);
    return rc;
}

static int winhelp_decode_v(const sr_plugin *SPv, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    const int fmt = SPv == &SP2 ? MSLZ_HELP2 : MSLZ_HELP;
    wparse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    uint64_t made = 0, fixed = 0, kept = 0, fixbytes = 0;
    unsigned char *src = NULL, *dec = NULL;
    sr_build *b = sr_build_new(SPv, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    for (size_t i = 0; i < P.np; ++i) {
        const wpiece *p = &P.p[i];
        if (p->kind == P_RAW) { if (sr_raw(b, c, p->at, p->n, err, errlen) != VG_OK) goto done; continue; }
        if (p->kind == P_STORED) { if (sr_stored(b, c, p->at, p->n, err, errlen) != VG_OK) goto done; continue; }
        free(src); free(dec);
        src = malloc((size_t)p->n);
        dec = malloc(p->dn ? (size_t)p->dn : 1);
        if (!src || !dec) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
        if (sr_rd(c, p->at, src, (size_t)p->n) != VG_OK || mslz_decode(MSLZ_HELP, src, (size_t)p->n, dec, (size_t)p->dn) != p->n) {
            sr_seterr(err, errlen, "winhelp: an LZ77 stream no longer decodes");
            goto done;
        }
        unsigned char *fix = NULL, *lit = NULL;
        size_t nfix = 0, used = 0;
        if (p->arg) {
            if (!(lit = malloc(p->dn ? (size_t)p->dn : 1))) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
            help_mask(dec, (size_t)p->dn, p->arg, lit);
        }
        int f = mslz_fixes_lit(sr_build_state(b), fmt, src, (size_t)p->n, dec, lit, (size_t)p->dn, &fix, &nfix, &used);
        free(lit);
        if (f == -2) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
        int none = f == 0 && nfix == 2 && fix[0] == 0 && fix[1] == 0, r = 0;
        if (f == 0 && used == p->n && nfix < p->n) {
            r = sr_check(b, sr_build_count(b), K_HELP, p->arg, src, p->n, dec, p->dn, none ? NULL : fix, none ? 0 : nfix, err, errlen);
            if (r < 0) { free(fix); goto done; }
        }
        if (r) {
            if (sr_put(b, K_HELP, p->arg, p->n, dec, p->dn, none ? NULL : fix, none ? 0 : nfix, err, errlen) != VG_OK) { free(fix); goto done; }
            if (none) ++made; else { ++fixed; fixbytes += nfix; }
        } else {
            if (sr_keep(b, src, p->n, dec, p->dn, err, errlen) != VG_OK) { free(fix); goto done; }
            ++kept;
        }
        free(fix);
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "winhelp: %zu files; LZ77 streams: %llu made again, %llu with fixes, %llu kept; fixes %llu bytes", P.nf,
                  (unsigned long long)made, (unsigned long long)fixed, (unsigned long long)kept, (unsigned long long)fixbytes);
done:
    free(src); free(dec);
    sr_build_free(b);
    wp_free(&P);
    return rc;
}

/* ---- WINHELP 3: exact or refused ---------------------------------------------------------------------------------- */

/* The predictor and padding that make the stream src[0, n) from dec[0, dn) with no fix: 0 (*arg, *z set), 1 none does,
 * -1 out of memory. Tries version 2's predictor, then version 1's. The padding: the Help compiler's stream ends after an
 * item and zeros follow to the block's end, so the coded part ends at an item whose end leaves only zero bytes; those
 * item ends are the candidates, the earliest first, at most PAD_TRIES of them (the predictors code a run of real zeros
 * as matches, so the real end is among the first; a stream whose end is past them is refused, never misread). */
#define PAD_TRIES 64
static int v_find(int ver, mslz *w, const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, uint32_t hold, uint32_t hold5, uint32_t *arg, uint64_t *z)
{
    size_t nz = n;   /* the stream's bytes up to its last nonzero one */
    while (nz && src[nz - 1] == 0) --nz;
    /* the decoded places at which an item ends at or past nz (and the end itself) */
    size_t cand[PAD_TRIES + 1], nc = 0, p = 0, k = 0;
    unsigned flags = 0;
    int bit = 8;
    if (nz == 0) cand[nc++] = 0;
    while (k < dn && p < n && nc < PAD_TRIES) {
        if (bit == 8) { flags = src[p++]; bit = 0; if (p >= n) break; }
        if ((flags >> bit++) & 1) { if (n - p < 2) break; unsigned code = src[p] | (unsigned)src[p + 1] << 8; p += 2; k += (code >> 12) + 3; }
        else { p++; k++; }
        if (k > dn) k = dn;
        if (p >= nz && (nc == 0 || cand[nc - 1] != k)) cand[nc++] = k;
    }
    if (nc == 0 || cand[nc - 1] != dn) cand[nc++] = dn;
    unsigned char *out = malloc(n ? n : 1);
    if (!out) return -1;
    int rc = 1;
    /* version 3: MSLZ_HELP2, MSLZ_HELP; version 4: the Help Workshop's encoder (its end at the data or at 16,384) first, then
     * those; version 5: the encoder's second rules (with their held-out places), then version 4's */
    static const uint32_t a3[] = { 0, ARG_V1 }, a4[] = { 2u << 24, (2u << 24) | ARG4_CAP, 0, 1u << 24 },
                          a5[] = { 3u << 24, (3u << 24) | ARG4_CAP, 2u << 24, (2u << 24) | ARG4_CAP, 0, 1u << 24 };
    const uint32_t *as = ver == 5 ? a5 : ver == 4 ? a4 : a3;
    int na = ver == 5 ? 6 : ver == 4 ? 4 : 2;
    for (int v = 0; v < na && rc == 1; ++v) {
        uint32_t a = (ARG4_PRED(as[v]) == 3 && ver == 5 ? hold5 : hold) | as[v];
        for (size_t c = 0; c < nc && rc == 1; ++c) {
            size_t m = ver == 5 ? gen5_make(w, a, dec, dn, dn - cand[c], out, n) : ver == 4 ? gen4_make(w, a, dec, dn, dn - cand[c], out, n) : gen3_make(w, a, dec, dn, dn - cand[c], out, n);
            if (m != SIZE_MAX && memcmp(out, src, n) == 0) { *arg = a; *z = dn - cand[c]; rc = 0; }
        }
    }
    free(out);
    return rc;
}

static int winhelp_exact_decode(int ver, const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    wparse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    const uint32_t kind = ver == 5 ? K_HELP5 : ver == 4 ? K_HELP4 : K_HELP3;
    uint64_t made = 0, padded = 0, v1 = 0, idx = 0, hcw = 0, hcw4 = 0;
    unsigned char *src = NULL, *dec = NULL;
    sr_build *b = sr_build_new(ver == 5 ? &SP5 : ver == 4 ? &SP4 : &SP3, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    for (size_t i = 0; i < P.np; ++i) {
        const wpiece *p = &P.p[i];
        if (p->kind == P_RAW) { if (sr_raw(b, c, p->at, p->n, err, errlen) != VG_OK) goto done; continue; }
        if (p->kind == P_STORED) { if (sr_stored(b, c, p->at, p->n, err, errlen) != VG_OK) goto done; continue; }
        free(src); free(dec);
        src = malloc((size_t)p->n);
        dec = malloc(p->dn ? (size_t)p->dn : 1);
        if (!src || !dec) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
        if (sr_rd(c, p->at, src, (size_t)p->n) != VG_OK || mslz_decode(MSLZ_HELP, src, (size_t)p->n, dec, (size_t)p->dn) != p->n) {
            sr_seterr(err, errlen, "winhelp: an LZ77 stream no longer decodes");
            goto done;
        }
        uint32_t arg = 0;
        uint64_t z = 0;
        int f = v_find(ver, sr_build_state(b), src, (size_t)p->n, dec, (size_t)p->dn, p->arg, p->arg5, &arg, &z);
        if (f < 0) { sr_seterr(err, errlen, "winhelp: out of memory"); goto done; }
        if (f) {
            sr_seterr(err, errlen, "winhelp: LZ77 stream %llu (at %llu, %llu bytes) is not one the Help compiler's model makes exactly (WINHELP %d keeps no fixes): refused",
                      (unsigned long long)idx, (unsigned long long)p->at, (unsigned long long)p->n, ver);
            goto done;
        }
        unsigned char rb[10];
        size_t rn = pad_put(rb, z);
        int r = sr_check(b, sr_build_count(b), kind, arg, src, p->n, dec, p->dn, rb, rn, err, errlen);
        if (r < 0) goto done;
        if (r == 0) { sr_seterr(err, errlen, "winhelp: LZ77 stream %llu is not made again from its record: refused", (unsigned long long)idx); goto done; }
        if (sr_put(b, kind, arg, p->n, dec, p->dn, rb, rn, err, errlen) != VG_OK) goto done;
        ++made; idx++;
        if (z) ++padded;
        if (ver >= 4 ? ARG4_PRED(arg) == 1 : (arg & ARG_V1) != 0) ++v1;
        if (ver >= 4 && ARG4_PRED(arg) >= 2) ++hcw;
        if (ver == 5 && ARG4_PRED(arg) == 2) ++hcw4;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK && ver == 5)
        sr_seterr(err, errlen, "winhelp: %zu files; LZ77 streams: %llu made again exactly (%llu by the Help Workshop's encoder, %llu of them by its first rules, %llu by version 1's predictor, %llu with padding), 0 fixes, 0 kept",
                  P.nf, (unsigned long long)made, (unsigned long long)hcw, (unsigned long long)hcw4, (unsigned long long)v1, (unsigned long long)padded);
    else if (rc == VG_OK && ver == 4)
        sr_seterr(err, errlen, "winhelp: %zu files; LZ77 streams: %llu made again exactly (%llu by the Help Workshop's encoder, %llu by version 1's predictor, %llu with padding), 0 fixes, 0 kept",
                  P.nf, (unsigned long long)made, (unsigned long long)hcw, (unsigned long long)v1, (unsigned long long)padded);
    else if (rc == VG_OK)
        sr_seterr(err, errlen, "winhelp: %zu files; LZ77 streams: %llu made again exactly (%llu by version 1's predictor, %llu with padding), 0 fixes, 0 kept",
                  P.nf, (unsigned long long)made, (unsigned long long)v1, (unsigned long long)padded);
done:
    free(src); free(dec);
    sr_build_free(b);
    wp_free(&P);
    return rc;
}
static int winhelp3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return winhelp_exact_decode(3, c, content, record, err, errlen); }
static int winhelp4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return winhelp_exact_decode(4, c, content, record, err, errlen); }
static int winhelp5_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return winhelp_exact_decode(5, c, content, record, err, errlen); }
static uint64_t winhelp5_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP5, content, record, err, errlen); }
static void *winhelp5_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP5, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "winhelp: a WINHELP/5 record keeps no stream"); return NULL; }
    return e;
}
static uint64_t winhelp4_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP4, content, record, err, errlen); }
static void *winhelp4_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP4, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "winhelp: a WINHELP/4 record keeps no stream"); return NULL; }
    return e;
}
static uint64_t winhelp3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP3, content, record, err, errlen); }
static void *winhelp3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    sr_enc *e = sr_enc_open(&SP3, content, record, err, errlen);
    if (e && sr_enc_kept(e)) { sr_enc_close(e); sr_seterr(err, errlen, "winhelp: a WINHELP/3 record keeps no stream"); return NULL; }
    return e;
}

static int winhelp_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return winhelp_decode_v(&SP, c, content, record, err, errlen); }
static int winhelp2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return winhelp_decode_v(&SP2, c, content, record, err, errlen); }
static uint64_t winhelp2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP2, content, record, err, errlen); }
static void *winhelp2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP2, content, record, err, errlen); }
static uint64_t winhelp_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *winhelp_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int winhelp_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void winhelp_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs2 (12-22): Windows Help files ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t winhelp_record_kept(const vg_reader *record);
static uint64_t winhelp2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_winhelp = {
    VG_PLUGIN_ABI, "WINHELP", 1,
    "Windows Help file (.HLP): its internal files, |TOPIC and |Phrases LZ77-decoded and made again from fixes; record WINHELP/1",
    winhelp_recognise, winhelp_list, winhelp_decode, winhelp_encoded_size, winhelp_encoder_open, winhelp_encode, winhelp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = winhelp_record_kept
};

/* ---- arc-codecs2-b (12-22): WINHELP 2, the Help compiler's own tree ---- */
const vg_plugin vg_plugin_winhelp2 = {
    VG_PLUGIN_ABI, "WINHELP", 2,
    "Windows Help file (.HLP): as WINHELP 1, its LZ77 streams predicted by the Help compiler's own tree (mslz.h: MSLZ_HELP2); record WINHELP/2",
    winhelp_recognise, winhelp_list, winhelp2_decode, winhelp2_encoded_size, winhelp2_encoder_open, winhelp_encode, winhelp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = winhelp2_record_kept
};

/* ---- arc-winhelp (12-29): WINHELP 3, exact or refused ---- */
static uint64_t winhelp3_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_winhelp3 = {
    VG_PLUGIN_ABI, "WINHELP", 3,
    "Windows Help file (.HLP): as WINHELP 2, each LZ77 stream made again by version 1's or 2's predictor with no fix (the |TOPIC padding as layout), else refused; record WINHELP/3",
    winhelp_recognise, winhelp_list, winhelp3_decode, winhelp3_encoded_size, winhelp3_encoder_open, winhelp_encode, winhelp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = winhelp3_record_kept
};

/* ---- arc-winhelp (12-29): WINHELP 4, the Help Workshop's own encoder ---- */
static uint64_t winhelp4_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_winhelp4 = {
    VG_PLUGIN_ABI, "WINHELP", 4,
    "Windows Help file (.HLP): as WINHELP 3, each LZ77 stream made again with no fix by the Help Workshop's encoder (hcwlz.h) or version 1's or 2's predictor, else refused; record WINHELP/4",
    winhelp_recognise, winhelp_list, winhelp4_decode, winhelp4_encoded_size, winhelp4_encoder_open, winhelp_encode, winhelp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = winhelp4_record_kept
};

/* ---- arc-winhelp2 (12-29): WINHELP 5, the Help Workshop's encoder with its second rules ---- */
static uint64_t winhelp5_record_kept(const vg_reader *record);
const vg_plugin vg_plugin_winhelp5 = {
    VG_PLUGIN_ABI, "WINHELP", 5,
    "Windows Help file (.HLP): as WINHELP 4, each LZ77 stream made again with no fix by the Help Workshop's encoder with its second rules (hcwlz.h: hcwlz_encode5), its first, or version 1's or 2's predictor, else refused; record WINHELP/5",
    winhelp_recognise, winhelp_list, winhelp5_decode, winhelp5_encoded_size, winhelp5_encoder_open, winhelp_encode, winhelp_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = winhelp5_record_kept
};

/* ---- record_kept (vgplugin.h): a K_HELP segment keeps the stream's fixes against the predictor (corrections); SR_KEEP
 * keeps its bytes ---- */
static uint64_t winhelp_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 0, NULL); }
static uint64_t winhelp2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }

/* WINHELP/3: its coded segments hold the padding count only (layout); a record whose counts do not read is not one */
static uint64_t kept3(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    unsigned char b[10];
    uint64_t z;
    if (s->r_n < 1 || s->r_n > sizeof b || sr_rd(record, s->r_at, b, (size_t)s->r_n) != VG_OK || pad_read(b, s->r_n, s->c_n, &z) != 0) return UINT64_MAX;
    return 0;
}
static uint64_t winhelp3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 0, kept3); }
static uint64_t winhelp4_record_kept(const vg_reader *record) { return sr_record_kept(&SP4, record, 0, kept3); }
static uint64_t winhelp5_record_kept(const vg_reader *record) { return sr_record_kept(&SP5, record, 0, kept3); }

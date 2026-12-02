/* zsdec.h - a zstd decoder of our own, written from the format's specification (RFC 8878, "Zstandard Compression and the
 * 'application/zstd' Media Type"): frames, raw, RLE and compressed blocks, Huffman-coded literals (one stream or four, a
 * new tree or the last one), FSE-coded sequences (predefined, RLE, sent or repeated tables), repeat offsets, a window of up
 * to ZSD_WINDOW_MAX, dictionaries (the zstd dictionary format, or raw content) and the content checksum (XXH64, from its
 * specification). It also reads a compressed block to its PARTS, as sent (zsmodel.c keeps what its predictions miss).
 *
 * Every count, size and offset it reads is checked before it is used: on any bytes it refuses (returns -1, err set) and
 * never reads or writes out of bounds, loops without end or allocates without bound. Plain C11, no global state. */
#ifndef VG_ZSDEC_H
#define VG_ZSDEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZSD_WINDOW_MAX (1u << 27)          /* a frame's window, at most (and a single-segment frame's content) */
#define ZSD_BLOCK_MAX (128u << 10)
#define ZSD_DICT_MAX (64u << 20)

/* ---- XXH64 (the frame checksum's hash: Yann Collet's xxHash, 64-bit, written from its specification) ---------------- */
typedef struct zsd_xxh64 { uint64_t v[4], total; unsigned char buf[32]; unsigned nbuf; uint64_t seed; } zsd_xxh64;
void zsd_xxh64_init(zsd_xxh64 *h, uint64_t seed);
void zsd_xxh64_update(zsd_xxh64 *h, const void *p, size_t n);
uint64_t zsd_xxh64_digest(const zsd_xxh64 *h);
uint64_t zsd_xxh64_of(const void *p, size_t n, uint64_t seed);

/* ---- entropy tables ------------------------------------------------------------------------------------------------ */

/* an FSE decoding table: per state its symbol, its bits and the state they lead from */
typedef struct zsd_fse { uint16_t sym[512]; uint8_t nb[512]; uint16_t base[512]; unsigned log; int ok; } zsd_fse;
/* a Huffman decoding table (from a tree's weights) */
typedef struct zsd_huf { uint8_t sym[2048], nb[2048]; uint8_t w[256]; unsigned maxbits, nsym; int ok; } zsd_huf;

/* what a frame's blocks carry from one to the next (and a dictionary gives the first) */
typedef struct zsd_ent {
    zsd_huf huf;
    zsd_fse ll, of, ml;
    uint32_t rep[3];
} zsd_ent;

/* FSE normalized counts at src[0, n): their symbols' counts (-1: below one), the largest symbol and the accuracy log.
 * Returns the bytes they take, or 0: not counts of at most max_sym symbols and max_log. */
size_t zsd_read_ncount(const unsigned char *src, size_t n, short *norm, unsigned *max_sym, unsigned *log, unsigned max_log, unsigned max_sym_in);
/* an FSE decoding table from normalized counts; 0 or -1 */
int zsd_fse_build(zsd_fse *t, const short *norm, unsigned max_sym, unsigned log);
/* a Huffman tree's description at src[0, n): its weights into h (and the table). Returns the bytes it takes, or 0. */
size_t zsd_read_huf(zsd_huf *h, const unsigned char *src, size_t n);

/* the sequences' code tables (RFC 8878: literal length and match length baselines and extra bits) and the predefined
 * distributions (k: 0 LL, 1 OF, 2 ML) */
void zsd_code_tables(const uint32_t **llb, const uint8_t **llbits, const uint32_t **mlb, const uint8_t **mlbits);
const short *zsd_default_norm(int k, unsigned *max, unsigned *log);
/* a Huffman table from weights w[0, nw) (the last implied); 0 or -1 */
int zsd_huf_from_weights(zsd_huf *h, const uint8_t *w, unsigned nw);

/* ---- a dictionary ---------------------------------------------------------------------------------------------- */
typedef struct zsd_dict {
    const unsigned char *content;          /* its content (a raw dictionary: all of it) */
    size_t ncontent;
    uint32_t id;                           /* 0: raw content */
    zsd_ent ent;                           /* its tables (has_tables) and repeat offsets (1, 4, 8 for raw content) */
    int has_tables;
    size_t tables_n;                       /* where its content begins */
    short norm[3][64];                     /* its LL, OF and ML tables' normalized counts */
    unsigned nmax[3], nlog[3];
} zsd_dict;
/* p[0, n) as a dictionary (p must outlive d). 0, or -1: a zstd dictionary that does not read */
int zsd_dict_load(zsd_dict *d, const unsigned char *p, size_t n);

/* ---- a compressed block's parts ---------------------------------------------------------------------------------- */

/* a sequence as sent: literal length, match length (3 or more), offset value (1-3: a repeat code, else the offset + 3) */
typedef struct zsd_seq { uint32_t ll, ml, ov; } zsd_seq;

typedef struct zsd_parts {
    unsigned lit_type, lit_hsize, lit_streams;  /* 0 raw, 1 RLE, 2 Huffman, 3 Huffman with the last tree; header bytes; 1 or 4 */
    size_t lit_n, lit_section;                  /* the literals' count; the section's bytes */
    size_t desc_at, desc_n;                     /* (type 2) the tree's description in the block */
    size_t nseq;
    unsigned nseq_bytes, modes[3];              /* LL, OF, ML: 0 predefined, 1 RLE, 2 FSE, 3 the last block's */
    size_t tab_at[3], tab_n[3];                 /* each one's normalized counts (FSE) or symbol (RLE) in the block */
    size_t seq_at;                              /* where the bitstream begins */
    uint32_t state0[3];                         /* the states the LL, OF and ML streams start in */
    uint32_t statez[3];                         /* and the states they are in at the last sequence */
} zsd_parts;

/* A compressed block's body b[0, n) against the tables e (updated as the block leaves them): its parts, its literals
 * (lits: room for ZSD_BLOCK_MAX) and its sequences (room for cap). 0, or -1 (err). */
int zsd_block_parts(zsd_ent *e, const unsigned char *b, size_t n, zsd_parts *p, unsigned char *lits, zsd_seq *seq, size_t cap,
                    char *err, size_t errlen);

/* ---- frames ---------------------------------------------------------------------------------------------------- */

typedef struct zsd_head {
    size_t hn;                             /* the header's bytes */
    unsigned fhd;
    int single, checksum, has_size;
    uint32_t dict_id;
    uint64_t window, size;                 /* size: the content's, when has_size */
} zsd_head;
/* a frame header at f[0, n) (at least its first 18 bytes or all there are). 0, or -1 */
int zsd_head_read(const unsigned char *f, size_t n, zsd_head *h);

typedef int (*zsd_read_fn)(void *ctx, uint64_t at, void *buf, size_t n);   /* 0: read */
typedef int (*zsd_sink_fn)(void *ctx, const unsigned char *p, size_t n);   /* 0: go on */

/* Decodes the frame at [at, at + avail) of a reader, its content to sink (dict: its dictionary or NULL; a frame that
 * names another refuses). *used: the frame's bytes; *produced: its content's. 0; 1: the sink stopped it; -1 (err). */
int zsd_frame(zsd_read_fn rd, void *rctx, uint64_t at, uint64_t avail, const zsd_dict *dict, zsd_sink_fn sink, void *sctx,
              uint64_t *used, uint64_t *produced, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_ZSDEC_H */

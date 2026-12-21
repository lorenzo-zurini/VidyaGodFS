/* scicomp.h - the compression of Sierra's SCI resource volumes (RESOURCE.000 ... 0nn), for the plugins that hold them
 * (SCIVOL). Our own code, from the format as the SCI specifications and the volumes themselves show it.
 *
 *   LZW (SCI0's method 1)   codes taken from each byte's lowest bit up, 9 bits wide at the start, 12 at most. 256 resets
 *                           the dictionary (back to 9 bits), 257 ends the stream; new entries from 258. After each code
 *                           the decoder widens the codes once the next entry would pass the widest code of this width
 *                           (late: the code that fills a width is still sent narrow), then adds the entry (the string
 *                           just made and the first byte of the next). A full dictionary (4096 entries) takes no more.
 *   LZW1 (SCI1's COMP3)     codes taken from each byte's highest bit down, 9 to 12 bits, 256 reset, 257 end, entries from
 *                           258 (the previous string and the first byte of this one). The width grows as soon as the
 *                           next entry number reaches the widest code of the width (early, one code before LZW's).
 *   HUFFMAN (SCI0's method 2) the stream carries its tree: a node count, a terminator byte, then 2 bytes per node (a
 *                           value, then the offsets in nodes to its 0 child (high nibble) and its 1 child (low nibble);
 *                           a leaf has 0 there and its value is a byte). Bits from each byte's highest down: from the
 *                           root, a 0 bit to the high-nibble child, a 1 bit to the low-nibble child, or, when that
 *                           nibble is 0, an escape: the next 8 bits are a byte as it is. The escape of the terminator
 *                           byte ends the stream.
 *
 * The encoders make the streams as Sierra's tools made them: greedy LZW over the longest dictionary string, the
 * resets where a plan puts them (SCI0's tool: a reset code first, then one code after each time the dictionary is full;
 * SCI1's resets where its tool judged them, which the plan names), the end code, zero bits up to a byte; Huffman with the stream's own tree, each byte by its leaf (the nearest leaf in node order when a
 * byte has several), an escape for a byte with none, the terminator's escape at the end, zero bits up to a byte.
 *
 * Plain C, no global state, any thread. */
#ifndef VG_SCICOMP_H
#define VG_SCICOMP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { SCI_LZW0 = 0, SCI_LZW1 = 1 };

typedef struct scilzw scilzw;      /* a work area (about 300 KiB) */
scilzw *scilzw_new(void);
void scilzw_free(scilzw *w);

/* what a decode saw: the decisions an encoder needs beyond the bytes */
#define SCILZW_MAXEPOCH 256u
typedef struct scilzw_info {
    int lead;                      /* a reset code came before any other */
    int ended;                     /* the end code was read */
    uint32_t nepochs;              /* the resets after the lead */
    uint32_t epoch[SCILZW_MAXEPOCH];   /* per reset: the codes sent since the start (or the reset before it) */
    size_t made;                   /* the bytes made */
    uint64_t bits;                 /* the stream's bits read */
} scilzw_info;

/* src[0, n) decoded into out (room: cap bytes): it stops at the end code, or when cap bytes are made (and reads an end
 * code when one follows). The stream's bytes used (up to the byte holding the last bit read), or SIZE_MAX when it
 * holds a code no dictionary has, runs out before its end or cap, or resets more than SCILZW_MAXEPOCH times. */
size_t scilzw_decode(scilzw *w, int kind, const unsigned char *src, size_t n, unsigned char *out, size_t cap, scilzw_info *info);

/* An encoder's decisions: lead, a reset code first (Sierra's SCI0 compressor began every stream with one); the resets:
 * the first nepochs after epoch[k] codes in their dictionary, then every dflt codes (0: no more; SCI0's rule is 3839:
 * the 3838 codes that fill the dictionary, one more, then the reset); end, the end code written; pad, zero bytes
 * after the last byte (SCI1's compressor left two to four). */
typedef struct scilzw_plan {
    int lead, end;
    uint32_t nepochs, dflt, pad;
    const uint32_t *epoch;
} scilzw_plan;

/* The stream of dec[0, dn) into out (room: cap); its length, more than cap when it does not fit. */
size_t scilzw_encode(scilzw *w, int kind, const unsigned char *dec, size_t dn, const scilzw_plan *plan, unsigned char *out, size_t cap);

/* Huffman: src[0, n) (its tree first) decoded into out (exactly dn bytes; the stream may stop there without the
 * terminator). The stream's bytes used, or SIZE_MAX. */
size_t scihuf_decode(const unsigned char *src, size_t n, unsigned char *out, size_t dn);
/* the stream of dec[0, dn) with the tree head[0, hn) (the count, the terminator and the nodes, as a stream starts);
 * term: whether the terminator's escape is written. Its length, more than cap when it does not fit, SIZE_MAX when the
 * tree cannot code a byte (no leaf and no escape) or does not read. */
size_t scihuf_encode(const unsigned char *head, size_t hn, const unsigned char *dec, size_t dn, int term, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_SCICOMP_H */

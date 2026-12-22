/* lztok.h - LZ streams as their OPS: the stream with every literal byte taken out. For the byte-aligned LZ formats whose
 * compressors this build does not have (LZO1X and QuickLZ are GPL; a stream another compressor made), the ops and the
 * decoded bytes give a stream back exactly: each instruction's bytes are copied from the ops, and the literals it says
 * follow are taken from the decoded bytes where the decoder put them. So a stream costs a record its instructions only.
 *
 * Each format has a SPLIT (decode: the stream into decoded bytes and ops) and a BUILD (encode: ops + decoded bytes into
 * the stream, without the history its matches reach: a match's bytes are never needed, only its length).
 *
 *   LZ4 block  (lz4_format_description.txt): sequences of a token, literal length bytes, literals, a 2-byte offset and
 *              match length bytes; the last sequence has literals only. Matches may reach into the history before the
 *              block (a linked block).
 *   LZO1X      the instruction set lzo1x_decompress reads (as the OZLB plugin documents it), ending with the 3-byte end
 *              marker (16-31 with a distance of 0x4000). LZO1Y the same with its own M2 (below).
 *   QuickLZ L3 the body of a QuickLZ 1.5 level 3 chunk (after its 3- or 9-byte header): 32-bit control words whose bits
 *              (from bit 0) say literal (0) or match (1) for what follows, the topmost set bit marking the word's end;
 *              matches of 1 to 4 bytes (length and offset in their low bits); the last 10 decoded bytes are literals
 *              read under control words whose bits are not looked at. Offsets reach back across chunks of one stream.
 *
 * A split appends to out (out[0, at) is the history matches may reach, at most cap bytes in all) and its ops to ops (room
 * for n bytes: the ops are never longer than the stream). It returns 0 and sets *made (decoded bytes) and *used (stream
 * bytes up to its end, which may be fewer than n: the plugin decides what bytes after the end mean), or -1 with err set.
 * A build makes exactly cs stream bytes from ops[0, ops_n) and the dn decoded bytes dec; 0, or -1 when they do not give
 * exactly that (every op used, every decoded byte placed, cs bytes made).
 */
#ifndef VG_LZTOK_H
#define VG_LZTOK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int lzt_lz4_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                  size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen);
int lzt_lz4_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs);

int lzt_lzo1x_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                    size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen);
int lzt_lzo1x_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs);

/* LZO1Y (arc-codecs2, 12-22: Interstate '76's ZFS method 4): LZO1X's instructions but for M2 (a first byte of 64 or
 * more): 3 to 14 bytes ((t >> 4) - 1), at most 1024 back (the distance - 1 is the next byte << 2 | (t >> 2) & 3), and
 * a 3-byte match after a match's literals (a first byte below 16) reaching 1025 to 2048 back rather than 2049 to 3072. */
int lzt_lzo1y_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t cap, unsigned char *ops,
                    size_t *ops_n, uint64_t *made, size_t *used, char *err, size_t errlen);
int lzt_lzo1y_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs);

/* QuickLZ level 3: the chunk's decoded size is known (its header): dn bytes are made exactly (cap - at >= dn) */
int lzt_qlz3_split(const unsigned char *src, size_t n, unsigned char *out, uint64_t at, uint64_t dn, unsigned char *ops,
                   size_t *ops_n, size_t *used, char *err, size_t errlen);
int lzt_qlz3_build(const unsigned char *ops, size_t ops_n, const unsigned char *dec, uint64_t dn, unsigned char *dst, size_t cs);

#ifdef __cplusplus
}
#endif

#endif /* VG_LZTOK_H */

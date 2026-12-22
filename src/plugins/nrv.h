/* nrv.h - the NRV2B, NRV2D and NRV2E bit streams (the compressed data of UPX-packed programs), decoded, and made again
 * exactly from their decoded bytes and OPS: a codec module any plugin can call.
 *
 * CLEAN-ROOM. UCL and UPX are GPL: nothing here is read, copied or adapted from their sources. Written from the format as
 * the packed programs' own decompressor stubs execute it (disassembled from the real files: UPX 1.20's NRV2B stub in
 * Need for Speed: Porsche Unleashed's patch, UPX 3.04's NRV2E stub in RoguePatcher's ir41_32.dll), and checked against
 * the Adler-32 sums the packed programs keep of both streams.
 *
 * THE FORMAT. A run of tokens over the bytes made so far, driven by a BIT BUFFER that is refilled, when a bit is wanted
 * and none is left, by the next WORD of the stream (word 32: 4 bytes little-endian; 16: 2 bytes little-endian; 8: one
 * byte), its bits taken most significant first; the bytes a token needs come from the stream at the point where it is
 * read. Each token: bits 1 ... a LITERAL each (then the next stream byte is the decoded byte), until a 0; then a MATCH:
 *   NRV2B  an offset code by the gamma code g (g = 1; repeat g = 2g + bit until a bit 1); g 2: the last offset; else
 *          offset = (g - 3) * 256 + the next byte + 1 (0xFFFFFFFF before the + 1: the END); length bits b1 b2: n = 2 b1 + b2,
 *          n 0: n = gamma (as above) + 2; copy n + 1 + (offset > 0xD00) bytes.
 *   NRV2D  the gamma code of the offset: g = 1; repeat { g = 2g + bit; a bit 1 ends it; g = 2(g - 1) + bit }; g 2: the last
 *          offset and b1 = the next bit; else v = (g - 3) * 256 + byte (0xFFFFFFFF: the END), b1 = NOT v's low bit, offset
 *          = (v >> 1) + 1; then n = 2 b1 + bit, n 0: n = gamma + 2; copy n + 1 + (offset > 0x500).
 *   NRV2E  the offset as NRV2D's; then b1 1: copy 2 + bit; else a bit 1: copy 4 + bit; else copy (a gamma of NRV2B's kind,
 *          started at 1) + 4; plus 1 more when offset > 0x500.
 *
 * OPS: the stream with every literal byte taken out (the bit words and the offset bytes, in stream order). The decoded
 * bytes give the literals back, so any stream is made again bit for bit whatever compressor made it (UCL's choices are
 * not modelled here). */
#ifndef VG_NRV_H
#define VG_NRV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { NRV_2B = 0, NRV_2D = 1, NRV_2E = 2 };

/* Decodes the stream src[0, n) (kind NRV_2B/2D/2E, word 8, 16 or 32) into out[0, cap): 0 with *outlen the bytes made,
 * *used the stream's bytes (it ends at its END token) and, when ops is not NULL (room: n bytes), its ops and their count
 * in *opsn. -1: not a whole stream of that kind within n bytes, or more than cap bytes. */
int nrv_decode(int kind, int word, const uint8_t *src, size_t n, uint8_t *out, size_t cap, size_t *outlen, size_t *used,
               uint8_t *ops, size_t *opsn);

/* The stream again from its ops and decoded bytes dec[0, dn) into out (exactly `used` bytes, the stream's length): 0, or
 * -1 when the ops and bytes do not make a stream of that length that decodes to dec (every match's bytes are checked). */
int nrv_rebuild(int kind, int word, const uint8_t *ops, size_t opsn, const uint8_t *dec, size_t dn, uint8_t *out, size_t used);

#ifdef __cplusplus
}
#endif

#endif /* VG_NRV_H */

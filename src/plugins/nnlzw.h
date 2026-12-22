/* nnlzw.h - the compression of NINJA.DAT, the resource file of Shadow Warrior's 1993 prerelease (nn930916): a decoder,
 * and an encoder that makes every stream of the real file again bit for bit. Our own code, found from the file.
 *
 * TWO STAGES. The data is first RUN-LENGTH coded (the "RLE90" of the ARC archiver's family): a run of 4 to 255 equal
 * bytes c is written c 0x90 n (n the run's length: c once, then n - 1 more); a byte 0x90 is written 0x90 0x00; any other
 * byte as it is (runs of 3 or fewer stay bytes; a run longer than 255 is cut into runs of 255 and what is left).
 * Then LZW: codes read from each byte's lowest bit up, 9 bits wide at the start; codes below 256 are bytes, 256 is
 * never sent, the dictionary's first entry is 257; after every code but the first the decoder adds an entry (the previous
 * string and the first byte of this one's; a code equal to the entry being added is the previous string and its own
 * first byte), and the width grows by one bit when the next entry reaches 2^width, up to 12 bits; at 4096 entries the
 * dictionary is full and stays as it is (no clear code: the rest of the stream is coded against it at 12 bits). There
 * is no end code: the stream ends where its decoded bytes are all made, zero bits up to the next multiple of 16 bits.
 * THE ENCODER: greedy (the longest string the dictionary holds), an entry added after each code while there is room;
 * the RLE stage as above. Plain C, no global state, any thread. */
#ifndef VG_NNLZW_H
#define VG_NNLZW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* src[0, n) decoded into dst, exactly dn bytes: *used the stream's bytes (its codes, then the zero bits up to 16). 0, or
 * -1 (it does not make exactly dn bytes within n, holds a code no entry has, or a run before any byte) */
int nnlzw_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn, size_t *used);
/* the stream of dec[0, dn) into out (room: cap bytes); its length, or SIZE_MAX when it does not fit or memory runs out */
size_t nnlzw_encode(const unsigned char *dec, size_t dn, unsigned char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* VG_NNLZW_H */

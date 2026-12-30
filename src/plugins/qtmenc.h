/* qtmenc.h - the Quantum compressor as Microsoft's tools ran it (Cinematronics' coder, licensed by Microsoft: COMPRESS.EXE
 * -zq of the Windows 98 Resource Kit and the cabinet tool that made Internet Explorer 4's, the Word 95 viewer's and MSXML
 * 6's cabinets), our own code, found by differential testing against COMPRESS.EXE run as a black box (qtmenc.c says how
 * each behaviour was found). It makes a CAB folder's Quantum frames (one CFDATA payload per 32 KiB frame) from the
 * folder's bytes, given only the folder's window and level (the CFFOLDER's typeCompress).
 *
 * Levels 1, 2 and 3 are known (qtmenc_level_known). The frames run in order (the coder's models and the match finder's
 * chains carry from one frame to the next): a later frame is made by running the compressor from the folder's start. */
#ifndef VG_QTMENC_H
#define VG_QTMENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qtmenc qtmenc;

/* 1 when this compressor knows level (1..7) */
int qtmenc_level_known(int level);

/* a compressor for one folder of a window of 2^wbits bytes (10..21) at level (qtmenc_level_known); NULL when out of
 * memory or the parameters are not ones it makes */
qtmenc *qtmenc_new(uint32_t wbits, int level);
void qtmenc_free(qtmenc *e);

/* The folder's next frame: its bytes d[0, n) (n = 32768, but for the folder's last frame 1..32768), its payload into
 * out (room: cap bytes). The payload's length, or (size_t)-1 (n out of range, out too small, out of memory). */
size_t qtmenc_frame(qtmenc *e, const uint8_t *d, uint32_t n, uint8_t *out, size_t cap);

/* room enough for any frame's payload (an incompressible frame grows a little: about 9 bits a byte at worst) */
#define QTMENC_CAP (32768u * 2u + 1024u)

#ifdef __cplusplus
}
#endif

#endif /* VG_QTMENC_H */

/* cdecc.h - a CD-ROM sector's P and Q parity (ECC) as MAME's cdrom.cpp computes, verifies and clears it: the module the
 * CHD plugin's CD codecs use (a CHD keeps a sector whose ECC verifies without its sync pattern and parity, and makes them
 * again on reading). Any plugin may call it.
 *
 * A raw sector is 2352 bytes: the 12-byte sync pattern, the 4-byte header (address and mode), then the mode's layout; P
 * parity is 172 bytes at 0x81C, Q parity 104 bytes at 0x8C8, both Reed-Solomon codes over GF(2^8) (ECMA-130 Annex A)
 * computed over the bytes from the header on. Mode 2 Form 1 computes them as though the header were zero.
 *
 * MAME's chdman decided differently over the years, and a CHD's bytes depend on which way its chdman decided, so the
 * choices are a FLAVOUR (bit flags):
 *   CDECC_MODE2   a sector whose mode byte is 2 has its parity computed with the header taken as zero (MAME 0.2xx and
 *                 later; before, the header's bytes were used as they are, which no Mode 2 sector's parity verifies)
 *   CDECC_SYNC    a sector is stripped only when it starts with the sync pattern (later MAME; before, any sector whose
 *                 parity verified, an all-zero one included, was stripped and given the sync pattern back on reading)
 * Reading gives a stripped sector its parity back the way the reader's MAME computes it: today's reads every CHD with
 * CDECC_MODE2, and a sector an older chdman stripped (whose parity verified with the header as it is) almost always
 * verifies both ways; the CHD plugin checks each hunk's CRC and tries the other way when it does not. */
#ifndef VIDYAGODFS_CDECC_H
#define VIDYAGODFS_CDECC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CDECC_SECTOR 2352u
#define CDECC_MODE2 1u
#define CDECC_SYNC 2u

extern const uint8_t cdecc_sync[12];

/* 1 when the sector's P and Q parity are the ones its bytes give under the flavour (CDECC_MODE2 counts; CDECC_SYNC
 * does not: see cdecc_strippable) */
int cdecc_verify(const uint8_t *sector, unsigned flavour);
/* writes the sector's P and Q parity */
void cdecc_generate(uint8_t *sector, unsigned flavour);
/* 1 when a chdman of this flavour strips the sector (zeroes its sync pattern and its parity) */
int cdecc_strippable(const uint8_t *sector, unsigned flavour);
/* what a chdman strips: the sync pattern's 12 bytes and the 276 parity bytes become zero */
void cdecc_strip(uint8_t *sector);
/* what a reader gives back to a stripped sector: the sync pattern, then the parity (today's MAME: CDECC_MODE2) */
void cdecc_restore(uint8_t *sector, unsigned flavour);

#ifdef __cplusplus
}
#endif
#endif

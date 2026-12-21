/* ppe.h - what the tests of the arc-installers plugins share (test_gmexe.c, test_pdbembed.c, test_isetup.c,
 * test_pftw.c, test_macrsrc.c): a small Windows program built in memory (MZ, "PE\0\0", a PE32 optional header with its
 * 16 data directories, sections of raw data), to which a test appends its overlay. */
#ifndef PPE_H
#define PPE_H

#include "psimple.h"

/* A PE32 with nsec sections of sec_n bytes each (text, filled with "code"), raw data from 0x400, each section's raw
 * size a multiple of 0x200. Its sections end at the returned size. Optional: the section names (8 bytes each). */
static inline size_t ppe_make(ptest_buf *b, int nsec, size_t sec_n, const char *const *names)
{
    memset(b, 0, sizeof *b);
    size_t raw = (sec_n + 0x1ff) & ~(size_t)0x1ff;
    b_u8(b, 'M'); b_u8(b, 'Z');
    b_zeros(b, 58);
    b_u32(b, 64);                                            /* e_lfanew */
    b_put(b, "PE\0\0", 4);
    b_u16(b, 0x14c); b_u16(b, (unsigned)nsec); b_u32(b, 0x12345678); b_u32(b, 0); b_u32(b, 0); b_u16(b, 224); b_u16(b, 0x102);
    b_u16(b, 0x10b); b_zeros(b, 90);                         /* the optional header's standard and NT fields */
    b_u32(b, 16);                                            /* NumberOfRvaAndSizes */
    b_zeros(b, 16 * 8);                                      /* the data directories */
    for (int i = 0; i < nsec; ++i) {
        char nm[8] = { '.', 's', 'e', 'c', (char)('0' + i), 0, 0, 0 };
        if (names) { memset(nm, 0, 8); memcpy(nm, names[i], strlen(names[i]) < 8 ? strlen(names[i]) : 8); }
        b_put(b, nm, 8);
        b_u32(b, (uint32_t)sec_n); b_u32(b, 0x1000u * (uint32_t)(i + 1)); b_u32(b, (uint32_t)raw); b_u32(b, (uint32_t)(0x400 + raw * (size_t)i));
        b_zeros(b, 16);
    }
    b_zeros(b, 0x400 - b->n);
    for (int i = 0; i < nsec; ++i)
        for (size_t k = 0; k < raw; ++k) b_u8(b, k < sec_n ? (unsigned)"code"[(k + (size_t)i) % 4] ^ (unsigned)(k >> 6) : 0);
    return b->n;
}

/* sets the security directory (an Authenticode signature's file offset and size) */
static inline void ppe_set_cert(ptest_buf *b, uint32_t at, uint32_t n)
{
    size_t dd = 64 + 24 + 96 + 4 * 8;
    p32(b->p + dd, at);
    p32(b->p + dd + 4, n);
}

#endif /* PPE_H */

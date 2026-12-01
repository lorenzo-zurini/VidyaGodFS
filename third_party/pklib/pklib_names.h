/* pklib_names.h - the vendored pklib (StormLib's implode.c and explode.c: unchanged, MIT, LICENSE) under names of its
 * own: every symbol the two files define gets the prefix vgpk_. vg_pklib.c includes it before each file, and the code that
 * calls them (src/plugins/arxpak.c, mpq.c) includes it first. Generated from `nm` of the objects. */
#ifndef PKLIB_NAMES_H
#define PKLIB_NAMES_H
#define ChBitsAsc vgpk_ChBitsAsc
#define ChCodeAsc vgpk_ChCodeAsc
#define CopyrightPkware vgpk_CopyrightPkware
#define DistBits vgpk_DistBits
#define DistCode vgpk_DistCode
#define ExLenBits vgpk_ExLenBits
#define LenBase vgpk_LenBase
#define LenBits vgpk_LenBits
#define LenCode vgpk_LenCode
#define explode vgpk_explode
#define implode vgpk_implode
#endif

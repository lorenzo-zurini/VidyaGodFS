/* The libFLAC build's libm: cosf, log and exp from ARM's optimized-routines (math/, MIT OR Apache-2.0), the code glibc
 * ships, built as glibc's FMA variants are (-mfma -ffp-contract=fast): the same bits as the C library that encoded the
 * library's FLACs (measured: cosf on all 2^32 floats, log and exp on 2e8 values each), on every machine with FMA, in place
 * of whatever libm a machine has. Forced into every libFLAC source (-include); flacstep refuses a machine without FMA. */
#ifndef VGFS_FLACMATH_H
#define VGFS_FLACMATH_H
#include <math.h>
#ifdef __cplusplus
extern "C" {
#endif
float vgfs_or_cosf(float); double vgfs_or_log(double); double vgfs_or_exp(double);
#ifdef __cplusplus
}
#endif
#define cosf(x) vgfs_or_cosf(x)
#define log(x) vgfs_or_log(x)
#define exp(x) vgfs_or_exp(x)
#endif

/* huff.cpp of StormLib (unchanged, beside this file) under names of its own (every class it defines gets the prefix
 * vgsh_, so it links beside another StormLib), and the C calls of vg_huff.h over it. */
#define THTreeItem vgsh_THTreeItem
#define TQuickLink vgsh_TQuickLink
#define TInputStream vgsh_TInputStream
#define TOutputStream vgsh_TOutputStream
#define THuffmannTree vgsh_THuffmannTree
#define TInsertPoint vgsh_TInsertPoint
#include "huff.cpp"

#include "vg_huff.h"

size_t vgsh_compress(int type, const void *in, size_t n, void *out, size_t cap)
{
    if (n > 0x7FFFFFFF) return 0;   /* the stream checks its own end: what does not fit is not written */
    THuffmannTree ht(true);
    TOutputStream os(out, cap);
    unsigned int k = ht.Compress(&os, const_cast<void *>(in), (int)n, type);
    return k > cap ? 0 : k;
}

size_t vgsh_decompress(const void *in, size_t n, void *out, size_t cap)
{
    if (n == 0 || cap > 0xFFFFFFFFu) return 0;
    THuffmannTree ht(false);
    TInputStream is(const_cast<void *>(in), n);
    return ht.Decompress(out, (unsigned int)cap, &is);
}

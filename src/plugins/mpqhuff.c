/* mpqhuff.c - Storm's adaptive Huffman coder (mpqhuff.h), adapted from StormLib's src/huffman/huff.cpp.
 *
 * The MIT License (MIT)
 * Copyright (c) 1999-2013 Ladislav Zezula
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
 * documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
 * persons to whom the Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
 * WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
 * OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * THE TREE. Its items (leaves: a byte, 0x100 the end code, 0x101 the escape; inner items) sit in one list ordered by
 * weight, heaviest first; an inner item's two children are next to each other in it, the lighter one its "low" child.
 * A code is the path from the root (the list's first item): 1 for the heavier child. Building: every byte of nonzero
 * weight in byte order, each placed after the last item at least as heavy, the end and escape codes (weight 1) at the
 * list's end, then from the list's end two by two a parent of their summed weight, placed likewise. A new byte splits
 * the lightest leaf into itself and the new byte (weight 0); a weight increment walks to the root, swapping an item
 * with the first one lighter than it (and their places in the tree). Every type but 0 (sparse) increments only for new
 * bytes; type 0 for every byte.
 */
#include "mpqhuff.h"

#include <stdint.h>
#include <string.h>

/* Storm's initial weights per data type (0-8), for bytes 0-255 */
static const unsigned char WEIGHTS[9][256] = {
    { /* sparse */
        10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    },
    { /* binary */
        84, 22, 22, 13, 12, 8, 6, 5, 6, 5, 6, 3, 4, 4, 3, 5,
        14, 11, 20, 19, 19, 9, 11, 6, 5, 4, 3, 2, 3, 2, 2, 2,
        13, 7, 9, 6, 6, 4, 3, 2, 4, 3, 3, 3, 3, 3, 2, 2,
        9, 6, 4, 4, 4, 4, 3, 2, 3, 2, 2, 2, 2, 3, 2, 4,
        8, 3, 4, 7, 9, 5, 3, 3, 3, 3, 2, 2, 2, 3, 2, 2,
        3, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 1, 2, 2,
        6, 10, 8, 8, 6, 7, 4, 3, 4, 4, 2, 2, 4, 2, 3, 3,
        4, 3, 7, 7, 9, 6, 4, 3, 3, 2, 1, 2, 2, 2, 2, 2,
        10, 2, 2, 3, 2, 2, 1, 1, 2, 2, 2, 6, 3, 5, 2, 3,
        2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 1, 1, 1,
        2, 1, 1, 1, 1, 1, 1, 2, 4, 4, 4, 7, 9, 8, 12, 2,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 3,
        4, 1, 2, 4, 5, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1,
        4, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        2, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1,
        2, 1, 1, 1, 1, 1, 1, 2, 2, 1, 1, 2, 2, 2, 6, 75,
    },
    { /* text */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 39, 0, 0, 35, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        255, 1, 1, 1, 1, 1, 1, 1, 2, 2, 1, 1, 6, 14, 16, 4,
        6, 8, 5, 4, 4, 3, 3, 2, 2, 3, 3, 1, 1, 2, 1, 1,
        1, 4, 2, 4, 2, 2, 2, 1, 1, 4, 1, 1, 2, 3, 3, 2,
        3, 1, 3, 6, 4, 1, 1, 1, 1, 1, 1, 2, 1, 2, 1, 1,
        1, 41, 7, 22, 18, 64, 10, 10, 17, 37, 1, 3, 23, 16, 38, 42,
        16, 1, 35, 35, 47, 16, 6, 7, 2, 9, 1, 1, 1, 1, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
    { /* general */
        255, 11, 7, 5, 11, 2, 2, 2, 6, 2, 2, 1, 4, 2, 1, 3,
        9, 1, 1, 1, 3, 4, 1, 1, 2, 1, 1, 1, 2, 1, 1, 1,
        5, 1, 1, 1, 13, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        2, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1,
        10, 4, 2, 1, 6, 3, 2, 1, 1, 1, 1, 1, 3, 1, 1, 1,
        5, 2, 3, 4, 3, 3, 3, 2, 1, 1, 1, 2, 1, 2, 3, 3,
        1, 3, 1, 1, 2, 5, 1, 1, 4, 3, 5, 1, 3, 1, 3, 3,
        2, 1, 4, 3, 10, 6, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        2, 2, 1, 10, 2, 5, 1, 1, 2, 7, 2, 23, 1, 5, 1, 1,
        14, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        6, 2, 1, 4, 5, 1, 1, 2, 1, 1, 1, 1, 2, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 7, 1, 1, 2, 1, 1, 1, 1,
        2, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 17,
    },
    { /* adpcm_4 */
        255, 251, 152, 154, 132, 133, 99, 100, 62, 62, 34, 34, 19, 19, 24, 23,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
    { /* adpcm_6 */
        255, 241, 157, 158, 154, 155, 154, 151, 147, 147, 140, 142, 134, 136, 128, 130,
        124, 124, 114, 115, 105, 107, 95, 96, 85, 86, 74, 75, 64, 65, 55, 55,
        47, 47, 39, 39, 33, 33, 27, 28, 23, 23, 19, 19, 16, 16, 13, 13,
        11, 11, 9, 9, 8, 8, 7, 7, 6, 5, 5, 4, 4, 4, 25, 24,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
    { /* stereo_3 */
        195, 203, 245, 65, 255, 123, 247, 33, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        191, 204, 242, 64, 253, 124, 247, 34, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        122, 70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
    { /* stereo_4 */
        195, 217, 239, 61, 249, 124, 233, 30, 253, 171, 241, 44, 252, 91, 254, 23,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        189, 217, 236, 61, 245, 125, 232, 29, 251, 174, 240, 44, 251, 92, 255, 24,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        112, 108, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
    { /* stereo_5 */
        186, 197, 218, 51, 227, 109, 216, 24, 229, 148, 218, 35, 223, 74, 209, 16,
        238, 175, 228, 44, 234, 90, 222, 21, 244, 135, 233, 33, 246, 67, 252, 18,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        176, 199, 216, 51, 227, 107, 214, 24, 231, 149, 216, 35, 219, 73, 208, 17,
        233, 178, 226, 43, 232, 92, 221, 21, 241, 135, 231, 32, 247, 68, 255, 19,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        95, 158, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    },
};

#define NITEMS 515

typedef struct item item;
struct item { item *next, *prev, *parent, *lo; unsigned value, weight; };

typedef struct tree {
    item it[NITEMS];
    item head;                      /* the list's head: next is the heaviest item, prev the lightest */
    int used;
    item *byval[258];               /* the leaf of each value (NULL: not in the tree) */
} tree;

static inline void unlink_item(item *x)
{
    if (x->next) {
        x->prev->next = x->next;
        x->next->prev = x->prev;
        x->next = x->prev = NULL;
    }
}

/* x right after a (on its lighter side) */
static inline void link_after(item *a, item *x)
{
    x->next = a->next;
    x->prev = a->next->prev;
    a->next->prev = x;
    a->next = x;
}

/* from x toward the heavy end: the first item weighing at least w (the head when none) */
static inline item *heavier(tree *t, item *x, unsigned w)
{
    if (x)
        for (; x != &t->head; x = x->prev)
            if (x->weight >= w) return x;
    return &t->head;
}

/* a new item at the heavy end (first) or the light end (last) */
static item *new_item(tree *t, unsigned value, unsigned weight, int first)
{
    if (t->used >= NITEMS) return NULL;
    item *x = &t->it[t->used++];
    x->next = x->prev = NULL;
    link_after(first ? &t->head : t->head.prev, x);
    x->value = value;
    x->weight = weight;
    x->parent = x->lo = NULL;
    return x;
}

/* a new first item moved after the last one at least as heavy, unless it is the heaviest yet */
static unsigned place(tree *t, item *x, unsigned maxw)
{
    if (x->weight < maxw) {
        item *h = heavier(t, t->head.prev, x->weight);
        unlink_item(x);
        link_after(h, x);
        return maxw;
    }
    return x->weight;
}

static int build(tree *t, unsigned type)
{
    if ((type & 0x0F) >= 9) return -1;
    const unsigned char *wt = WEIGHTS[type & 0x0F];
    t->used = 0;
    t->head.next = t->head.prev = &t->head;
    memset(t->byval, 0, sizeof t->byval);
    unsigned maxw = 0;
    for (unsigned v = 0; v < 256; ++v)
        if (wt[v]) {
            item *x = new_item(t, v, wt[v], 1);
            t->byval[v] = x;
            maxw = place(t, x, maxw);
        }
    t->byval[0x100] = new_item(t, 0x100, 1, 0);
    t->byval[0x101] = new_item(t, 0x101, 1, 0);
    for (item *lo = t->head.prev; lo != &t->head;) {
        item *hi = lo->prev;
        if (hi == &t->head) break;
        item *p = new_item(t, 0, hi->weight + lo->weight, 1);
        if (!p) return -1;
        lo->parent = hi->parent = p;
        p->lo = lo;
        maxw = place(t, p, maxw);
        lo = hi->prev;
    }
    return 0;
}

static void increment(tree *t, item *x)
{
    for (; x; x = x->parent) {
        x->weight++;
        item *h = heavier(t, x->prev, x->weight), *c = h->next;
        if (c != x) {
            /* x takes the place of c, the first item lighter than it now is: their places in the list and the tree */
            unlink_item(c);
            link_after(x, c);
            unlink_item(x);
            link_after(h, x);
            item *clo = c->parent->lo, *p = x->parent;
            if (p->lo == x) p->lo = c;
            if (clo == c) c->parent->lo = x;
            p = x->parent;
            x->parent = c->parent;
            c->parent = p;
        }
    }
}

/* a new value v: the lightest leaf splits into its own value and v (weight 0) */
static int add_value(tree *t, unsigned v)
{
    item *last = t->head.prev;
    item *hi = new_item(t, last->value, last->weight, 0);
    if (!hi) return -1;
    hi->parent = last;
    t->byval[last->value] = hi;
    item *lo = new_item(t, v, 0, 0);
    if (!lo) return -1;
    lo->parent = last;
    last->lo = lo;
    t->byval[v] = lo;
    increment(t, lo);
    return 0;
}

typedef struct obits { unsigned char *p, *end; size_t n; uint32_t buf; unsigned cnt; } obits;

static inline void put(obits *o, uint32_t v, unsigned nb)
{
    o->buf |= v << o->cnt;   /* cnt < 8 here; a code of more than 32 bits loses its deepest bits, as Storm's does */
    o->cnt += nb;
    while (o->cnt >= 8) {
        if (o->p < o->end) *o->p++ = (unsigned char)o->buf;
        o->n++;
        o->buf >>= 8;
        o->cnt -= 8;
    }
}

static inline void put_code(obits *o, const item *x)
{
    uint32_t v = 0;
    unsigned nb = 0;
    for (const item *p = x->parent; p; x = p, p = p->parent) {
        v = v << 1 | (p->lo != x);
        nb++;
    }
    put(o, v, nb);
}

size_t mph_compress(unsigned type, const void *in, size_t n, void *out, size_t cap)
{
    tree t;
    if (build(&t, type)) return 0;
    const int sparse = type == 0;
    obits o = { out, (unsigned char *)out + cap, 0, 0, 0 };
    const unsigned char *s = in;
    put(&o, type & 0xFF, 8);
    for (size_t k = 0; k < n; ++k) {
        unsigned b = s[k];
        if (!t.byval[b]) {
            put_code(&o, t.byval[0x101]);
            put(&o, b, 8);
            if (add_value(&t, b)) return 0;
            increment(&t, t.byval[b]);
            if (sparse) continue;
        } else {
            put_code(&o, t.byval[b]);
        }
        if (sparse) increment(&t, t.byval[b]);
    }
    put_code(&o, t.byval[0x100]);
    while (o.cnt) {
        if (o.p < o.end) *o.p++ = (unsigned char)o.buf;
        o.n++;
        o.buf >>= 8;
        o.cnt -= o.cnt > 8 ? 8 : o.cnt;
    }
    return o.n < cap ? o.n : cap;
}

size_t mph_decompress(const void *in, size_t n, void *out, size_t cap)
{
    const unsigned char *s = in;
    unsigned char *d = out;
    if (n == 0 || cap == 0) return 0;
    tree t;
    unsigned type = s[0];
    if (build(&t, type)) return 0;
    const int sparse = type == 0;
    uint64_t at = 8, nbits = (uint64_t)n * 8;
    size_t o = 0;
    for (;;) {
        const item *x = t.head.next;
        while (x->lo) {
            if (at >= nbits) return 0;
            unsigned b = (s[at >> 3] >> (at & 7)) & 1;
            at++;
            x = b ? x->lo->prev : x->lo;
        }
        unsigned v = x->value;
        if (v == 0x100) break;
        if (v == 0x101) {
            if (nbits - at < 8) return 0;
            v = 0;
            for (unsigned k = 0; k < 8; ++k, ++at) v |= ((s[at >> 3] >> (at & 7)) & 1u) << k;
            if (add_value(&t, v)) return 0;
            if (!sparse) increment(&t, t.byval[v]);
        }
        if (o >= cap) break;
        d[o++] = (unsigned char)v;
        if (sparse) increment(&t, t.byval[v]);
    }
    return o;
}

# bzip2 1.0.8, vendored

`blocksort.c`, `huffman.c`, `crctable.c`, `randtable.c`, `compress.c`, `decompress.c`, `bzlib.c`, `bzlib.h`,
`bzlib_private.h` and `LICENSE` are bzip2 1.0.8 (13 July 2019, https://sourceware.org/bzip2/), unchanged, from
`bzip2-1.0.8.tar.gz` (SHA-256 ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269); BSD-style licence
(`LICENSE`).

The BZIP2 plugin (src/plugins/bzip2.c) makes bzip2 streams again block by block with this version's compressor at the
stream's block size (workFactor 30, bzip2's default). The 1.0 series' compressor makes the same bytes for a given block size (its
later releases fixed the decompressor), so this one version makes the streams of every bzip2 1.0.x. It is part of what version 1 of that plugin is: never update
these files in place.

`vg_*.c` compile each file under the names `bz108_names.h` gives every symbol it defines (`vgbz108_` before each), with
BZ_NO_STDIO (no file functions); `vg_error.c` gives the `bz_internal_error` that asks for.

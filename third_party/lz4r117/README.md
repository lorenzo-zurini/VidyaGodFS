# lz4 r117, vendored

`lz4.c`, `lz4.h` and `LICENSE` are lz4's at the release tag `r117` (https://github.com/lz4/lz4, April 2014), unchanged
(BSD 2-clause, `LICENSE`).

The VFS4A plugin (src/plugins/vfs4a.c) makes the LZ4 blocks of Metro: Last Light Redux's .vfs archives again with this
version's streaming compressor (`LZ4_create`, `LZ4_compress_continue`, `LZ4_slideInputBuffer`: each file's 192 KiB blocks
linked, a new stream per file). Every block of the library's archives comes out of it bit for bit, while lz4 r118 to
r131 and 1.9.4 miss most of them: before r118 the fast parser's skip counter starts at `(1 << 6) + 3`, later at
`1 << 6`, which moves the positions it looks at inside long literal runs. So this exact version is part of what version 1
of that plugin is: never update these files in place.

`vg_lz4.c` compiles the file under the names `lz4r117_names.h` gives every symbol it defines (`vglz117_` before each),
so this lz4 links beside the others.

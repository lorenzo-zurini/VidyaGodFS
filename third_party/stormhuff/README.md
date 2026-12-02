# StormLib's Huffman coder, vendored

`huff.cpp` and `huff.h` are the `src/huffman` folder of StormLib (https://github.com/ladislav-zezula/StormLib, commit
d60b7e6d of November 2026), Ladislav Zezula's reimplementation of the adaptive Huffman coder of Blizzard's Storm.dll,
unchanged (MIT, `LICENSE`).

The MPQ plugin makes the Huffman layer (compression 0x01) of Warcraft III's sound sectors again with this coder: every
such sector of the library's archives comes out of it bit for bit. So this exact version is part of what version 1 of
that plugin is: never update these files in place.

`vg_huff.cpp` compiles `huff.cpp` with every class renamed (`vgsh_` before each) and gives the C calls of `vg_huff.h`.

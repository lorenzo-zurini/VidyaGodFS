// pluginsource.h - the host side of the format plugins (src/plugins/vgplugin.h): byte sources as the readers a plugin
// reads, a plugin's member list, and a coded container's bytes made by its plugin's encoder as a ByteSource.
#ifndef VIDYAGODFS_PLUGINSOURCE_H
#define VIDYAGODFS_PLUGINSOURCE_H

#include "bytesource.h"
#include "plugins/vgplugin.h"

#include <memory>
#include <string>
#include <vector>

namespace plugins {

// How many coded sources keep an encoder open at once, across all of them (the least recently read is let go past it)
extern int MaxOpenEncoders;


struct Member {
    std::string path, link;
    uint64_t size = 0;
    uint32_t kind = VG_FILE, where = VG_IN_CONTAINER;
    std::vector<vg_extent> extents;
};

// The plugin of an encoding and version this build has (nullptr: none).
const vg_plugin *Find(const std::string &Name, uint32_t Version);

// A container's members as its plugin lists them (headers only). False (Err) when the plugin refuses it.
// Sides: the plugin's side inputs (P.nsides of them, in its order; none for most formats).
bool List(const vg_plugin &P, ByteSource &Container, std::vector<Member> &Out, std::string &Err,
          const std::vector<std::shared_ptr<ByteSource>> &Sides = {});

// A coded container's bytes, made from content + record by its plugin's encoder, read anywhere (reads made one at a
// time: one encoder). nullptr (Err) when the plugin codes nothing or the record does not read.
std::shared_ptr<ByteSource> CodedSource(const vg_plugin &P, std::shared_ptr<ByteSource> Content, std::shared_ptr<ByteSource> Record, std::string &Err,
                                        std::vector<std::shared_ptr<ByteSource>> Sides = {});

} // namespace plugins

#endif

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
// DECISION 33 (matched like runners): what closes a record of this capability, "<ENC>/<layout>" (nullptr: nothing in
// this build). A delta names what its record is, never a plugin: a plugin provides the layout its version writes, and
// an older layout stays provided by whatever plugin entry still closes it.
const vg_plugin *Provider(const std::string &Capability);
// The capability of the records a plugin writes.
std::string CapabilityOf(const vg_plugin &P);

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

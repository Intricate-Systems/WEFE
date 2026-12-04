// Walks the resource tree and prints each leaf with its path.

#include <cstdio>
#include <string>
#include <vector>

#include "wefe/wefe.hpp"

namespace {

void Walk(const wefe::ResourceEntry& node, int depth) {
    for (const wefe::ResourceEntry& child : node.Children) {
        std::printf("%*s%s%s\n", depth * 2, "", child.Id.ToString().c_str(),
                    child.IsDirectory ? "/" : "");
        if (child.IsDirectory) {
            Walk(child, depth + 1);
        } else {
            std::printf("%*s  size %u, codepage %u, data rva 0x%s\n", depth * 2, "",
                        child.Data.Size, child.Data.CodePage,
                        wefe::Hex(child.Data.DataRva).c_str());
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <image>\n", argv[0]);
        return 2;
    }
    try {
        const wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);
        const wefe::Resources& resources = image.ResourceDirectory();
        if (!resources.Present()) {
            std::printf("no resources\n");
            return 0;
        }
        Walk(resources.Root(), 0);

        std::size_t count = 0;
        resources.Enumerate([&count](const std::vector<wefe::ResourceIdentifier>& path,
                                     const wefe::ResourceDataEntry& data) {
            ++count;
            std::string line;
            for (const wefe::ResourceIdentifier& id : path) {
                line += id.ToString() + "/";
            }
            std::printf("leaf %s %u bytes\n", line.c_str(), data.Size);
        });
        std::printf("\n%zu leaves\n", count);
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct PogoEntry {
    Rva Rva = 0;
    std::uint32_t Size = 0;
    std::string Name;

    friend bool operator==(const PogoEntry&, const PogoEntry&) = default;
};

struct DebugEntry {
    std::uint32_t Characteristics = 0;
    std::uint32_t TimeDateStamp = 0;
    std::uint16_t MajorVersion = 0;
    std::uint16_t MinorVersion = 0;
    DebugType Type = DebugType::Unknown;
    std::uint32_t SizeOfData = 0;
    Rva AddressOfRawData = 0;
    std::uint32_t PointerToRawData = 0;
    Bytes RawData;

    // CodeView (RSDS / NB10).
    std::string CodeViewSignature;
    Bytes Guid;
    std::uint32_t Age = 0;
    std::uint32_t PdbSignature = 0;
    std::string PdbPath;

    // POGO / SPGO profiles.
    std::vector<PogoEntry> PogoEntries;

    // PDB checksum record.
    std::string ChecksumAlgorithm;
    Bytes Checksum;

    [[nodiscard]] bool IsCodeView() const noexcept { return Type == DebugType::CodeView; }

    [[nodiscard]] std::string GuidString() const;
};

class DebugDirectory {
public:
    DebugDirectory() = default;

    [[nodiscard]] static DebugDirectory Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<DebugEntry>& Entries() const noexcept { return m_Entries; }

    [[nodiscard]] std::size_t Count() const noexcept { return m_Entries.size(); }

    [[nodiscard]] const DebugEntry* FindCodeView() const;

    [[nodiscard]] const DebugEntry* FindType(DebugType type) const;

    bool SetPdbPath(std::size_t index, std::string path);

    // Replaces or adds the CodeView entry describing where the PDB lives.
    DebugEntry& SetPdbPath(std::string path, Bytes guid = {}, std::uint32_t age = 1);

    DebugEntry& Add(DebugEntry entry);

    bool Remove(std::size_t index);

    void MarkModified();

    [[nodiscard]] DirectoryBlob Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

private:
    DirectoryStatus m_Status;
    std::vector<DebugEntry> m_Entries;
};

} // namespace wefe

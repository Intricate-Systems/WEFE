#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/error.hpp"
#include "wefe/headers.hpp"
#include "wefe/types.hpp"

namespace wefe {

class Section {
public:
    Section() = default;

    Section(std::string name, SectionCharacteristics characteristics)
        : m_Header{}, m_Dirty(true), m_Added(true) {
        m_Header.Name = std::move(name);
        m_Header.Characteristics = characteristics;
    }

    Section(SectionHeader header, Bytes data)
        : m_Header(std::move(header)), m_Data(std::move(data)) {
        m_Header.SizeOfRawData = static_cast<std::uint32_t>(m_Data.size());
    }

    [[nodiscard]] const std::string& Name() const noexcept { return m_Header.Name; }

    void SetName(std::string name);

    [[nodiscard]] const SectionHeader& Header() const noexcept { return m_Header; }

    [[nodiscard]] SectionHeader& Header() noexcept {
        m_Dirty = true;
        return m_Header;
    }

    [[nodiscard]] Rva VirtualAddress() const noexcept { return m_Header.VirtualAddress; }

    void SetVirtualAddress(Rva value) noexcept { m_Header.VirtualAddress = value; }

    [[nodiscard]] std::uint32_t VirtualSize() const noexcept { return m_Header.VirtualSize; }

    void SetVirtualSize(std::uint32_t value) noexcept { m_Header.VirtualSize = value; }

    [[nodiscard]] std::uint32_t SizeOfRawData() const noexcept { return m_Header.SizeOfRawData; }

    [[nodiscard]] std::uint32_t PointerToRawData() const noexcept { return m_Header.PointerToRawData; }

    void SetPointerToRawData(std::uint32_t value) noexcept { m_Header.PointerToRawData = value; }

    [[nodiscard]] SectionCharacteristics Characteristics() const noexcept { return m_Header.Characteristics; }

    void SetCharacteristics(SectionCharacteristics value) noexcept {
        m_Header.Characteristics = value;
        m_Dirty = true;
    }

    [[nodiscard]] bool Has(SectionCharacteristics flag) const noexcept {
        return HasFlag(m_Header.Characteristics, flag);
    }

    [[nodiscard]] bool IsExecutable() const noexcept {
        return Has(SectionCharacteristics::Execute) || Has(SectionCharacteristics::Code);
    }

    [[nodiscard]] bool IsWritable() const noexcept { return Has(SectionCharacteristics::Write); }

    [[nodiscard]] bool IsReadable() const noexcept { return Has(SectionCharacteristics::Read); }

    [[nodiscard]] bool ContainsRva(Rva rva) const noexcept {
        const std::uint64_t start = m_Header.VirtualAddress;
        return rva >= start && rva < start + VirtualExtent();
    }

    // Size of the section as seen by the loader.
    [[nodiscard]] std::uint32_t VirtualExtent() const noexcept {
        return m_Header.VirtualSize > m_Header.SizeOfRawData ? m_Header.VirtualSize : m_Header.SizeOfRawData;
    }

    [[nodiscard]] Rva EndRva() const noexcept {
        return static_cast<Rva>(static_cast<std::uint64_t>(m_Header.VirtualAddress) + VirtualExtent());
    }

    [[nodiscard]] bool IsEmpty() const noexcept { return m_Data.empty(); }

    [[nodiscard]] const Bytes& Data() const noexcept { return m_Data; }

    void SetData(Bytes data);

    void ResizeRaw(std::uint32_t size);

    // Appends data (with alignment inside the section) and returns its RVA.
    Rva AppendData(ByteView data, std::uint32_t alignment = 1, std::uint8_t fill = 0);

    // Overwrites bytes that already exist inside the section's raw data.
    void Patch(Rva rva, ByteView data);

    void PatchU64(Rva rva, std::uint64_t value);

    void PatchU32(Rva rva, std::uint32_t value);

    [[nodiscard]] std::uint64_t ReadU64(Rva rva) const;

    [[nodiscard]] std::uint32_t ReadU32(Rva rva) const;

    [[nodiscard]] std::uint16_t ReadU16(Rva rva) const;

    [[nodiscard]] std::uint8_t ReadU8(Rva rva) const;

    [[nodiscard]] Reader MakeReader() const { return Reader(AsBytes(m_Data), "section " + m_Header.Name); }

    [[nodiscard]] bool Dirty() const noexcept { return m_Dirty; }

    void MarkDirty() noexcept { m_Dirty = true; }

    void ClearDirty() noexcept { m_Dirty = false; }

    [[nodiscard]] bool Added() const noexcept { return m_Added; }

    void SetAdded(bool value) noexcept { m_Added = value; }

    [[nodiscard]] std::string Describe() const;

private:
    void RequireContains(Rva rva, std::size_t length) const;

    SectionHeader m_Header;
    Bytes m_Data;
    bool m_Dirty = false;
    bool m_Added = false;
};

} // namespace wefe

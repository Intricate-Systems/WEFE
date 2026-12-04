#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

class TlsDirectory {
public:
    TlsDirectory() = default;

    [[nodiscard]] static TlsDirectory Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] Va StartAddressOfRawData() const noexcept { return m_StartAddressOfRawData; }

    [[nodiscard]] Va EndAddressOfRawData() const noexcept { return m_EndAddressOfRawData; }

    [[nodiscard]] Va AddressOfIndex() const noexcept { return m_AddressOfIndex; }

    [[nodiscard]] Va AddressOfCallbacks() const noexcept { return m_AddressOfCallbacks; }

    [[nodiscard]] std::uint32_t SizeOfZeroFill() const noexcept { return m_SizeOfZeroFill; }

    [[nodiscard]] std::uint32_t Characteristics() const noexcept { return m_Characteristics; }

    [[nodiscard]] const Bytes& TemplateData() const noexcept { return m_Template; }

    [[nodiscard]] const std::vector<Rva>& Callbacks() const noexcept { return m_Callbacks; }

    [[nodiscard]] Rva IndexRva(const PeImage& image) const;

    // Appends a TLS callback (an RVA of a function taking (PVOID, DWORD, PVOID)).
    void AddCallback(Rva callback);

    bool RemoveCallback(Rva callback);

    void SetTemplateData(Bytes data);

    void SetIndexAddress(Va address);

    void MarkModified();

    [[nodiscard]] DirectoryBlob Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

private:
    DirectoryStatus m_Status;
    Va m_StartAddressOfRawData = 0;
    Va m_EndAddressOfRawData = 0;
    Va m_AddressOfIndex = 0;
    Va m_AddressOfCallbacks = 0;
    std::uint32_t m_SizeOfZeroFill = 0;
    std::uint32_t m_Characteristics = 0;
    Bytes m_Template;
    std::vector<Rva> m_Callbacks;
};

} // namespace wefe

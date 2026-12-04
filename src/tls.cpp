#include "wefe/tls.hpp"

#include <algorithm>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t TlsDirectorySize = 40;

} // namespace

TlsDirectory TlsDirectory::Parse(const PeImage& image) {
    TlsDirectory tls;
    const DataDirectory& directory = image.Directory(DirectoryIndex::Tls);
    if (!directory.Present()) {
        return tls;
    }
    tls.m_Status.Present = true;

    if (directory.Size < TlsDirectorySize) {
        tls.m_Status.MarkUnparsed("tls directory is smaller than the PE32+ structure");
        return tls;
    }

    const std::optional<ByteView> bytes = image.TryReadRva(directory.Address, TlsDirectorySize);
    if (!bytes.has_value()) {
        tls.m_Status.MarkUnparsed("tls directory lies outside the image");
        return tls;
    }
    const Reader reader(*bytes, "tls directory");
    tls.m_StartAddressOfRawData = reader.U64(0);
    tls.m_EndAddressOfRawData = reader.U64(8);
    tls.m_AddressOfIndex = reader.U64(16);
    tls.m_AddressOfCallbacks = reader.U64(24);
    tls.m_SizeOfZeroFill = reader.U32(32);
    tls.m_Characteristics = reader.U32(36);

    const Va imageBase = image.ImageBase();
    if (tls.m_StartAddressOfRawData >= imageBase && tls.m_EndAddressOfRawData > tls.m_StartAddressOfRawData) {
        const Rva startRva = static_cast<Rva>(tls.m_StartAddressOfRawData - imageBase);
        const std::uint64_t length = tls.m_EndAddressOfRawData - tls.m_StartAddressOfRawData;
        if (length <= limits::MaxImageSize) {
            const std::optional<ByteView> data = image.TryReadRva(startRva, length);
            if (data.has_value()) {
                tls.m_Template.assign(data->begin(), data->end());
            } else {
                tls.m_Status.Warning = "tls template lies outside the image";
            }
        }
    }

    if (tls.m_AddressOfCallbacks >= imageBase) {
        const Rva callbacksRva = static_cast<Rva>(tls.m_AddressOfCallbacks - imageBase);
        for (std::size_t index = 0; index < limits::MaxTlsCallbacks; ++index) {
            Va value = 0;
            try {
                value = image.ReadU64Rva(static_cast<Rva>(callbacksRva + index * 8));
            } catch (const Error&) {
                tls.m_Status.Warning = "tls callback array is truncated";
                break;
            }
            if (value == 0) {
                break;
            }
            if (value < imageBase) {
                tls.m_Status.Warning = "tls callback address is below the image base";
                break;
            }
            tls.m_Callbacks.push_back(static_cast<Rva>(value - imageBase));
        }
    } else if (tls.m_AddressOfCallbacks != 0) {
        tls.m_Status.Warning = "tls callback array address is below the image base";
    }

    tls.m_Status.MarkParsed();
    return tls;
}

Rva TlsDirectory::IndexRva(const PeImage& image) const {
    if (m_AddressOfIndex == 0 || m_AddressOfIndex < image.ImageBase()) {
        return 0;
    }
    return static_cast<Rva>(m_AddressOfIndex - image.ImageBase());
}

void TlsDirectory::AddCallback(Rva callback) {
    if (std::find(m_Callbacks.begin(), m_Callbacks.end(), callback) != m_Callbacks.end()) {
        return;
    }
    m_Callbacks.push_back(callback);
    MarkModified();
}

bool TlsDirectory::RemoveCallback(Rva callback) {
    const auto iterator = std::find(m_Callbacks.begin(), m_Callbacks.end(), callback);
    if (iterator == m_Callbacks.end()) {
        return false;
    }
    m_Callbacks.erase(iterator);
    MarkModified();
    return true;
}

void TlsDirectory::SetTemplateData(Bytes data) {
    m_Template = std::move(data);
    MarkModified();
}

void TlsDirectory::SetIndexAddress(Va address) {
    m_AddressOfIndex = address;
    MarkModified();
}

void TlsDirectory::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> TlsDirectory::ConsistencyIssues() const {
    std::vector<std::string> issues;
    if (m_AddressOfCallbacks == 0) {
        return issues;
    }
    if (m_AddressOfIndex == 0) {
        issues.push_back("tls directory has callbacks but no index address");
    }
    if (m_Callbacks.size() >= limits::MaxTlsCallbacks) {
        issues.push_back("tls callback count exceeds the supported limit");
    }
    return issues;
}

DirectoryBlob TlsDirectory::Serialize() const {
    DirectoryBlob blob;
    blob.Data.resize(TlsDirectorySize, 0);

    const std::uint64_t templateOffset = blob.Data.size();
    if (!m_Template.empty()) {
        blob.AppendBytes(AsBytes(m_Template));
    }
    blob.AlignTo(8);

    const std::uint64_t callbacksOffset = blob.Data.size();
    for (const Rva callback : m_Callbacks) {
        const std::uint64_t offset = blob.AppendU64(callback);
        blob.AddRvaToVaPatch(static_cast<std::size_t>(offset));
    }
    blob.AppendU64(0);

    if (!m_Template.empty()) {
        blob.PutU64(0, templateOffset);
        blob.AddVaPatch(0);
        blob.PutU64(8, templateOffset + m_Template.size());
        blob.AddVaPatch(8);
    }
    // The TLS index variable stays where it is; the address is preserved verbatim.
    blob.PutU64(16, m_AddressOfIndex);
    if (!m_Callbacks.empty()) {
        blob.PutU64(24, callbacksOffset);
        blob.AddVaPatch(24);
    }
    blob.PutU32(32, m_SizeOfZeroFill);
    blob.PutU32(36, m_Characteristics);
    return blob;
}

} // namespace wefe

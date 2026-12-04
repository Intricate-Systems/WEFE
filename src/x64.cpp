#include "wefe/x64.hpp"

#include "wefe/error.hpp"

namespace wefe {

CodeWriter& CodeWriter::Emit(std::initializer_list<std::uint8_t> bytes) {
    m_Buffer.insert(m_Buffer.end(), bytes.begin(), bytes.end());
    return *this;
}

CodeWriter& CodeWriter::Emit(ByteView bytes) {
    m_Buffer.insert(m_Buffer.end(), bytes.begin(), bytes.end());
    return *this;
}

CodeWriter& CodeWriter::Nop(std::size_t count) {
    m_Buffer.insert(m_Buffer.end(), count, 0x90);
    return *this;
}

CodeWriter& CodeWriter::Int3() { return Emit({0xCC}); }

CodeWriter& CodeWriter::Ret() { return Emit({0xC3}); }

CodeWriter& CodeWriter::Leave() { return Emit({0xC9}); }

CodeWriter& CodeWriter::PushRax() { return Emit({0x50}); }

CodeWriter& CodeWriter::PopRax() { return Emit({0x58}); }

CodeWriter& CodeWriter::PushRcx() { return Emit({0x51}); }

CodeWriter& CodeWriter::PopRcx() { return Emit({0x59}); }

CodeWriter& CodeWriter::Pushfq() { return Emit({0x9C}); }

CodeWriter& CodeWriter::Popfq() { return Emit({0x9D}); }

CodeWriter& CodeWriter::MovRaxImm64(std::uint64_t value) {
    Emit({0x48, 0xB8});
    for (int index = 0; index < 8; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::MovRcxImm64(std::uint64_t value) {
    Emit({0x48, 0xB9});
    for (int index = 0; index < 8; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::MovRdxImm64(std::uint64_t value) {
    Emit({0x48, 0xBA});
    for (int index = 0; index < 8; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::MovR8Imm64(std::uint64_t value) {
    Emit({0x49, 0xB8});
    for (int index = 0; index < 8; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::CallRax() { return Emit({0xFF, 0xD0}); }

CodeWriter& CodeWriter::JmpRax() { return Emit({0xFF, 0xE0}); }

CodeWriter& CodeWriter::JmpRel32(std::int32_t displacement) {
    Emit({0xE9});
    const auto value = static_cast<std::uint32_t>(displacement);
    for (int index = 0; index < 4; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::CallRel32(std::int32_t displacement) {
    Emit({0xE8});
    const auto value = static_cast<std::uint32_t>(displacement);
    for (int index = 0; index < 4; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::SubRspImm8(std::uint8_t value) {
    Emit({0x48, 0x83, 0xEC, value});
    return *this;
}

CodeWriter& CodeWriter::AddRspImm8(std::uint8_t value) {
    Emit({0x48, 0x83, 0xC4, value});
    return *this;
}

CodeWriter& CodeWriter::SubRspImm32(std::uint32_t value) {
    Emit({0x48, 0x81, 0xEC});
    for (int index = 0; index < 4; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

CodeWriter& CodeWriter::MovRaxRipRelative(std::int32_t displacement) {
    Emit({0x48, 0x8B, 0x05});
    const auto value = static_cast<std::uint32_t>(displacement);
    for (int index = 0; index < 4; ++index) {
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
    return *this;
}

std::size_t CodeWriter::ReserveRel32() {
    const std::size_t offset = m_Buffer.size();
    m_Buffer.insert(m_Buffer.end(), 4, 0);
    return offset;
}

void CodeWriter::PatchRel32(std::size_t operandOffset, std::int32_t displacement) {
    if (operandOffset + 4 > m_Buffer.size()) {
        throw Error(ErrorCode::InvalidArgument, "rel32 patch offset is outside the code buffer");
    }
    const auto value = static_cast<std::uint32_t>(displacement);
    for (int index = 0; index < 4; ++index) {
        m_Buffer[operandOffset + static_cast<std::size_t>(index)] =
            static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
}

Bytes AbsoluteJump(std::uint64_t targetVa) {
    CodeWriter writer;
    writer.MovRaxImm64(targetVa).JmpRax();
    return writer.Take();
}

Bytes PushRetJump(std::uint32_t targetVa) {
    CodeWriter writer;
    writer.Emit({0x68});
    for (int index = 0; index < 4; ++index) {
        writer.Emit({static_cast<std::uint8_t>((targetVa >> (index * 8)) & 0xFF)});
    }
    writer.Ret();
    return writer.Take();
}

Bytes RelativeJump(Rva fromRva, Rva toRva) {
    CodeWriter writer;
    writer.JmpRel32(static_cast<std::int32_t>(static_cast<std::int64_t>(toRva) -
                                              static_cast<std::int64_t>(fromRva) - 5));
    return writer.Take();
}

Bytes IndirectJump(std::uint64_t targetVa) {
    CodeWriter writer;
    writer.Emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});
    for (int index = 0; index < 8; ++index) {
        writer.Emit({static_cast<std::uint8_t>((targetVa >> (index * 8)) & 0xFF)});
    }
    return writer.Take();
}

std::size_t AbsoluteJumpPointerOffset() { return 2; }

} // namespace wefe

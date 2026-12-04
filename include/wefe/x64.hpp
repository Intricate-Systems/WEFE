#pragma once

#include <cstdint>
#include <initializer_list>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/types.hpp"

namespace wefe {

// Minimal AMD64 instruction emitter. WEFE does not disassemble or assemble arbitrary code; this
// covers the encodings needed for instrumentation stubs, trampolines and jump patches.
class CodeWriter {
public:
    CodeWriter() = default;

    explicit CodeWriter(Bytes buffer) : m_Buffer(std::move(buffer)) {}

    [[nodiscard]] std::size_t Size() const noexcept { return m_Buffer.size(); }

    [[nodiscard]] const Bytes& Data() const noexcept { return m_Buffer; }

    [[nodiscard]] Bytes Take() { return std::move(m_Buffer); }

    CodeWriter& Emit(std::initializer_list<std::uint8_t> bytes);
    CodeWriter& Emit(ByteView bytes);

    CodeWriter& Nop(std::size_t count = 1);
    CodeWriter& Int3();
    CodeWriter& Ret();
    CodeWriter& Leave();

    CodeWriter& PushRax();
    CodeWriter& PopRax();
    CodeWriter& PushRcx();
    CodeWriter& PopRcx();
    CodeWriter& Pushfq();
    CodeWriter& Popfq();

    CodeWriter& MovRaxImm64(std::uint64_t value);
    CodeWriter& MovRcxImm64(std::uint64_t value);
    CodeWriter& MovRdxImm64(std::uint64_t value);
    CodeWriter& MovR8Imm64(std::uint64_t value);

    CodeWriter& CallRax();
    CodeWriter& JmpRax();
    CodeWriter& JmpRel32(std::int32_t displacement);
    CodeWriter& CallRel32(std::int32_t displacement);

    CodeWriter& SubRspImm8(std::uint8_t value);
    CodeWriter& AddRspImm8(std::uint8_t value);
    CodeWriter& SubRspImm32(std::uint32_t value);

    // mov rax, [rip + displacement]
    CodeWriter& MovRaxRipRelative(std::int32_t displacement);

    // Writes a 4-byte displacement placeholder and returns its offset.
    std::size_t ReserveRel32();

    // Patches a previously reserved rel32 so that it targets `target` from the end of the instruction.
    void PatchRel32(std::size_t operandOffset, std::int32_t displacement);

private:
    Bytes m_Buffer;
};

// mov rax, imm64 ; jmp rax
[[nodiscard]] Bytes AbsoluteJump(std::uint64_t targetVa);

// push imm32 ; ret (six bytes, sign-extended immediate)
[[nodiscard]] Bytes PushRetJump(std::uint32_t targetVa);

// jmp rel32 (five bytes) with the displacement computed between two RVAs.
[[nodiscard]] Bytes RelativeJump(Rva fromRva, Rva toRva);

// ljmp [rip+0] ; dq target (indirect absolute jump through a nearby pointer slot)
[[nodiscard]] Bytes IndirectJump(std::uint64_t targetVa);

// Byte offsets of absolute 64-bit pointers inside AbsoluteJump()/IndirectJump() output, used to
// register DIR64 relocations.
[[nodiscard]] std::size_t AbsoluteJumpPointerOffset();

} // namespace wefe

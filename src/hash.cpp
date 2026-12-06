#include "wefe/hash.hpp"

#include <algorithm>
#include <cstring>

namespace wefe {

void Sha256::Reset() {
    m_State = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
               0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    m_Buffer.fill(0);
    m_BufferSize = 0;
    m_TotalSize = 0;
}

void Sha256::Update(ByteView data) {
    std::size_t offset = 0;
    m_TotalSize += data.size();
    while (offset < data.size()) {
        const std::size_t space = 64 - m_BufferSize;
        const std::size_t take = std::min(space, data.size() - offset);
        std::memcpy(m_Buffer.data() + m_BufferSize, data.data() + offset, take);
        m_BufferSize += take;
        offset += take;
        if (m_BufferSize == 64) {
            Transform(m_Buffer.data());
            m_BufferSize = 0;
        }
    }
}

Bytes Sha256::Final() {
    const std::uint64_t bitLength = m_TotalSize * 8;
    const std::uint8_t pad = 0x80;
    Update(ByteView(&pad, 1));
    const std::uint8_t zero = 0;
    while (m_BufferSize != 56) {
        Update(ByteView(&zero, 1));
    }
    std::uint8_t lengthBytes[8];
    for (int index = 0; index < 8; ++index) {
        lengthBytes[index] = static_cast<std::uint8_t>((bitLength >> (56 - index * 8)) & 0xFF);
    }
    Update(ByteView(lengthBytes, 8));

    Bytes digest(32);
    for (std::size_t index = 0; index < m_State.size(); ++index) {
        digest[index * 4 + 0] = static_cast<std::uint8_t>((m_State[index] >> 24) & 0xFF);
        digest[index * 4 + 1] = static_cast<std::uint8_t>((m_State[index] >> 16) & 0xFF);
        digest[index * 4 + 2] = static_cast<std::uint8_t>((m_State[index] >> 8) & 0xFF);
        digest[index * 4 + 3] = static_cast<std::uint8_t>(m_State[index] & 0xFF);
    }
    return digest;
}

void Sha256::Transform(const std::uint8_t* block) {
    static constexpr std::array<std::uint32_t, 64> k{
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

    std::uint32_t words[64];
    for (int index = 0; index < 16; ++index) {
        words[index] = (static_cast<std::uint32_t>(block[index * 4]) << 24) |
                       (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16) |
                       (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8) |
                       static_cast<std::uint32_t>(block[index * 4 + 3]);
    }
    for (int index = 16; index < 64; ++index) {
        const std::uint32_t s0 = RotateRight(words[index - 15], 7) ^
                                 RotateRight(words[index - 15], 18) ^ (words[index - 15] >> 3);
        const std::uint32_t s1 = RotateRight(words[index - 2], 17) ^
                                 RotateRight(words[index - 2], 19) ^ (words[index - 2] >> 10);
        words[index] = words[index - 16] + s0 + words[index - 7] + s1;
    }

    std::uint32_t a = m_State[0];
    std::uint32_t b = m_State[1];
    std::uint32_t c = m_State[2];
    std::uint32_t d = m_State[3];
    std::uint32_t e = m_State[4];
    std::uint32_t f = m_State[5];
    std::uint32_t g = m_State[6];
    std::uint32_t h = m_State[7];

    for (int index = 0; index < 64; ++index) {
        const std::uint32_t s1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
        const std::uint32_t choice = (e & f) ^ (~e & g);
        const std::uint32_t temp1 = h + s1 + choice + k[index] + words[index];
        const std::uint32_t s0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    m_State[0] += a;
    m_State[1] += b;
    m_State[2] += c;
    m_State[3] += d;
    m_State[4] += e;
    m_State[5] += f;
    m_State[6] += g;
    m_State[7] += h;
}

void Sha1::Reset() {
    m_State = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    m_Buffer.fill(0);
    m_BufferSize = 0;
    m_TotalSize = 0;
}

void Sha1::Update(ByteView data) {
    std::size_t offset = 0;
    m_TotalSize += data.size();
    while (offset < data.size()) {
        const std::size_t space = 64 - m_BufferSize;
        const std::size_t take = std::min(space, data.size() - offset);
        std::memcpy(m_Buffer.data() + m_BufferSize, data.data() + offset, take);
        m_BufferSize += take;
        offset += take;
        if (m_BufferSize == 64) {
            Transform(m_Buffer.data());
            m_BufferSize = 0;
        }
    }
}

Bytes Sha1::Final() {
    const std::uint64_t bitLength = m_TotalSize * 8;
    const std::uint8_t pad = 0x80;
    Update(ByteView(&pad, 1));
    const std::uint8_t zero = 0;
    while (m_BufferSize != 56) {
        Update(ByteView(&zero, 1));
    }
    std::uint8_t lengthBytes[8];
    for (int index = 0; index < 8; ++index) {
        lengthBytes[index] = static_cast<std::uint8_t>((bitLength >> (56 - index * 8)) & 0xFF);
    }
    Update(ByteView(lengthBytes, 8));

    Bytes digest(20);
    for (std::size_t index = 0; index < m_State.size(); ++index) {
        digest[index * 4 + 0] = static_cast<std::uint8_t>((m_State[index] >> 24) & 0xFF);
        digest[index * 4 + 1] = static_cast<std::uint8_t>((m_State[index] >> 16) & 0xFF);
        digest[index * 4 + 2] = static_cast<std::uint8_t>((m_State[index] >> 8) & 0xFF);
        digest[index * 4 + 3] = static_cast<std::uint8_t>(m_State[index] & 0xFF);
    }
    return digest;
}

void Sha1::Transform(const std::uint8_t* block) {
    std::uint32_t words[80];
    for (int index = 0; index < 16; ++index) {
        words[index] = (static_cast<std::uint32_t>(block[index * 4]) << 24) |
                       (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16) |
                       (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8) |
                       static_cast<std::uint32_t>(block[index * 4 + 3]);
    }
    for (int index = 16; index < 80; ++index) {
        words[index] = RotateLeft(words[index - 3] ^ words[index - 8] ^ words[index - 14] ^
                                      words[index - 16],
                                  1);
    }

    std::uint32_t a = m_State[0];
    std::uint32_t b = m_State[1];
    std::uint32_t c = m_State[2];
    std::uint32_t d = m_State[3];
    std::uint32_t e = m_State[4];

    for (int index = 0; index < 80; ++index) {
        std::uint32_t f = 0;
        std::uint32_t k = 0;
        if (index < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (index < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (index < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const std::uint32_t temp = RotateLeft(a, 5) + f + e + k + words[index];
        e = d;
        d = c;
        c = RotateLeft(b, 30);
        b = a;
        a = temp;
    }

    m_State[0] += a;
    m_State[1] += b;
    m_State[2] += c;
    m_State[3] += d;
    m_State[4] += e;
}

} // namespace wefe

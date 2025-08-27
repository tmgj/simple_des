#ifndef DES_DATA_TYPE
#define DES_DATA_TYPE

#include <cstdint>
#include <cstddef>
#include <array>
#include <concepts>

namespace DESDataType
{
    using BYTE = uint8_t;
    using BYTE8 = std::array<BYTE, 8>;
    using BIT64 = uint64_t;
    using SUBKEY = std::array<BIT64, 16>;

    template <typename T>
    concept BYTE_SEQ = requires(T &seq, const T &const_seq,
                                size_t i, BYTE b, size_t n) {
        { const_seq.size() } -> std::same_as<size_t>;
        { const_seq[i] } -> std::convertible_to<BYTE>;
        seq.push_back(b);
        seq.resize(n);
    };
}

#endif // DES_DATA_TYPE

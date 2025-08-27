#ifndef DES_H
#define DES_H

#include "des_data_type.h"
#include <stdexcept>
#include <iostream>
#include <iomanip>

using namespace DESDataType;

// Convert a 64-bit key to 56-bit.
static const uint8_t PC_1[56] = {
    57, 49, 41, 33, 25, 17, 9, 1,
    58, 50, 42, 34, 26, 18, 10, 2,
    59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39,
    31, 23, 15, 7, 62, 54, 46, 38,
    30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4};

static const uint8_t OFFSET[16] = {
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

// Convert a 56-bit key to 48-bit.
static const uint8_t PC_2[48] = {
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32};

// Initial permutation for plaintext.
static const uint8_t IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7};

// expand 32-bit plain text to 48-bit.
static const uint8_t E[48] = {
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1};

// S-box
static const uint8_t S_BOX[8][64] = {
    // S-box 1
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    // S-box 2
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    // S-box 3
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    // S-box 4
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    // S-box 5
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    // S-box 6
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    // S-box 7
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    // S-box 8
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11};

// Permutation for the output for S-box.
static const uint8_t P[32] = {
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25};

// Final permutation for plaintext.
static const uint8_t FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25};

class DES
{
public:
    /**
     * @brief      Encrypts plaintext using DES in CBC (Cipher Block
     *             Chaining) mode.
     * @tparam     PlainType  A sequence container for the plaintext
     *             (e.g., std::string).
     * @tparam     CipherType A sequence container for the ciphertext
     *             (e.g., std::vector<BYTE>).
     * @param[in]  plaintext  The plaintext data to be encrypted.
     * @param[in]  key        The 8-byte (64-bit) encryption key.
     * @param[in]  iv         The 8-byte (64-bit) initialization vector.
     * @param[out] ciphertext The resulting ciphertext.
     *                        PKCS#7 padding is applied.
     */
    template <BYTE_SEQ PlainType, BYTE_SEQ CipherType>
    static void CBCEncrypt(const PlainType &plaintext, const BYTE8 &key,
                           const BYTE8 &iv, CipherType &ciphertext);

    /**
     * @brief      Decrypts   ciphertext using DES in CBC (Cipher Block
     *                        Chaining) mode.
     * @tparam     PlainType  A sequence container for the plaintext
     *                        (e.g., std::string).
     * @tparam     CipherType A sequence container for the ciphertext
     *                        (e.g., std::vector<BYTE>).
     * @param[in]  ciphertext The ciphertext data to be decrypted.
     *                        Its length must be a multiple of 8.
     * @param[in]  key        The 8-byte (64-bit) decryption key.
     * @param[in]  iv         The 8-byte (64-bit) initialization vector.
     * @param[out] plaintext  The resulting decrypted plaintext.
     *                        PKCS#7 padding is removed.
     */
    template <BYTE_SEQ PlainType, BYTE_SEQ CipherType>
    static void CBCDecrypt(const CipherType &ciphertext, const BYTE8 &key,
                           const BYTE8 &iv, PlainType &plaintext);

private:
    /**
     * @brief     Converts an 8-byte array to a 64-bit integer (big-endian).
     * @param[in] byte8 The source 8-byte array.
     * @return    The resulting 64-bit integer.
     */
    static BIT64 Byte8ToBit64(const BYTE8 &byte8);

    /**
     * @brief     Performs a bit-wise permutation on a source value.
     * @param[in] src     The source data.
     * @param[in] src_len The bit length of the source data (cannot exceed 64).
     * @param[in] tbl     The permutation table.
     * @param[in] tbl_len The bit length of the destination data
     *                    (cannot exceed 64).
     * @return    The permuted data.
     */
    static BIT64 Permute(const BIT64 src, const uint8_t src_len,
                         const uint8_t tbl[], uint8_t tbl_len);

    /**
     * @brief      Generates 16 subkeys from a single 64-bit master key.
     * @param[in]  key The 8-byte master key.
     * @param[out] subkey An array to store the 16 generated 48-bit subkeys.
     */
    static void GenerateSubKey(const BYTE8 &bit64, SUBKEY &subkey);

    /**
     * @brief     The core DES encryption/decryption function
     *            for a single 64-bit block.
     * @param[in] input      The 64-bit data block to process.
     * @param[in] subkey     The array of 16 subkeys.
     * @param[in] is_encrypt True for encryption, false for decryption.
     *                       Determines subkey order.
     * @return    The processed 64-bit data block.
     */
    static BIT64 DESCore(BIT64 input, const SUBKEY &subkey, bool is_encrypt);

    /**
     * @brief      Appends a 64-bit integer to a byte sequence (big-endian).
     * @tparam     SeqType The type of the byte sequence.
     * @param[out] seq     The sequence to append to.
     * @param[in]  bit64   The 64-bit integer to append.
     */
    template <BYTE_SEQ SeqType>
    static void AppendBit64ToSequence(SeqType &seq, BIT64 bit64);

    /**
     * @brief     Converts 8 bytes from a sequence into a 64-bit integer.
     *            Applies PKCS#7 padding if the sequence has fewer than 8
     *            bytes remaining.
     * @tparam    SeqType The type of the byte sequence.
     * @param[in] seq The source sequence.
     * @param[in] begin The starting index in the sequence.
     * @return    A 64-bit integer representing the 8-byte block
     *            (with padding if necessary).
     */
    template <BYTE_SEQ SeqType>
    static BIT64 Sequence8ToBit64WithPKCS7(const SeqType &seq, size_t begin);
};

inline BIT64 DES::Byte8ToBit64(const BYTE8 &byte8)
{
    BIT64 bit64 = 0ULL;
    for (const auto &b : byte8)
    {
        bit64 <<= 8;
        bit64 |= b;
    }
    return bit64;
}

inline BIT64 DES::Permute(const BIT64 src, const uint8_t src_len,
                          const uint8_t tbl[], const uint8_t tbl_len)
{
    if (src_len > 64 || tbl_len > 64)
    {
        throw std::runtime_error("The length of both the source data and"
                                 "the permutation table cannot exceed 64.");
    }
    const BIT64 BIT1_64 = 1ULL;
    BIT64 result = 0ULL;
    for (int i = 0; i < tbl_len; ++i)
    {
        // check if the bit at the mapped position is 1
        if ((src >> (src_len - tbl[i])) & 1)
        {
            // set the corresponding bit in the result
            result |= (BIT1_64 << (tbl_len - 1 - i));
        }
    }
    return result;
}

void DES::GenerateSubKey(const BYTE8 &key, SUBKEY &subkey)
{
    BIT64 bit64 = Byte8ToBit64(key);
    bit64 = Permute(bit64, 64, PC_1, 56);
    for (int i = 0; i < 16; ++i)
    {
        BIT64 tmp = 0ULL;
        // left-rotate both 28-bit halves by n bits (n = 1 or 2)
        if (1 == OFFSET[i])
        {
            tmp |= ((bit64 & 0x7ffffff0000000) << 1);
            tmp |= ((bit64 & 0x80000000000000) >> 27);
            tmp |= ((bit64 & 0x07ffffff) << 1);
            tmp |= ((bit64 & 0x08000000) >> 27);
        }
        else
        {
            tmp |= ((bit64 & 0x3ffffff0000000) << 2);
            tmp |= ((bit64 & 0xc0000000000000) >> 26);
            tmp |= ((bit64 & 0x03ffffff) << 2);
            tmp |= ((bit64 & 0x0c000000) >> 26);
        }
        subkey[i] = Permute(tmp, 56, PC_2, 48);
        bit64 = tmp;
    }
}

BIT64 DES::DESCore(BIT64 input, const SUBKEY &subkey, bool is_encrypt)
{
    input = Permute(input, 64, IP, 64);
    BIT64 pl = input >> 32; // left part of input text
    BIT64 pr = input & 0xffffffff;
    const BIT64 FIRST = 0x20ULL;
    const BIT64 MIDDLE = 0x1eULL;
    const BIT64 LAST = 0x01ULL;

    for (int i = 0; i < 16; ++i)
    {
        BIT64 pr48 = Permute(pr, 32, E, 48);
        // use subkeys in reverse order for decryption
        uint8_t round = is_encrypt ? (15 - i) : i;
        pr48 ^= subkey[round];
        BIT64 tmp = 0ULL;
        // S-box permute
        for (int j = 0; j < 8; ++j)
        {
            uint8_t idx = 0;
            // extract 6-bit input for the j-th S-box
            int offset = 6 * (7 - j);
            // the first bit in 6 bits, eg: ...[1]10101... -> [1]00000
            idx |= (uint8_t)((pr48 & (FIRST << offset)) >> offset);
            // the last bit in 6 bits, eg: ...11010[1]... -> 1[1]0000,
            // 11B means the row No. is 3
            idx |= (uint8_t)(((pr48 & (LAST << offset)) >> offset) << 4);
            // the middle 4 bits in 6 bits, eg: ...1[1010]1... -> 11[1010],
            // 1010B means the col No. is 10
            // idx = row * 16 + col  =>  (11B << 4) + 1010B = 111010B
            idx |= (uint8_t)((pr48 & (MIDDLE << offset)) >> (offset + 1));
            // append 4-bit output for the j-th S-box
            tmp |= (((BIT64)(S_BOX[j][idx])) << (4 * (7 - j)));
        }
        tmp = Permute(tmp, 32, P, 32);
        BIT64 old_pr = pr;
        // The last loop should not have swapped pl and pr,
        // but it did. We will correct this immediately.
        pr = pl ^ tmp;
        pl = old_pr;
    }

    // Note: swap pl and pr back to undo the previous extra swap.
    return Permute((pr << 32) + pl, 64, FP, 64);
}

template <BYTE_SEQ SeqType>
void DES::AppendBit64ToSequence(SeqType &seq, BIT64 bit64)
{
    for (int i = 7; i >= 0; --i)
    {
        int shift_bits = i * 8;
        BYTE byte_to_append = static_cast<BYTE>((bit64 >> shift_bits) & 0xFF);
        seq.push_back(byte_to_append);
    }
}

template <BYTE_SEQ SeqType>
BIT64 DES::Sequence8ToBit64WithPKCS7(const SeqType &seq, size_t begin)
{
    BIT64 bit64 = 0ULL;
    const size_t seq_len = seq.size();
    size_t i = 0;

    // If the original data length was a multiple of 8,
    // a full padding block is added.
    if (begin >= seq_len)
    {
        for (; i < 8; ++i)
        {
            bit64 = (bit64 << 8) | 0x08U;
        }
        return bit64;
    }

    // read available bytes from the sequence
    for (; i < 8 && begin + i < seq_len; ++i)
    {
        BYTE b = static_cast<BYTE>(seq[begin + i]);
        bit64 = (bit64 << 8) | b;
    }
    if (i < 8) // apply PKCS#7 padding if the block was not full
    {
        const BYTE padding_val = static_cast<BYTE>(8 - i);
        for (; i < 8; ++i)
        {
            bit64 = (bit64 << 8) | padding_val;
        }
    }

    return bit64;
}

template <BYTE_SEQ PlainType, BYTE_SEQ CipherType>
void DES::CBCEncrypt(const PlainType &plaintext, const BYTE8 &key,
                     const BYTE8 &iv, CipherType &ciphertext)
{
    BIT64 iv_bin = Byte8ToBit64(iv);
    SUBKEY subkey;
    GenerateSubKey(key, subkey);

    // Add 1 to loop count to handle the case where plaintext length
    // is a multiple of 8, which requires an extra loop for padding.
    size_t loop_cnt = plaintext.size() / 8 + 1;
    for (size_t i = 0; i < loop_cnt; ++i)
    {
        // Sequence8ToBit64WithPKCS7 will do a PKCS#7 padding in the last loop
        BIT64 sub_plain = Sequence8ToBit64WithPKCS7(plaintext, 8 * i);
        iv_bin = DESCore(sub_plain ^ iv_bin, subkey, true);
        AppendBit64ToSequence(ciphertext, iv_bin);
    }
}

template <BYTE_SEQ PlainType, BYTE_SEQ CipherType>
void DES::CBCDecrypt(const CipherType &ciphertext, const BYTE8 &key,
                     const BYTE8 &iv, PlainType &plaintext)
{
    if (0 == ciphertext.size())
    {
        throw std::runtime_error("Error: The length of the ciphertext is 0.");
    }
    if (0 != ciphertext.size() % 8)
    {
        throw std::runtime_error("Error: The length of the ciphertext "
                                 "must be a multiple of 8.");
    }

    BIT64 iv_bin = Byte8ToBit64(iv);
    SUBKEY subkey;
    GenerateSubKey(key, subkey);

    for (size_t i = 0; i < ciphertext.size() / 8; ++i)
    {
        BIT64 sub_cipher = Sequence8ToBit64WithPKCS7(ciphertext, 8 * i);
        BIT64 sub_plain = DESCore(sub_cipher, subkey, false);
        AppendBit64ToSequence(plaintext, sub_plain ^ iv_bin);
        iv_bin = sub_cipher; // update IV for the next loop
    }

    // Remove PKCS#7 padding and perform strict validation.
    BYTE padding_len = plaintext[plaintext.size() - 1];
    bool padding_is_valid = false;
    if (padding_len > 0 && padding_len <= 8 && padding_len <= plaintext.size())
    {
        padding_is_valid = true; // the last byte is valid
        // check if all padding bytes are correct
        for (size_t i = 2; i <= padding_len; ++i)
        {
            if (plaintext[plaintext.size() - i] != padding_len)
            {
                padding_is_valid = false;
                break;
            }
        }
    }
    if (!padding_is_valid)
    {
        throw std::runtime_error("Invalid PKCS#7 padding detected.");
    }
    plaintext.resize(plaintext.size() - padding_len);
}

#endif // DEF_H

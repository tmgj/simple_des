#ifndef DES_HELPER_H
#define DES_HELPER_H

#include "des.h"
#include <iostream>
#include <chrono>
#include <version>

#ifdef __cpp_lib_format
#include <format>
#define HAVE_STD_FORMAT 1
#else
#define HAVE_STD_FORMAT 0
#endif

using namespace DESDataType;

template <typename T>
concept StreamInsertable = requires(std::ostream &os, const T &t) {
    { os << t } -> std::same_as<std::ostream &>;
};

class DESHelper
{
public:
    /**
     * @brief Performs and verifies a DES CBC encrypt-decrypt cycle, printing the results.
     *
     * @tparam PlainType      The type of the plaintext data container.
     * @tparam CipherType     The type of the ciphertext data container.
     * @tparam AnsType        The type of the container for the decrypted result.
     * @tparam ShowPlainFunc  A callable type used to display the plaintext.
     * @tparam ShowCipherFunc A callable type used to display the ciphertext.
     * @tparam ShowAnsFunc    A callable type used to display the decrypted answer.
     *
     * @param[in]  key         The 8-byte (64-bit) DES key.
     * @param[in]  iv          The 8-byte (64-bit) Initialization Vector for CBC mode.
     * @param[in]  plaintext   The input data to be encrypted.
     * @param[out] ciphertext  The output buffer where the encrypted data will be stored.
     * @param[out] ans         The output buffer where the decrypted data will be stored.
     * @param[in]  show_plain  A function or functor to print the plaintext.
     * @param[in]  show_cipher A function or functor to print the ciphertext.
     * @param[in]  show_ans    A function or functor to print the final decrypted text.
     */
    template <BYTE_SEQ PlainType, BYTE_SEQ CipherType, BYTE_SEQ AnsType,
              typename ShowPlainFunc, typename ShowCipherFunc, typename ShowAnsFunc>
        requires std::invocable<ShowPlainFunc, const PlainType &> &&
                 std::invocable<ShowCipherFunc, const CipherType &> &&
                 std::invocable<ShowAnsFunc, const AnsType &>
    static void Test(const BYTE8 &key, const BYTE8 &iv,
                     const PlainType &plaintext, CipherType &ciphertext, AnsType &ans,
                     ShowPlainFunc show_plain, ShowCipherFunc show_cipher, ShowAnsFunc show_ans);

    /**
     * @brief     Displays a byte sequence in hexadecimal format.
     * @tparam    SeqType A sequence container of bytes.
     * @param[in] seq     The sequence to display.
     */
    template <BYTE_SEQ SeqType>
    static void ShowHexSequence(const SeqType &ciphertext);

    /**
     * @brief Displays a streamable object, followed by a newline.
     * @param[in] text The object to display.
     */
    static void ShowStreamableObj(const StreamInsertable auto &obj);

private:
    /**
     * @brief Verifies successful decryption.
     * @tparam PlainType A sequence container for the original plaintext.
     * @tparam AnsType   A sequence container for the decrypted text.
     * @param plain The original plaintext.
     * @param ans   The decrypted text.
     * @return True if the plaintexts are identical, false otherwise.
     */
    template <BYTE_SEQ PlainType, BYTE_SEQ AnsType>
    static bool IsDecryptSucc(const PlainType &plain, const AnsType &ans);
};

template <BYTE_SEQ SeqType>
void DESHelper::ShowHexSequence(const SeqType &seq)
{
    std::cout << "0x";
    for (size_t i = 0; i < seq.size(); ++i)
    {
#if HAVE_STD_FORMAT
        std::cout << std::format("{:02x}", seq[i]);
#else
        // Cast to a wider integer type to ensure it's formatted
        // as a number rather than a character.
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<uint16_t>(seq[i]);
#endif
    }
    // Reset the stream to decimal mode.
    std::cout << std::dec << '\n';
}

template <BYTE_SEQ PlainType, BYTE_SEQ AnsType>
bool DESHelper::IsDecryptSucc(const PlainType &plain, const AnsType &ans)
{
    if (plain.size() != ans.size())
    {
        return false;
    }
    for (size_t i = 0; i < plain.size(); ++i)
    {
        if (static_cast<BYTE>(plain[i]) != static_cast<BYTE>(ans[i]))
        {
            return false;
        }
    }
    return true;
}

void DESHelper::ShowStreamableObj(const StreamInsertable auto &obj)
{
    std::cout << obj << '\n';
}

template <BYTE_SEQ PlainType, BYTE_SEQ CipherType, BYTE_SEQ AnsType,
          typename ShowPlainFunc, typename ShowCipherFunc, typename ShowAnsFunc>
    requires std::invocable<ShowPlainFunc, const PlainType &> &&
             std::invocable<ShowCipherFunc, const CipherType &> &&
             std::invocable<ShowAnsFunc, const AnsType &>
void DESHelper::Test(const BYTE8 &key, const BYTE8 &iv,
                     const PlainType &plaintext, CipherType &ciphertext, AnsType &ans,
                     ShowPlainFunc show_plain, ShowCipherFunc show_cipher, ShowAnsFunc show_ans)
{
    uint64_t duration = 0ULL;
    try
    {
        auto start_time = std::chrono::high_resolution_clock::now();
        DES::CBCEncrypt(plaintext, key, iv, ciphertext);
        DES::CBCDecrypt(ciphertext, key, iv, ans);
        auto end_time = std::chrono::high_resolution_clock::now();
        duration = std::chrono::duration_cast<std::chrono::microseconds>(
                       end_time - start_time)
                       .count();
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << '\n';
    }
    catch (...)
    {
        std::cerr << "Unknown Exception caught.\n";
    }

    std::cout << "====================================\n";
    std::cout << "plaintext     : ";
    show_plain(plaintext);
    std::cout << "ciphertext    : ";
    show_cipher(ciphertext);
    std::cout << "decrypted text: ";
    show_ans(ans);
    if (IsDecryptSucc(plaintext, ans))
    {
        std::cout << "decrypt succ! cost time: " << duration << "us\n";
    }
    else
    {
        std::cout << "decrypt failed!\n";
    }
}

#endif // DES_HELPER_H

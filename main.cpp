#include "des_helper.h"
#include <string>
#include <vector>

int main()
{
    BYTE8 key{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
    BYTE8 iv{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};

    auto show_plaintext = [](const std::string &p)
    { DESHelper::ShowStreamableObj(p); };
    auto show_hex_sequence = [](const std::vector<BYTE> &c)
    { DESHelper::ShowHexSequence(c); };

    // example 1: encrypt/decrypt plain text
    std::string plaintext{"This is just a DES demo!"};
    std::vector<BYTE> ciphertext;
    std::string ans;
    DESHelper::Test(key, iv, plaintext, ciphertext, ans,
                    show_plaintext, show_hex_sequence, show_plaintext);

    // example 2: encrypt/decrypt binary data
    std::vector<BYTE> origin_bin{0x17, 0x37, 0x38, 0x19, 0xff, 0x99,
                                 0xb1, 0x36, 0x99, 0xfb, 0xcc, 0x12, 0x90};
    std::vector<BYTE> cipher_bin;
    std::vector<BYTE> ans_bin;
    DESHelper::Test(key, iv, origin_bin, cipher_bin, ans_bin,
                    show_hex_sequence, show_hex_sequence, show_hex_sequence);

    return 0;
}

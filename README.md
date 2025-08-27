<h1 align="center">
DES Algorithm in C++
</h1>
This project provides a C++ implementation of the Data Encryption Standard (DES) algorithm. It is designed for educational purposes to demonstrate the inner workings of the DES algorithm in Cipher Block Chaining (CBC) mode with PKCS#7 padding.

**Disclaimer:** The Data Encryption Standard (DES) is considered insecure against modern cryptographic attacks due to its small 56-bit key size. This implementation is intended for academic and practice purposes only and **should not be used **in a production environment or for securing sensitive data.

## Features
+ **DES Algorithm:** Implements the core components of the Data Encryption Standard.
+ **Cipher Block Chaining (CBC) Mod:e** Encrypts and decrypts data using CBC mode, which enhances security by chaining blocks together.
+ **PKCS#7 Padding:** Apply PKCS#7 padding to the plaintext to align with DES's 8-byte block size. About PKCS#7 padding, see [here](https://en.wikipedia.org/wiki/Padding_(cryptography)#PKCS#5_and_PKCS#7) for more details.
+ **Modern C++:** Written in C++20, leveraging modern features like `using` type aliases, `auto`, and concepts for cleaner and more robust code.
+ **header-only:** Designed for ease of integration. Simply include the header file to get started, ensuring high portability across different platforms.
+ **Lightweight and Efficient** Utilizes 64-bit unsigned integers for key representation to minimize memory footprint, while extensively leveraging bitwise operations to reduce computational overhead and memory access costs.
+ **Clear and Modular:** Features a modular design that clearly breaks down the key components and steps of the DES algorithm, making it easy to understand its internal mechanics and implementation details.
+ **Type Flexibility:** Leverages C++ templates and concepts to seamlessly support both string-based text and raw binary data for encryption and decryption.
+ **Helper Utility:** Includes a `DESHelper` class to simplify testing, verification, and performance measurement of the encrypt-decrypt cycle.
+ **Clear Example:** A straightforward usage example is provided in the `DESHelper::Test` method within `des_helper.h`.

## How to build
This project uses modern C++ features, so a C++20 compatible compiler is required (e.g., GCC 10+ or Clang 12+).

You can compile the provided example using the following command:

```bash
g++ -std=c++20 main.cpp -o des_example
```

## Usage
The core logic is encapsulated within the static `DES` class in `des.h`. To use the library, simply include this header file and call the static methods `DES::CBCEncrypt` and `DES::CBCDecrypt`.

For a practical example, please refer to the `DESHelper::Test` method in `des_helper.h`.
### WORK IN PROGRESS


## Table of Contents:

1. [Code Examples](https://github.com/aabmets/quantcrypt/wiki/Code-Examples)
    1. [Key Encapsulation Mechanisms](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#key-encapsulation-mechanisms)
    2. [Digital Signature Schemes](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#digital-signature-schemes)
    3. [The Krypton Cipher](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#the-krypton-cipher)
        * [Krypton for Basic Encryption](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#krypton-for-basic-encryption)
        * [KryptonFile for Symmetric File Encryption](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#kryptonfile-for-symmetric-file-encryption)
        * [KryptonKEM for Asymmetric File Encryption](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#kryptonkem-for-asymmetric-file-encryption)
    4. [Key Derivation Functions](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#key-derivation-functions)
        * [Argon2Hash for Comparing Password Hashes](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#argon2hash-for-comparing-password-hashes)
        * [Argon2Key for High-Cost Key Derivation](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#argon2key-for-high-cost-key-derivation)
        * [KKDF for Fast Key Derivation](https://github.com/aabmets/quantcrypt/wiki/Code-Examples#kkdf-for-fast-key-derivation)

<br/>

2. [The Krypton Cipher](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher)
    1. [Description](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#description)
    2. [Algorithms and Their Purposes](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#algorithms-and-their-purposes)
        * [cSHAKE256](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#cshake256)
        * [AES-256 in EAX Mode](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#aes-256-in-eax-mode)
        * [AES-256 in SIV Mode](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#aes-256-in-siv-mode)
        * [KKDF (KMAC-KDF)](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#kkdf-kmac-kdf)
    3. [Security Rationale](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#security-rationale)
    4. [KEM Shared Secrets](https://github.com/aabmets/quantcrypt/wiki/The-Krypton-Cipher#security-rationale)

<br/>

3. [API Reference](https://github.com/aabmets/quantcrypt/wiki/API-Reference)
    1. [Key Encapsulation Mechanisms](#key-encapsulation-mechanisms)
        * [Kyber](#kyber)
    2. [Digital Signature Schemes](#digital-signature-schemes)
        * [Dilithium](#dilithium)
        * [Falcon](#falcon)
        * [FastSphincs](#fastsphincs)
        * [SmallSphincs](#smallsphincs)
    3. [The Krypton Cipher](#the-krypton-cipher)
        * [Krypton](#Krypton)
        * [KryptonFile](#kryptonfile)
        * [KryptonKEM](#kryptonkem)
    4. [Key Derivation Functions](#key-derivation-functions)
        * [Argon2](#argon2)
        * [Argon2Hash](#argon2hash)
        * [Argon2Key](#argon2key)
        * [KKDF](#kkdf)
    5. [Utilities](#utilities)
        * [DecryptedFile](#decryptedfile)
        * [MemCost](#memcost)
        * [KDFParams](#kdfparams)
        * [PQAVariant](#pqavariant)
        * [SignedFile](#signedfile)
        * [ChunkSize](#chunksize)

<br/>

4. [Links to Source Code](https://github.com/aabmets/quantcrypt/wiki/Links-to-Source-Code)

<br/>

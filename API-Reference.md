## Table of Contents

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
5. [Utilities](#various-utils)
    * [DecryptedFile](#decryptedfile)
    * [MemCost](#memcost)
    * [KDFParams](#kdfparams)
    * [PQAVariant](#pqavariant)
    * [SignedFile](#signedfile)
    * [ChunkSize](#chunksize)
6. [Links to Source Code](#links-to-source-code)

<br/>


## Key Encapsulation Mechanisms

### Kyber

```python
class Kyber(BaseKEM):
    variant: PQAVariant

    def __init__(self, variant: PQAVariant = None) -> None:
        """Initializes the Kyber instance with C extension binaries."""

    @property
    def param_sizes(self) -> KEMParamSizes: 
        """Returns the size of the params of this KEM algorithm."""

    def keygen(self) -> tuple[bytes, bytes]: 
        """Returns a tuple of public key and secret key bytes."""

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Returns a tuple of ciphertext and shared secret bytes."""

    def decaps(self, secret_key: bytes, cipher_text: bytes) -> bytes:
        """Returns the bytes of the decapsulated shared secret."""

    def armor(self, key_bytes: bytes) -> str:
        """Returns a base64-encoded ASCII string of the key bytes."""

    def dearmor(self, armored_key: str) -> bytes:
        """Returns the key bytes from an armored key ASCII string."""
```

[Back to Top](#table-of-contents)
<br/><br/>


## Digital Signature Schemes

### Dilithium

```python
class Dilithium(BaseDSS):
    variant: PQAVariant

    def __init__(self, variant: PQAVariant = None) -> None:
        """Initializes the Dilithium instance with C extension binaries."""

    @property
    def param_sizes(self) -> DSSParamSizes: 
        """Returns the size of the params of this DSS algorithm."""

    def keygen(self) -> tuple[bytes, bytes]: 
        """Returns a tuple of public key and secret key bytes."""

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Returns bytes of the generated signature."""

    def verify(
            self, 
            public_key: bytes, 
            message: bytes, 
            signature: bytes, 
            *, 
            raises: bool = True
        ) -> bool:
        """Returns True on successful signature verification."""

    def sign_file(
            self, 
            secret_key: str | bytes, 
            data_file: str | Path, 
            callback: Optional[Callable] = None
        ) -> SignedFile:
        """Computes and signs the hash of the data file to generate the signature."""

    def verify_file(
            self, 
            public_key: str | bytes, 
            data_file: str | Path, 
            signature: bytes, 
            callback: Optional[Callable] = None, 
            *, 
            raises: bool = True
        ) -> bool:
        """Verifies the signature against the computed hash of the data file."""

    def armor(self, key_bytes: bytes) -> str:
        """Returns a base64-encoded ASCII string of the key bytes."""

    def dearmor(self, armored_key: str) -> bytes:
        """Returns the key bytes from an armored key ASCII string."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### Falcon

```python
class Falcon(BaseDSS):
    variant: PQAVariant

    def __init__(self, variant: PQAVariant = None) -> None:
        """Initializes the Falcon instance with C extension binaries."""

    @property
    def param_sizes(self) -> DSSParamSizes: 
        """Returns the size of the params of this DSS algorithm."""

    def keygen(self) -> tuple[bytes, bytes]: 
        """Returns a tuple of public key and secret key bytes."""

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Returns bytes of the generated signature."""

    def verify(
            self, 
            public_key: bytes, 
            message: bytes, 
            signature: bytes, 
            *, 
            raises: bool = True
        ) -> bool:
        """Returns True on successful signature verification."""

    def sign_file(
            self, 
            secret_key: str | bytes, 
            data_file: str | Path, 
            callback: Optional[Callable] = None
        ) -> SignedFile:
        """Computes and signs the hash of the data file to generate the signature."""

    def verify_file(
            self, 
            public_key: str | bytes, 
            data_file: str | Path, 
            signature: bytes, 
            callback: Optional[Callable] = None, 
            *, 
            raises: bool = True
        ) -> bool:
        """Verifies the signature against the computed hash of the data file."""

    def armor(self, key_bytes: bytes) -> str:
        """Returns a base64-encoded ASCII string of the key bytes."""

    def dearmor(self, armored_key: str) -> bytes:
        """Returns the key bytes from an armored key ASCII string."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### FastSphincs

```python
class FastSphincs(BaseDSS):
    variant: PQAVariant

    def __init__(self, variant: PQAVariant = None) -> None:
        """Initializes the FastSphincs instance with C extension binaries."""

    @property
    def param_sizes(self) -> DSSParamSizes: 
        """Returns the size of the params of this DSS algorithm."""

    def keygen(self) -> tuple[bytes, bytes]: 
        """Returns a tuple of public key and secret key bytes."""

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Returns bytes of the generated signature."""

    def verify(
            self, 
            public_key: bytes, 
            message: bytes, 
            signature: bytes, 
            *, 
            raises: bool = True
        ) -> bool:
        """Returns True on successful signature verification."""

    def sign_file(
            self, 
            secret_key: str | bytes, 
            data_file: str | Path, 
            callback: Optional[Callable] = None
        ) -> SignedFile:
        """Computes and signs the hash of the data file to generate the signature."""

    def verify_file(
            self, 
            public_key: str | bytes, 
            data_file: str | Path, 
            signature: bytes, 
            callback: Optional[Callable] = None, 
            *, 
            raises: bool = True
        ) -> bool:
        """Verifies the signature against the computed hash of the data file."""

    def armor(self, key_bytes: bytes) -> str:
        """Returns a base64-encoded ASCII string of the key bytes."""

    def dearmor(self, armored_key: str) -> bytes:
        """Returns the key bytes from an armored key ASCII string."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### SmallSphincs

```python
class SmallSphincs(BaseDSS):
    variant: PQAVariant

    def __init__(self, variant: PQAVariant = None) -> None:
        """Initializes the SmallSphincs instance with C extension binaries."""

    @property
    def param_sizes(self) -> DSSParamSizes: 
        """Returns the size of the params of this DSS algorithm."""

    def keygen(self) -> tuple[bytes, bytes]: 
        """Returns a tuple of public key and secret key bytes."""

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Returns bytes of the generated signature."""

    def verify(
            self, 
            public_key: bytes, 
            message: bytes, 
            signature: bytes, 
            *, 
            raises: bool = True
        ) -> bool:
        """Returns True on successful signature verification."""

    def sign_file(
            self, 
            secret_key: str | bytes, 
            data_file: str | Path, 
            callback: Optional[Callable] = None
        ) -> SignedFile:
        """Computes and signs the hash of the data file to generate the signature."""

    def verify_file(
            self, 
            public_key: str | bytes, 
            data_file: str | Path, 
            signature: bytes, 
            callback: Optional[Callable] = None, 
            *, 
            raises: bool = True
        ) -> bool:
        """Verifies the signature against the computed hash of the data file."""

    def armor(self, key_bytes: bytes) -> str:
        """Returns a base64-encoded ASCII string of the key bytes."""

    def dearmor(self, armored_key: str) -> bytes:
        """Returns the key bytes from an armored key ASCII string."""
```

[Back to Top](#table-of-contents)
<br/><br/>


## The Krypton Cipher

### Krypton

```python
class Krypton:
    def __init__(
            self, 
            secret_key: bytes, 
            context: bytes = b'', 
            chunk_size: ChunkSize.Atd = None
        ) -> None:
        """
        Creates a new Krypton instance for encrypting and/or decrypting
        multiple messages with the same secret key and configuration.
        """

    def flush(self) -> None:
        """Resets the ciphers internal state."""

    def begin_encryption(self, header: bytes = b'') -> None:
        """Prepares the Krypton instance for encryption mode."""

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypts plaintext into ciphertext."""

    def finish_encryption(self) -> bytes:
        """Finalizes the encryption process."""

    def begin_decryption(self, verif_data: bytes, header: bytes = b'') -> None:
        """Prepares the Krypton instance for decryption mode."""

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypts ciphertext into plaintext."""

    def finish_decryption(self) -> None:
        """Finalizes the decryption process."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### KryptonFile

```python
class KryptonFile:
    def __init__(
            self, 
            secret_key: bytes, 
            context: bytes = b'', 
            callback: Optional[Callable] = None, 
            chunk_size: ChunkSize.Atd = None
        ) -> None:
        """
        Creates a new KryptonFile instance for encrypting and/or decrypting multiple
        files of arbitrary sizes with the same secret key using the same configuration.
        """

    def encrypt(
            self, 
            data_file: str | Path, 
            output_file: str | Path, 
            header: bytes = b''
        ) -> None:
        """
        Reads plaintext from the `data_file` in chunks and encrypts them into
        ciphertext, writing the encrypted ciphertext chunks into the output_file.
        The header data is also written into the `output_file`.
        """

    def decrypt_to_file(
            self, 
            encrypted_file: str | Path, 
            output_file: str | Path
        ) -> bytes:
        """
        Reads ciphertext from the `encrypted_file` in chunks and decrypts them
        into plaintext, writing the decrypted plaintext chunks into the output_file.
        """

    def decrypt_to_memory(self, encrypted_file: str | Path) -> DecryptedFile:
        """
        Reads ciphertext from the `encrypted_file` in chunks and decrypts
        them into plaintext, storing the entire decrypted plaintext into memory.
        """

    @classmethod
    def read_file_header(cls, encrypted_file: str | Path) -> bytes:
        """Reads the header bytes from a Krypton ciphertext file."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### KryptonKEM

```python
class KryptonKEM:
    def __init__(
            self, 
            kem_class: Type[BaseKEM],
            kdf_params: KDFParams = None,
            context: bytes = b"quantcrypt",
            callback: Optional[Callable] = None, 
            chunk_size: ChunkSize.Atd = None
        ) -> None:
        """
        Creates a new KryptonKEM instance for encrypting and/or decrypting
        multiple files of arbitrary sizes with KEM public and private keys
        using the same configuration. Internally uses **KryptonFile** class.
        """

    def encrypt(
            self, 
            public_key: str | bytes,
            data_file: str | Path, 
            output_file: str | Path
        ) -> None:
        """
        Encapsulates the provided public_key into a shared secret, which is
        transformed with Argon2.Key into a 64 byte key for the KryptonFile class.
        Then, encrypts the plaintext data from the data_file and writes it into 
        the output_file along with any necessary metadata to decrypt the file 
        with the secret_key of the KEM keypair.
        """

    def decrypt_to_file(
            self, 
            secret_key: str | bytes,
            encrypted_file: str | Path, 
            output_file: str | Path = None
        ) -> bytes:
        """
        Decapsulates the shared secret from the file metadata using the 
        provided KEM secret key, which is then transformed with Argon2.Key
        into a 64 byte key for the KryptonFile class. Then, decrypts the
        ciphertext data from the encrypted file and writes the plaintext 
        into the output_file, recreating the original plaintext file.
        """

    def decrypt_to_memory(
            self, 
            secret_key: str | bytes, 
            encrypted_file: str | Path
        ) -> DecryptedFile:
        """
        Decapsulates the shared secret from the file metadata using the 
        provided KEM secret key, which is then transformed with Argon2.Key
        into a 64 byte key for the KryptonFile class. Then, decrypts the
        ciphertext data from the encrypted file and writes the plaintext 
        into memory. **Note:** Do NOT decrypt huge files (>100MB) into 
        memory, use your best judgement.
        """
```

[Back to Top](#table-of-contents)
<br/><br/>


## Key Derivation Functions

### Argon2

```python
class Argon2:
    Hash = Argon2Hash
    Key = Argon2Key
```

[Back to Top](#table-of-contents)
<br/><br/>


### Argon2Hash

```python
class Argon2Hash(BaseArgon2):
    public_hash: Optional[str] = None
    rehashed: bool = False
    verified: bool = False

    def __init__(
            self,
            password: str | bytes,
            verif_hash: str | bytes = None,
            *,
            min_years: int = 1,
            params: KDFParams = None
	) -> None:
        """
        Computes the Argon2 hash immediately on class 
        instantiation using the provided parameters.
        """
```

[Back to Top](#table-of-contents)
<br/><br/>


### Argon2Key

```python
class Argon2Key(BaseArgon2):
    secret_key: Optional[bytes] = None
    public_salt: Optional[str] = None

    def __init__(
            self,
            password: str | bytes,
            public_salt: str | bytes = None,
            *,
            min_years: int = 10,
            params: KDFParams = None
	) -> None:
        """
        Computes the Argon2 derived secret key immediately on 
        class instantiation using the provided parameters.
        """
```

[Back to Top](#table-of-contents)
<br/><br/>


### KKDF

```python
class KKDF:
    def __new__(
            cls,
            master: bytes,
            key_len: int = 32,
            num_keys: int = 1,
            salt: bytes = None,
            context: bytes = None
	) -> tuple[bytes, ...]:
        """
        Computes the KMAC-KDF derived secret keys immediately 
        on class instantiation using the provided parameters. 
        Returns the generated keys as a tuple of bytes.
        """
```

[Back to Top](#table-of-contents)
<br/><br/>


## Utilities

### DecryptedFile

```python
@dataclass
class DecryptedFile:
    plaintext: bytes
    header: bytes
```

[Back to Top](#table-of-contents)
<br/><br/>


### MemCost

```python
class MemCost:
    MB = MemCostMB
    GB = MemCostGB

class MemCostMB(dict):
    def __init__(self, size: Literal[32, 64, 128, 256, 512]) -> None:
        """Converts the size input argument value of megabytes to kilobytes."""

class MemCostGB(dict):
    def __init__(self, size: Literal[1, 2, 3, 4, 5, 6, 7, 8]) -> None:
        """Converts the size input argument value of gigabytes to kilobytes."""
```

[Back to Top](#table-of-contents)
<br/><br/>


### KDFParams

```python
class KDFParams(DotMap):
    def __init__(
            self,
            memory_cost: MemCostMB | MemCostGB,
            parallelism: int,
            time_cost: int,
            hash_len: int = 32,
            salt_len: int = 32
        ) -> None:
        """
        Custom parameters for altering the security
        level of key derivation functions.
        """
```

[Back to Top](#table-of-contents)
<br/><br/>


### PQAVariant

```python
class PQAVariant(Enum):
    CLEAN = "clean"
    AVX2 = "avx2"
```

[Back to Top](#table-of-contents)
<br/><br/>


### SignedFile

```python
@dataclass
class SignedFile:
    algo_name: str
    signature: bytes
    file_digest: bytes
```

[Back to Top](#table-of-contents)
<br/><br/>


### ChunkSize

```python
class ChunkSize:
    KB = ChunkSizeKB
    MB = ChunkSizeMB

class ChunkSizeKB(dict):
    def __init__(self, size: Literal[1, 2, 4, 8, 16, 32, 64, 128, 256]) -> None:
        """Converts the size input argument value of kilobytes to bytes."""

class ChunkSizeMB(dict):
    def __init__(self, size: Literal[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) -> None:
        """Converts the size input argument value of megabytes to bytes."""
```

[Back to Top](#table-of-contents)
<br/><br/>


## Links to Source Code

All components are defined in the `quantcrypt/internal` subpath.

<table>
  <tr>
    <th>Component</th>
    <th>Link</th>
  </tr>
  <tr>
    <td>KEM</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/pqa/kem.py">pqa/kem.py</a></td>
  </tr>
  <tr>
    <td>DSS</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/pqa/dss.py">pqa/dss.py</a></td>
  </tr>
  <tr>
    <td>Krypton</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/cipher/krypton.py">cipher/krypton.py</a></td>
  </tr>
  <tr>
    <td>KryptonFile</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/cipher/krypton_file.py">cipher/krypton_file.py</a></td>
  </tr>
  <tr>
    <td>KryptonKEM</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/cipher/krypton_kem.py">cipher/krypton_kem.py</a></td>
  </tr>
  <tr>
    <td>Argon2</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/argon2_kdf.py">kdf/argon2_kdf.py</a>
  </td>
  <tr>
    <td>Argon2Hash</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/argon2_kdf.py">kdf/argon2_kdf.py</a></td>
  </tr>
  <tr>
    <td>Argon2Key</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/argon2_kdf.py">kdf/argon2_kdf.py</a></td>
  </tr>
  <tr>
    <td>KKDF</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/kmac_kdf.py">kdf/kmac_kdf.py</a></td>
  </tr>
  <tr>
    <td>DecryptedFile</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/cipher/krypton_file.py">cipher/krypton_file.py</a></td>
  </tr>
  <tr>
    <td>MemCost</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/common.py">kdf/common.py</a></td>
  </tr>
  <tr>
    <td>KDFParams</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/kdf/common.py">kdf/common.py</a></td>
  </tr>
  <tr>
    <td>PQAVariant</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/pqa/common.py">pqa/common.py</a></td>
  </tr>
  <tr>
    <td>SignedFile</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/pqa/dss.py">pqa/dss.py</a></td>
  </tr>
  <tr>
    <td>ChunkSize</td>
    <td><a href="https://github.com/aabmets/quantcrypt/blob/main/quantcrypt/internal/chunksize.py">chunksize.py</a></td>
  </tr>
</table>


[Back to Top](#table-of-contents)
<br/><br/>

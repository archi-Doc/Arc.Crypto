# Arc.Crypto

Arc.Crypto is a .NET library of cryptographic primitives, fast hashes, random number generators, and text encoders. Most APIs are static, thread-safe methods that work on spans, avoid managed allocation, and use hardware acceleration where available.

- [Overview](#overview): installation and [which API to use](#which-api-should-i-use)
- [Quick start](#quick-start): copy-and-paste examples
- [Features](#features): [conventions](#conventions), [encryption](#secret-key-encryption), [passwords](#passwords), [public keys](#public-keys), [hashes](#cryptographic-hashes), [random numbers](#random-numbers), [encoding](#encoding), [comparers](#array-comparers), [elliptic curves](#elliptic-curve-helpers)
- [Important notes](#important-notes): security, object lifetime, thread safety, portability
- [Other information](#other-information): platforms, acceleration, testing, migration, license

## Overview

```sh
dotnet add package Arc.Crypto
```

```csharp
using Arc.Crypto;    // Everything except the elliptic-curve helpers.
using Arc.Crypto.EC; // Secp256k1Curve and Secp256r1Curve.
```

Requires .NET 11. The package depends on `libsodium` and `Arc.Collections`. Every public member has XML documentation with exact sizes, exceptions, and examples.

### Which API should I use?

| Task | API |
| --- | --- |
| Encrypt data with a secret key | `Aegis256` (default choice) |
| Encrypt data with a password | `PasswordEncryption` |
| Store and check a login password | `CryptoPasswordHash.GetHashString` / `VerifyHashString` |
| Derive a key from a password | `CryptoPasswordHash.DeriveKey` |
| Derive a key from another high-entropy key | `Blake3Hasher.NewDeriveKey` |
| Sign and verify a message | `CryptoSign`; `Ed25519ph` if the message arrives in fragments |
| Encrypt for a recipient's public key | `CryptoBox` |
| Sign and encrypt with keys from one seed | `CryptoDual` |
| Create keys, nonces, salts, and seeds | `CryptoRandom.NextBytes` |
| Get secure random numbers from any thread | `RandomVault.Default` |
| Get reproducible random numbers (not secure) | `Xoshiro256StarStar` with a seed |
| Compute a cryptographic hash | `Blake3`; `Sha2Helper` or `Sha3Helper` if a standard requires SHA |
| Hash data in parts, or compute a MAC | `Blake3Hasher` |
| Compute a fast hash or checksum (not secure) | `XxHash3`; `Crc32` or `Adler32` for existing formats |
| Convert bytes to text | `FastBase64`, `FastBase64Url`, `Hex`, or `Base32Sort` (keeps the sort order) |

## Quick start

### Encrypt with a key

```csharp
var key = new byte[Aegis256.KeySize];
CryptoRandom.NextBytes(key);

var nonce = new byte[Aegis256.NonceSize];
CryptoRandom.NextBytes(nonce); // New nonce for every message. Send it with the ciphertext.

ReadOnlySpan<byte> message = "Hello"u8;
var ciphertext = new byte[message.Length + Aegis256.MinTagSize];
Aegis256.Encrypt(ciphertext, message, nonce, key);

var plaintext = new byte[ciphertext.Length - Aegis256.MinTagSize];
if (!Aegis256.TryDecrypt(plaintext, ciphertext, nonce, key))
{
    // Wrong key or modified data. Do not use the plaintext.
}
```

### Encrypt with a password

```csharp
PasswordEncryption.Encrypt("Hello"u8, "password", out byte[] encrypted);
if (PasswordEncryption.TryDecrypt(encrypted, "password", out byte[]? decrypted))
{
    // The password is correct and the data is authentic.
}
```

### Store and check a login password

```csharp
string stored = CryptoPasswordHash.GetHashString("password"); // Contains its own salt and cost.
bool matches = CryptoPasswordHash.VerifyHashString(stored, "password");
```

### Sign and verify

```csharp
var secretKey = new byte[CryptoSign.SecretKeySize];
var publicKey = new byte[CryptoSign.PublicKeySize];
CryptoSign.CreateKeyPair(secretKey, publicKey);

var signature = new byte[CryptoSign.SignatureSize];
CryptoSign.Sign("Hello"u8, secretKey, signature);
bool valid = CryptoSign.Verify("Hello"u8, publicKey, signature);
```

### Encrypt for a recipient

```csharp
var aliceSecretKey = new byte[CryptoBox.SecretKeySize];
var alicePublicKey = new byte[CryptoBox.PublicKeySize];
var bobSecretKey = new byte[CryptoBox.SecretKeySize];
var bobPublicKey = new byte[CryptoBox.PublicKeySize];
CryptoBox.CreateKeyPair(aliceSecretKey, alicePublicKey);
CryptoBox.CreateKeyPair(bobSecretKey, bobPublicKey);

// Alice encrypts for Bob: her secret key and his public key.
ReadOnlySpan<byte> message = "Hello"u8;
var nonce = new byte[CryptoBox.NonceSize];
CryptoRandom.NextBytes(nonce);
var ciphertext = new byte[message.Length + CryptoBox.MacSize];
CryptoBox.Encrypt(message, nonce, aliceSecretKey, bobPublicKey, ciphertext);

// Bob decrypts: his secret key and her public key.
var plaintext = new byte[ciphertext.Length - CryptoBox.MacSize];
bool valid = CryptoBox.TryDecrypt(ciphertext, nonce, bobSecretKey, alicePublicKey, plaintext);
```

### Hash

```csharp
ReadOnlySpan<byte> data = "Hello"u8;
byte[] digest = Blake3.Get256ByteArray(data);

Span<byte> sha256 = stackalloc byte[32]; // No allocation.
Sha2Helper.Get256Span(data, sha256);

using var hasher = Blake3Hasher.New(); // For data supplied in parts.
hasher.Update("Hel"u8);
hasher.Update("lo"u8);
var sameDigest = new byte[Blake3.HashLength];
hasher.FinalizeHash(sameDigest);

ulong fastHash = XxHash3.Hash64(data); // Not cryptographic.
```

### Generate random numbers

```csharp
int dice = RandomVault.Default.NextInt32(1, 7); // 1 to 6. Secure and thread-safe.

var random = new Xoshiro256StarStar(42); // Reproducible. Not secure, not thread-safe.
double fraction = random.NextDouble(); // [0, 1)
```

### Encode

```csharp
byte[] data = [0, 1, 2, 3];
string hex = Hex.FromBytesToString(data); // "00010203"
string base64 = FastBase64.EncodeToString(data); // "AAECAw=="
string url = FastBase64Url.EncodeToString(data); // "AAECAw"
string base32 = Base32Sort.Default.FromBytesToString(data); // "000H40S"
byte[] decoded = FastBase64.Decode(base64);
```

## Features

### Conventions

- **Sizes.** Allocate buffers with the size constants of each class. A number in a parameter name (`nonce24`, `publicKey32`) is the exact size in bytes. Encryption, decryption, key, and signature buffers must have exactly the documented size; otherwise, an `ArgumentException` or `ArgumentOutOfRangeException` is thrown.
- **Failure.** `TryDecrypt` and `Verify*` return `false` for a wrong key or modified data. Always check the result. Wrong sizes still throw, including a ciphertext shorter than its tag, so check the length of untrusted data first (`PasswordEncryption.TryDecrypt` returns `false` for input that is too short).
- **Parameter order differs between the encryption classes.** The spans have the same type, so the compiler does not detect a mix-up:

| Method | Order |
| --- | --- |
| `Aegis256`, `Aegis128L` | **output**, input, nonce, key, [associated data], [tag size] |
| `CryptoSecretBox` | input, nonce, key, **output** |
| `CryptoBox` | input, nonce, own secret key, other side's public key, **output** |
| `PasswordEncryption` | input, password, **output** |

### Secret-key encryption

| Class | Algorithm | Key | Nonce | Tag | Output layout |
| --- | --- | --- | --- | --- | --- |
| `Aegis256` | AEGIS-256 | 32 | 32 | 16 or 32 | encrypted message, tag |
| `Aegis128L` | AEGIS-128L | 16 | 16 | 16 or 32 | encrypted message, tag |
| `CryptoSecretBox` | XSalsa20-Poly1305 | 32 | 24 | 16 | tag, encrypted message |

- The nonce is not part of the output. Store or send it with the ciphertext; it does not need to be secret.
- AEGIS accepts associated data: extra data that is authenticated but neither encrypted nor stored in the output. Pass the same data to `TryDecrypt`.
- The AEGIS tag size is 16 bytes (`MinTagSize`) by default. Pass `tagSize: Aegis256.MaxTagSize` to both methods for 32 bytes. A tag size of 0 disables tamper detection.
- If authentication fails, AEGIS clears the plaintext buffer; `CryptoSecretBox` and `CryptoBox` do not write a usable plaintext.
- In-place operation is supported. With AEGIS, an output that overlaps the input must start at the same address or before it.
- Choose `CryptoSecretBox` for libsodium/NaCl compatibility, or when hardware AES may be unavailable (see [Security](#security)).

### Passwords

**`PasswordEncryption`** derives a key with Argon2id (2 passes, 64 MiB) and encrypts with AEGIS-256. The output is `[salt: 32][encrypted data][tag: 16]`, 48 bytes longer than the plaintext, and needs only the password to decrypt. Overloads return a new array or write to a span of the exact size.

**`CryptoPasswordHash`** provides Argon2id directly:

- `GetHashString` returns an ASCII string (`$argon2id$...`, at most 127 characters) for a user database. It differs on every call, so compare it only with `VerifyHashString`.
- `DeriveKey` turns a password and a 16-byte salt into a key of at least 16 bytes. Store the salt and the cost settings to derive the same key again.
- `OperationLimit` and `MemoryLimit` set the cost: `Interactive` (default, 64 MiB), `Moderate` (256 MiB), or `Sensitive` (1 GiB). `VerifyHashString` reads the cost from the hash string and ignores these arguments.

```csharp
var salt = new byte[CryptoPasswordHash.SaltSize];
CryptoRandom.NextBytes(salt); // Store it to derive the same key again.
var key = new byte[Aegis256.KeySize];
CryptoPasswordHash.DeriveKey("password", salt, key);
```

Every call takes tens of milliseconds or more by design. To encrypt many messages with one password, call `DeriveKey` once and use `Aegis256`.

String passwords are encoded as UTF-8. The overloads for UTF-8 bytes give the same result.

### Public keys

| Class | Algorithm | Seed | Secret key | Public key | Output |
| --- | --- | --- | --- | --- | --- |
| `CryptoSign`, `Ed25519ph` | Ed25519, Ed25519ph (RFC 8032) | 32 | 64 | 32 | signature: 64 |
| `CryptoBox` | X25519 + XSalsa20-Poly1305 | 32 | 32 | 32 | nonce: 24, tag: 16 (before the message) |

- `CreateKeyPair` creates a random key pair, or a reproducible one from a seed.
- `Ed25519ph` signs a message supplied in fragments. It uses the same keys as `CryptoSign`, but the signatures are not interchangeable.

```csharp
var secretKey = new byte[CryptoSign.SecretKeySize];
var publicKey = new byte[CryptoSign.PublicKeySize];
var signature = new byte[CryptoSign.SignatureSize];
CryptoSign.CreateKeyPair(secretKey, publicKey);

var ph = Ed25519ph.New();
ph.Update("Hel"u8);
ph.Update("lo"u8);
ph.FinalizeAndSign(secretKey, signature); // Resets the state.
ph.Update("Hello"u8);
bool valid = ph.FinalizeAndVerify(publicKey, signature);
```

- `CryptoBox.DeriveSharedSecret` returns the raw X25519 shared secret. Do not use it directly as a key: pass it through a KDF together with both public keys in a fixed order (see the [libsodium guidance](https://doc.libsodium.org/advanced/scalar_multiplication)).
- `CryptoBox.Encrypt` and `DeriveSharedSecret` throw `CryptographicException` for an invalid public key, such as all zeros.
- Signing keys and encryption keys are different types of keys. `CryptoDual` creates both from one seed and converts between them. Its encryption public key stores an extra sign bit in the top bit, so compare such keys with `CryptoDual.BoxPublicKeyEquals`. Conversions do not validate the input.

### Cryptographic hashes

| Algorithm | One-shot (static) | Data in parts |
| --- | --- | --- |
| BLAKE3 | `Blake3` | `Blake3Hasher` |
| BLAKE2b-256/512 | `Blake2B` | - |
| SHA-256/384/512 | `Sha2Helper` | `Sha2_256`, `Sha2_384`, `Sha2_512` |
| SHA3-256/384/512 | `Sha3Helper` | `Sha3_256`, `Sha3_384`, `Sha3_512` |
| SHA-1 (legacy formats only) | - | `Sha1` |

- One-shot methods are named by size and result type: `Get256Span` writes to a buffer, `Get256ByteArray` returns an array, and `Get256UInt64` returns a tuple of 64-bit words. `Blake3` and `Blake2B` need a buffer of exactly the digest size; SHA accepts a larger one.
- `Blake3Hasher` also supports keyed hashing (`NewKeyed`, 32-byte key), key derivation (`NewDeriveKey`), output of any length (`FinalizeHash` fills the span), and multi-threaded input (`UpdateParallel`, for 128 KiB or more per call). Finalizing does not reset the state; call `Reset` before hashing other data.

```csharp
var masterKey = new byte[32];
CryptoRandom.NextBytes(masterKey); // High-entropy key material, not a password.

using var kdf = Blake3Hasher.NewDeriveKey("MyApp 2026-01-01 session key"); // Unique context for this purpose.
kdf.Update(masterKey);
var sessionKey = new byte[32];
kdf.FinalizeHash(sessionKey);
```

### Non-cryptographic hashes

| Algorithm | One-shot (static) | Data in parts |
| --- | --- | --- |
| xxHash3 (64-bit) | `XxHash3.Hash64(data, seed)` | `new XxHash3(seed)`: `Append`, `GetCurrentHashAsUInt64`, `Reset` |
| FarmHash (64-bit, farmhashxo) | `FarmHash.Hash64` | `new FarmHash()`: `Append`, `FinalizeHash`, `Reset` |
| xxHash64, xxHash32 | `XxHash64.Hash64`, `XxHash32.Hash32` | `IHash` methods |
| CRC-32 (IEEE, zlib), Adler-32 (RFC 1950) | `Crc32.Hash32`, `Adler32.Hash32` | `IHash` methods |

The values of `XxHash3`, `XxHash64`, `XxHash32`, and `Crc32` are the same as in `System.IO.Hashing`. Overloads that take a `string` hash its raw UTF-16 bytes, not UTF-8.

**`IHash`** is the common interface of `Crc32`, `Adler32`, `XxHash32`, `XxHash64`, and the SHA classes, for choosing an algorithm at run time. It has a one-shot `GetHash` and the incremental methods `HashInitialize`, `HashUpdate`, and `HashFinal`. Call `HashInitialize` before every calculation, because `HashFinal` does not reset all implementations.

```csharp
IHash hash = new Crc32();
hash.HashInitialize();
hash.HashUpdate("Hel"u8);
hash.HashUpdate("lo"u8);
byte[] checksum = hash.HashFinal(); // 4 bytes in native byte order.
```

### Random numbers

| Class | Secure | Thread-safe | Without a seed |
| --- | --- | --- | --- |
| `CryptoRandom` (bytes only) | Yes | Yes | - |
| `RandomVault.Default`, `Aegis`, `SystemRng`, `Libsodium` | Yes | Yes | - |
| `RandomVault.Xoshiro` | **No** | Yes | - |
| `AegisRandom` (bytes only) | Yes | No | - |
| `Xoshiro256StarStar`, `Xoroshiro128StarStar` | **No** | No | Random seed |
| `MersenneTwister` (MT19937-64) | **No** | No | Random seed |
| `Xorshift` | **No** | No | **Fixed seed**: always the same sequence |

`RandomVault` and the seeded generators share the methods of `RandomUInt64Base`:

| Method | Range |
| --- | --- |
| `NextInt32(max)`, `NextInt64(max)` | [0, max) |
| `NextInt32(min, max)`, `NextInt64(min, max)` | [min, max) |
| `NextInt32()`, `NextInt64()` | All values, **including negative ones** |
| `NextInt31()`, `NextInt63()` | Non-negative values |
| `NextUInt32()`, `NextUInt64()` | All values |
| `NextDouble()`, `NextSingle()` | [0, 1) |
| `NextDoubleInclusive()`, `NextDoubleExclusive()` | [0, 1], (0, 1) |
| `NextBytes(span)` | Fills the span |

Bounded integers have no modulo bias. `new RandomVault(generator.NextBytes)` makes any generator thread-safe; do not use that generator directly afterward.

### Encoding

| Class | Format | Decoding of invalid input |
| --- | --- | --- |
| `FastBase64` | Base64 (RFC 4648) with padding | `TryDecode` returns `false`; `Decode` throws `FormatException` |
| `FastBase64Url` | URL-safe Base64 without padding | Same as `FastBase64` |
| `Base32Sort.Default` | Base32 that keeps the sort order, without padding | Span methods return `false`; array methods return an **empty array** |
| `Hex` | Lower-case hexadecimal | Throws `ArgumentException` (odd length) or `FormatException` |

- **Base64.** Methods accept UTF-8 (`byte`) or UTF-16 (`char`) spans and strings. Use `GetEncodedLength` and `GetMaxDecodedLength` to size buffers. Decoding accepts input with or without padding, but rejects whitespace and non-zero unused bits (for example `AB==`, which `Convert.FromBase64String` accepts).
- **Base32Sort.** The alphabet is `0123456789ABCEFGHJKMNPQRSTUVWXYZ`, which is not compatible with RFC 4648 or Crockford's Base32. Decoding accepts lower-case letters, reads `I`, `i`, `l` as `1` and `O`, `o` as `0`, and rejects `D`, `d`, and `L`. Trailing bits that do not complete a byte are ignored, so different strings can decode to the same bytes.

```csharp
string text = FastBase64Url.EncodeToString("Hello"u8);
var buffer = new byte[FastBase64Url.GetMaxDecodedLength(text.Length)];
if (FastBase64Url.TryDecode(text, buffer, out int written))
{
    ReadOnlySpan<byte> decoded = buffer.AsSpan(0, written);
}
```

### Array comparers

`Utf8StringEqualityComparer` (`byte[]`) and `Utf16StringEqualityComparer` (`char[]`) compare arrays by content, for use as dictionary keys. They support lookups with a span, without allocation.

```csharp
var dictionary = new Dictionary<byte[], int>(Utf8StringEqualityComparer.Default);
dictionary["key"u8.ToArray()] = 1;
var lookup = dictionary.GetAlternateLookup<ReadOnlySpan<byte>>();
bool found = lookup.TryGetValue("key"u8, out int value);
```

The comparison is ordinal. Hash codes differ between processes, so do not store them, and do not modify an array while it is a key.

### Elliptic-curve helpers

`Arc.Crypto.EC` provides `Secp256k1Curve.Instance` and `Secp256r1Curve.Instance` with point compression (`CompressY`, `DecompressY`), private key validation (`IsValidSeed`), and field arithmetic (`Element*`). It does not implement ECDSA or ECDH; use `System.Security.Cryptography` for them.

- Coordinates, seeds, and curve parameters are big-endian bytes. Field elements are eight 32-bit words, least significant word first, and must be below the field prime.
- `DecompressY` returns `null` if the point is not on the curve.
- `IsValidSeed` is stricter than the mathematical definition: it also rejects keys that are too regular. It does not measure entropy.

## Important notes

### Security

- **Never reuse a nonce with the same key.** Create a new one with `CryptoRandom.NextBytes` for every message. With `Aegis128L`, do not encrypt more than 2^48 messages with one key; the other classes have no such practical limit.
- **Do not use a password as a key.** Use `PasswordEncryption` or `CryptoPasswordHash`, not a plain hash.
- **Reject empty passwords.** `PasswordEncryption` accepts one for compatibility, but then provides no protection.
- **Do not use non-cryptographic hashes or `RandomVault.Xoshiro` for security**, such as for authentication, keys, or tokens.
- **AES without hardware support is not constant-time.** AEGIS and `AegisRandom` (and therefore `PasswordEncryption` and `RandomVault.Default`) then use lookup tables that may leak secrets through cache timing. This affects, for example, WASM, RISC-V, and ARM cores without crypto extensions. `CryptoSecretBox` and `CryptoRandom` do not depend on AES.
- `RandomVault` keeps generated bytes in its buffer until the next refill. Create long-lived keys with `CryptoRandom.NextBytes`, which keeps no copy.

### Object lifetime

- `Blake3Hasher` owns native memory. Dispose it exactly once and never copy it, for example by passing it by value.
- `Ed25519ph` and `FarmHash` are mutable ref structs. Pass them by `ref`; a copy has its own state.
- Dispose `Sha1`, `Sha2_256`, `Sha2_384`, and `Sha2_512`.

### Thread safety

- **Thread-safe:** all static methods, `RandomVault`, the `Base32Sort` converters, the comparers, and the curve instances.
- **Not thread-safe:** `IHash` objects, `Blake3Hasher`, `XxHash3` and `FarmHash` instances, `Ed25519ph`, `AegisRandom`, and the seeded generators. Use one instance per thread.

### Portability of stored values

- `Get*UInt64` tuples and the `IHash` results of `Crc32`, `Adler32`, `XxHash32`, and `XxHash64` use the native byte order, which is little-endian on common platforms. `System.IO.Hashing` returns xxHash bytes in big-endian order. The digest bytes of cryptographic hashes are the same on all platforms.
- `PasswordEncryption` output contains no version or cost fields. Add your own version field if the format may change.

## Other information

### Platforms and native libraries

| Native library | Used by | Source |
| --- | --- | --- |
| libsodium | `CryptoSecretBox`, `CryptoBox`, `CryptoSign`, `CryptoDual`, `Ed25519ph`, `CryptoPasswordHash`, `PasswordEncryption`, `CryptoRandom`, `Blake2B`, `Sha2Helper.Get512SpanLibsodium` | `libsodium` NuGet package |
| blake3_dotnet | `Blake3`, `Blake3Hasher` | Bundled for win-x64, win-x86, win-arm64, linux-x64, linux-arm64, linux-arm, linux-musl-x64, linux-musl-arm64, osx-x64, and osx-arm64 (built from `lib/blake3_dotnet`) |

Everything else is managed code. The NuGet package provides the native library for the target runtime identifier (RID); a project reference copies the BLAKE3 library for all bundled RIDs (about 4 MB) and loads the matching one. Deploy the complete output directory, including its native libraries.

Native AOT and trimming are supported. CI publishes the `AotSmoke` project as Native AOT on win-x64 and linux-x64, and runs the tests on linux-x64 and linux-arm64.

### Hardware acceleration

Selected at run time. The results are the same on every path.

| Feature | Accelerated paths | Fallback |
| --- | --- | --- |
| AEGIS, `AegisRandom` | x86 AES-NI, ARMv8 AES | Table-based software AES |
| `Crc32` | x86 PCLMULQDQ, ARM64 PMULL and CRC32 | Slicing-by-8 tables |
| `Adler32` | AVX2, SSSE3, AdvSimd | Scalar |
| `XxHash3` | AVX2, SSE2, AdvSimd | Scalar |
| `FastBase64`, `FastBase64Url` | AVX2, SSSE3 + SSE4.1; encoding only on ARM64 | Scalar |
| `Base32Sort` | SSSE3, AdvSimd | Table lookups |
| `MersenneTwister` | AVX2, SSE2, AdvSimd | Scalar |

### Building and testing

```sh
dotnet build Arc.Crypto.slnx -c Release
dotnet test --project Test/Test.csproj -c Release --no-build
```

The tests use known-answer vectors and cross-checks against the BCL, `System.IO.Hashing`, and libsodium. To test the fallback paths, repeat the run with one of these environment variables:

| Variable | Tested paths |
| --- | --- |
| `DOTNET_EnableHWIntrinsic=0` | Scalar code (all architectures) |
| `DOTNET_EnableAVX2=0` | SSSE3 and Vector128 (x86/x64) |
| `DOTNET_EnableAES=0` | Software AES and table-based CRC-32 (x86/x64) |
| `DOTNET_EnableArm64Aes=0`, `DOTNET_EnableArm64Crc32=0` | The same on ARM64 |

One test needs about 3 GB of memory and runs only on request:

```sh
dotnet Test/bin/Release/net11.0/Test.dll -method Test.FastBase64EncodeTest.EncodeToCharsAroundTwoToTheThirtyChars -explicit only
```

Benchmarks use BenchmarkDotNet:

```sh
dotnet run --project Benchmark/Benchmark.csproj -c Release -- --filter '*HashBenchmark*'
```

[doc/BenchmarkResults.md](https://github.com/archi-Doc/Arc.Crypto/blob/main/doc/BenchmarkResults.md) and [HashBenchmark.md](https://github.com/archi-Doc/Arc.Crypto/blob/main/HashBenchmark.md) contain historical results from older hardware and implementations.

### Migration

Some public names changed in earlier versions to follow the .NET naming guidelines (for example, `Base64` became `FastBase64`). See [Arc.Crypto Name Changes](https://github.com/archi-Doc/Arc.Crypto/blob/main/doc/Arc.Crypto%20Name%20Changes.md) for the complete list.

### License

[MIT License](https://github.com/archi-Doc/Arc.Crypto/blob/main/LICENSE)

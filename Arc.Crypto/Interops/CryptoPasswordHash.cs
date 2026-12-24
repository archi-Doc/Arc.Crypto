// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Arc.Crypto;

/// <summary>
/// Argon2id password hashing (Libsodium crypto_pwhash).<br/>
/// To store and check login passwords, use <see cref="GetHashString"/> and <see cref="VerifyHashString(string, string, OperationLimit, MemoryLimit)"/>.<br/>
/// To turn a password into an encryption key, use <see cref="DeriveKey(ReadOnlySpan{char}, ReadOnlySpan{byte}, Span{byte}, OperationLimit, MemoryLimit)"/>.
/// </summary>
/// <remarks>
/// Hashing is slow and memory-hungry by design: tens of milliseconds and 64 MiB with the default (Interactive) limits, over a second and 1 GiB with Sensitive.
/// It runs on the calling thread, and the memory is native, so it does not appear in managed allocation measurements.<br/>
/// To encrypt data with a password in one step, use <see cref="PasswordEncryption"/>.<br/>
/// A <see cref="string"/> or character password is encoded as UTF-8, so it is equivalent to the UTF-8 overload with the same text. Temporary password bytes are cleared after use.<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// // Login password: store the string, which contains its own salt and cost.
/// string stored = CryptoPasswordHash.GetHashString("password");
/// bool matches = CryptoPasswordHash.VerifyHashString(stored, "password");
///
/// // Encryption key: store the salt and the limits to derive the same key again.
/// var salt = new byte[CryptoPasswordHash.SaltSize];
/// CryptoRandom.NextBytes(salt);
/// var key = new byte[Aegis256.KeySize];
/// CryptoPasswordHash.DeriveKey("password", salt, key);
/// </code>
/// </example>
public static class CryptoPasswordHash
{
    /// <summary>
    /// The minimum size of a derived key in bytes (16).
    /// </summary>
    public const int MinimumKeySize = 16; // crypto_pwhash_BYTES_MIN crypto_pwhash_argon2id_BYTES_MIN

    /// <summary>
    /// The salt size in bytes (16).
    /// </summary>
    public const int SaltSize = 16; // crypto_pwhash_SALTBYTES crypto_pwhash_argon2id_SALTBYTES

    /// <summary>
    /// The maximum size of a hash string in bytes (128), including a terminating null character. The returned hash strings have at most 127 characters.
    /// </summary>
    public const int MaxHashStringLength = 128; // crypto_pwhash_STRBYTES crypto_pwhash_argon2id_STRBYTES

    private const int DefaultAlgorithm = 2; // crypto_pwhash_ALG_DEFAULT crypto_pwhash_ALG_ARGON2ID13 crypto_pwhash_argon2id_ALG_ARGON2ID13
    private const int MaxStackKeySize = 64;

    /// <summary>
    /// The computational cost of Argon2id: the number of passes over the memory.
    /// </summary>
    public enum OperationLimit
    {
        /// <summary>
        /// 2 passes (default). Suitable for interactive use, such as login.
        /// </summary>
        Interactive = 2, // crypto_pwhash_argon2id_OPSLIMIT_INTERACTIVE 2U

        /// <summary>
        /// 3 passes. A balance between <see cref="Interactive"/> and <see cref="Sensitive"/>.
        /// </summary>
        Moderate = 3, // crypto_pwhash_argon2id_OPSLIMIT_MODERATE 3U

        /// <summary>
        /// 4 passes. Suitable for highly sensitive data.
        /// </summary>
        Sensitive = 4, // crypto_pwhash_argon2id_OPSLIMIT_SENSITIVE 4U
    }

    /// <summary>
    /// The memory used by Argon2id, in bytes. Custom sizes can be cast to this type.
    /// </summary>
    public enum MemoryLimit
    {
        /// <summary>
        /// 64 MiB (default). Suitable for interactive use, such as login.
        /// </summary>
        Interactive = 67108864, // 64 MiB

        /// <summary>
        /// 256 MiB. A balance between <see cref="Interactive"/> and <see cref="Sensitive"/>.
        /// </summary>
        Moderate = 268435456, // 256 MiB

        /// <summary>
        /// 1 GiB. Suitable for highly sensitive data.
        /// </summary>
        Sensitive = 1073741824, // 1024 MiB
    }

    /// <summary>
    /// Derives a key from a password and a salt. The same password, salt, key size and limits always give the same key.
    /// </summary>
    /// <param name="password">The password (encoded as UTF-8; unpaired surrogates become U+FFFD).</param>
    /// <param name="salt16">The salt. The size must be <see cref="SaltSize"/> (16 bytes). Use a random salt for each password and store it; it is not secret.</param>
    /// <param name="key">The buffer that receives the key: at least <see cref="MinimumKeySize"/> (16) bytes. The whole buffer is filled.
    /// It may overlap <paramref name="salt16"/>.</param>
    /// <param name="operationLimit">The computational cost. The default is 2 passes.</param>
    /// <param name="memoryLimit">The memory cost. The default is 64 MiB.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="salt16"/> is invalid, or <paramref name="key"/> is too short.</exception>
    /// <exception cref="CryptographicException">Key derivation failed, typically because the memory could not be allocated; <paramref name="key"/> is cleared.</exception>
    public static void DeriveKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt16, Span<byte> key, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        Span<byte> buffer = stackalloc byte[Utf8Password.StackSize];
        using var utf8 = new Utf8Password(password, buffer);
        DeriveKey(utf8.Bytes, salt16, key, operationLimit, memoryLimit);
    }

    /// <summary>
    /// Derives a key from a UTF-8 password and a salt. The same password, salt, key size and limits always give the same key.
    /// </summary>
    /// <param name="utf8Password">The password as UTF-8 bytes.</param>
    /// <param name="salt16">The salt. The size must be <see cref="SaltSize"/> (16 bytes). Use a random salt for each password and store it; it is not secret.</param>
    /// <param name="key">The buffer that receives the key: at least <see cref="MinimumKeySize"/> (16) bytes. The whole buffer is filled.
    /// It may overlap <paramref name="utf8Password"/> or <paramref name="salt16"/>.</param>
    /// <param name="operationLimit">The computational cost. The default is 2 passes.</param>
    /// <param name="memoryLimit">The memory cost. The default is 64 MiB.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="salt16"/> is invalid, or <paramref name="key"/> is too short.</exception>
    /// <exception cref="CryptographicException">Key derivation failed, typically because the memory could not be allocated; <paramref name="key"/> is cleared.</exception>
    public static void DeriveKey(ReadOnlySpan<byte> utf8Password, ReadOnlySpan<byte> salt16, Span<byte> key, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        if (salt16.Length != SaltSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(salt16), SaltSize);
        }

        if (key.Length < MinimumKeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(key), key.Length, $"The {nameof(key)} length must be at least {MinimumKeySize} bytes.");
        }

        if (!key.Overlaps(salt16) && !key.Overlaps(utf8Password))
        {
            if (LibsodiumInterops.crypto_pwhash(key, (ulong)key.Length, utf8Password, (ulong)utf8Password.Length, salt16, (ulong)operationLimit, (nuint)memoryLimit, DefaultAlgorithm) != 0)
            {
                ThrowDeriveKeyFailed(key);
            }

            return;
        }

        // Libsodium writes the output before it reads the password and salt, so derive into a separate buffer.
        byte[]? rented = null;
        Span<byte> temp = key.Length <= MaxStackKeySize ? stackalloc byte[MaxStackKeySize] : (rented = ArrayPool<byte>.Shared.Rent(key.Length));
        temp = temp.Slice(0, key.Length);
        try
        {
            if (LibsodiumInterops.crypto_pwhash(temp, (ulong)temp.Length, utf8Password, (ulong)utf8Password.Length, salt16, (ulong)operationLimit, (nuint)memoryLimit, DefaultAlgorithm) != 0)
            {
                ThrowDeriveKeyFailed(key);
            }

            temp.CopyTo(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(temp);
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>
    /// Hashes a password for storage, with a new random salt. Check it later with <see cref="VerifyHashString(string, string, OperationLimit, MemoryLimit)"/>.
    /// </summary>
    /// <remarks>
    /// The result differs on every call, so do not compare hash strings with each other.
    /// </remarks>
    /// <param name="password">The password (encoded as UTF-8; unpaired surrogates become U+FFFD).</param>
    /// <param name="operationLimit">The computational cost. The default is 2 passes.</param>
    /// <param name="memoryLimit">The memory cost. The default is 64 MiB.</param>
    /// <returns>An ASCII string of at most 127 characters that contains the salt and the cost: <c>$argon2id$v=19$m=...,t=...,p=1$salt$hash</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">Password hashing failed, typically because the memory could not be allocated.</exception>
    public static string GetHashString(string password, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> buffer = stackalloc byte[Utf8Password.StackSize];
        using var utf8Password = new Utf8Password(password, buffer);
        Span<byte> utf8 = stackalloc byte[MaxHashStringLength];
        var hashLength = GenerateHashString(utf8Password.Bytes, utf8, operationLimit, memoryLimit);
        return Encoding.UTF8.GetString(utf8[..hashLength]);
    }

    /// <summary>
    /// Hashes a UTF-8 password for storage, with a new random salt. This is the UTF-8 version of <see cref="GetHashString"/>.
    /// </summary>
    /// <param name="utf8Password">The password as UTF-8 bytes.</param>
    /// <param name="operationLimit">The computational cost. The default is 2 passes.</param>
    /// <param name="memoryLimit">The memory cost. The default is 64 MiB.</param>
    /// <returns>The hash string as ASCII bytes, without a null terminator (at most 127 bytes).</returns>
    /// <exception cref="CryptographicException">Password hashing failed, typically because the memory could not be allocated.</exception>
    public static byte[] GetUtf8HashString(ReadOnlySpan<byte> utf8Password, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        Span<byte> utf8 = stackalloc byte[MaxHashStringLength];
        var length = GenerateHashString(utf8Password, utf8, operationLimit, memoryLimit);
        return utf8[..length].ToArray();
    }

    /// <summary>
    /// Checks a password against a hash string from <see cref="GetHashString"/>. The salt and cost are read from the hash string.
    /// </summary>
    /// <param name="hashString">The stored hash string. Anything after the first null character is ignored.</param>
    /// <param name="password">The password to check (encoded as UTF-8; unpaired surrogates become U+FFFD).</param>
    /// <param name="operationLimit">Ignored; kept for compatibility. The hash string contains the number of passes.</param>
    /// <param name="memoryLimit">Ignored; kept for compatibility. The hash string contains the memory size.</param>
    /// <returns><see langword="true"/> if the password matches; <see langword="false"/> if it does not, or if the hash string is malformed or longer than <see cref="MaxHashStringLength"/> bytes.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="hashString"/> or <paramref name="password"/> is <see langword="null"/>.</exception>
    public static bool VerifyHashString(string hashString, string password, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        ArgumentNullException.ThrowIfNull(hashString);
        ArgumentNullException.ThrowIfNull(password);
        var length = Encoding.UTF8.GetByteCount(hashString);
        if (length > MaxHashStringLength)
        {
            return false;
        }

        Span<byte> utf8hashString = stackalloc byte[length];
        Encoding.UTF8.GetBytes(hashString, utf8hashString);
        Span<byte> buffer = stackalloc byte[Utf8Password.StackSize];
        using var utf8Password = new Utf8Password(password, buffer);
        return VerifyHashString(utf8hashString, utf8Password.Bytes, operationLimit, memoryLimit);
    }

    /// <summary>
    /// Checks a UTF-8 password against a hash string from <see cref="GetUtf8HashString"/>. The salt and cost are read from the hash string.
    /// </summary>
    /// <param name="utf8HashString">The stored hash string as UTF-8 bytes, optionally null-terminated.</param>
    /// <param name="utf8Password">The password to check, as UTF-8 bytes.</param>
    /// <param name="operationLimit">Ignored; kept for compatibility. The hash string contains the number of passes.</param>
    /// <param name="memoryLimit">Ignored; kept for compatibility. The hash string contains the memory size.</param>
    /// <returns><see langword="true"/> if the password matches; <see langword="false"/> if it does not, or if the hash string is malformed or longer than <see cref="MaxHashStringLength"/> bytes including the terminator.</returns>
    public static bool VerifyHashString(ReadOnlySpan<byte> utf8HashString, ReadOnlySpan<byte> utf8Password, OperationLimit operationLimit = OperationLimit.Interactive, MemoryLimit memoryLimit = MemoryLimit.Interactive)
    {
        if (utf8HashString.Length > MaxHashStringLength)
        {
            return false;
        }

        if (utf8HashString.Length == MaxHashStringLength)
        {
            // The native API expects a C string, including its null terminator.
            return utf8HashString.Contains((byte)0)
                && LibsodiumInterops.crypto_pwhash_str_verify(utf8HashString, utf8Password, (ulong)utf8Password.Length) == 0;
        }

        Span<byte> buffer = stackalloc byte[MaxHashStringLength];
        buffer.Clear();
        utf8HashString.CopyTo(buffer);
        return LibsodiumInterops.crypto_pwhash_str_verify(buffer, utf8Password, (ulong)utf8Password.Length) == 0;
    }

    private static int GenerateHashString(ReadOnlySpan<byte> utf8Password, Span<byte> destination, OperationLimit operationLimit, MemoryLimit memoryLimit)
    {
        if (LibsodiumInterops.crypto_pwhash_str(destination, utf8Password, (ulong)utf8Password.Length, (ulong)operationLimit, (nuint)memoryLimit) != 0)
        {
            throw new CryptographicException("Password hashing failed. The requested cost parameters may be invalid or unavailable.");
        }

        return destination.IndexOf((byte)0);
    }

    [DoesNotReturn]
    private static void ThrowDeriveKeyFailed(Span<byte> key)
    {// Do not leave a partially written key behind; a caller that ignores the failure must not receive a usable key.
        CryptographicOperations.ZeroMemory(key);
        throw new CryptographicException("Key derivation failed. The requested memory limit may not be available.");
    }
}

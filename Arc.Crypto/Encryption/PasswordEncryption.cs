// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// Encrypts and decrypts data with a password: Argon2id (2 passes, 64 MiB) derives the key and AEGIS-256 encrypts the data.<br/>
/// The salt and tag are part of the output, so the password is all that is needed to decrypt.
/// </summary>
/// <remarks>
/// Output layout: salt (32), encrypted data, tag (16); 48 bytes longer than the plaintext. The salt is also the AEGIS-256 nonce, and its first 16 bytes are the Argon2id salt.
/// The format has no version or cost fields.<br/>
/// Each call with a non-empty password runs Argon2id, which takes tens of milliseconds and 64 MiB of native memory.
/// To encrypt many messages, derive one key with <see cref="CryptoPasswordHash.DeriveKey(ReadOnlySpan{char}, ReadOnlySpan{byte}, Span{byte}, CryptoPasswordHash.OperationLimit, CryptoPasswordHash.MemoryLimit)"/> and use <see cref="Aegis256"/>.<br/>
/// An empty password skips Argon2id and uses the public salt as the key, so it provides neither confidentiality nor protection against forgery. Reject empty passwords for protected data.<br/>
/// To store a login password, use <see cref="CryptoPasswordHash.GetHashString"/> instead.<br/>
/// A <see cref="string"/> password is encoded as UTF-8, so it is equivalent to the UTF-8 overload with the same text. Temporary password bytes and derived keys are cleared after use.<br/>
/// Without hardware AES, AEGIS-256 falls back to a software AES that is not constant-time (see <see cref="Aegis256"/>).<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// PasswordEncryption.Encrypt(data, "password", out byte[] encrypted);
///
/// if (PasswordEncryption.TryDecrypt(encrypted, "password", out byte[]? decrypted))
/// {
///     // decrypted has the same content as data.
/// }
/// </code>
/// </example>
public static class PasswordEncryption
{
    /// <summary>
    /// The size in bytes (32) of the random salt at the start of the output. It is also the AEGIS-256 nonce.
    /// </summary>
    public const int SaltSize = 32;

    /// <summary>
    /// The size in bytes (16) of the authentication tag at the end of the output.
    /// </summary>
    public const int TagSize = 16;

    /// <summary>
    /// Encrypts data with a password and returns the result in a new array.
    /// </summary>
    /// <param name="plaintext">The data to encrypt. It may be empty.</param>
    /// <param name="password">The password (encoded as UTF-8; unpaired surrogates become U+FFFD). An empty password provides no protection.</param>
    /// <param name="ciphertext">Receives salt (32), encrypted data and tag (16): the plaintext length + 48 bytes.</param>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, string password, out byte[] ciphertext)
    {
        ciphertext = new byte[checked(SaltSize + plaintext.Length + TagSize)];
        Encrypt(plaintext, password, ciphertext);
    }

    /// <summary>
    /// Encrypts data with a UTF-8 password and returns the result in a new array.
    /// </summary>
    /// <param name="plaintext">The data to encrypt. It may be empty.</param>
    /// <param name="utf8Password">The password as UTF-8 bytes. An empty password provides no protection.</param>
    /// <param name="ciphertext">Receives salt (32), encrypted data and tag (16): the plaintext length + 48 bytes.</param>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> utf8Password, out byte[] ciphertext)
    {
        ciphertext = new byte[checked(SaltSize + plaintext.Length + TagSize)];
        Encrypt(plaintext, utf8Password, ciphertext);
    }

    /// <summary>
    /// Encrypts data with a password into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">The data to encrypt. It may be empty.</param>
    /// <param name="password">The password (encoded as UTF-8; unpaired surrogates become U+FFFD). An empty password provides no protection.</param>
    /// <param name="ciphertext">The output buffer: salt (32), encrypted data, tag (16).<br/>
    /// The size must be exactly the plaintext length + <see cref="SaltSize"/> + <see cref="TagSize"/> (48 bytes).<br/>
    /// For in-place operation, place <paramref name="plaintext"/> at offset <see cref="SaltSize"/> of this buffer.</param>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="ciphertext"/> is invalid.</exception>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> overlaps <paramref name="ciphertext"/> and starts before offset <see cref="SaltSize"/> of it.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, string password, Span<byte> ciphertext)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> buffer = stackalloc byte[Utf8Password.StackSize];
        using var utf8 = new Utf8Password(password, buffer);
        Encrypt(plaintext, utf8.Bytes, ciphertext);
    }

    /// <summary>
    /// Encrypts data with a UTF-8 password into a caller-provided buffer.
    /// </summary>
    /// <param name="plaintext">The data to encrypt. It may be empty.</param>
    /// <param name="utf8Password">The password as UTF-8 bytes. An empty password provides no protection. It may overlap <paramref name="ciphertext"/>.</param>
    /// <param name="ciphertext">The output buffer: salt (32), encrypted data, tag (16).<br/>
    /// The size must be exactly the plaintext length + <see cref="SaltSize"/> + <see cref="TagSize"/> (48 bytes).<br/>
    /// For in-place operation, place <paramref name="plaintext"/> at offset <see cref="SaltSize"/> of this buffer.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="ciphertext"/> is invalid.</exception>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> overlaps <paramref name="ciphertext"/> and starts before offset <see cref="SaltSize"/> of it.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> utf8Password, Span<byte> ciphertext)
    {// Encrypted: Salt[32] + EncryptedData + Tag[16]
        var cipherLength = checked(SaltSize + plaintext.Length + TagSize);
        if (ciphertext.Length != cipherLength)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(ciphertext), cipherLength);
        }

        if (plaintext.Overlaps(ciphertext, out var offset) && offset > -SaltSize)
        {// The salt or an encrypted block would overwrite plaintext that has not been read yet.
            throw new ArgumentException($"{nameof(plaintext)} must not overlap {nameof(ciphertext)} before offset {SaltSize}.", nameof(plaintext));
        }

        // The salt would overwrite a password stored in the salt region before it is read, so generate it in a separate buffer in that case.
        var saltInPlace = !utf8Password.Overlaps(ciphertext.Slice(0, SaltSize));
        Span<byte> salt = saltInPlace ? ciphertext.Slice(0, SaltSize) : stackalloc byte[SaltSize];
        CryptoRandom.NextBytes(salt);

        Span<byte> key32 = stackalloc byte[Aegis256.KeySize];
        try
        {
            DeriveKey(utf8Password, salt, key32);
            if (!saltInPlace)
            {
                salt.CopyTo(ciphertext);
            }

            Aegis256.Encrypt(ciphertext.Slice(SaltSize, plaintext.Length + TagSize), plaintext, salt, key32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key32);
        }
    }

    /// <summary>
    /// Decrypts data encrypted with a password and returns the result in a new array.
    /// </summary>
    /// <param name="ciphertext">The output of <c>Encrypt</c>: salt (32), encrypted data, tag (16). Input shorter than 48 bytes returns <see langword="false"/>.</param>
    /// <param name="password">The password used for encryption (encoded as UTF-8; unpaired surrogates become U+FFFD).</param>
    /// <param name="plaintext">The decrypted data (the ciphertext length - 48 bytes), or <see langword="null"/> on failure.</param>
    /// <returns><see langword="true"/> if the password is correct and the data is authentic; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, string password, [MaybeNullWhen(false)] out byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (ciphertext.Length < SaltSize + TagSize)
        {// Invalid size.
            plaintext = default;
            return false;
        }

        plaintext = new byte[ciphertext.Length - SaltSize - TagSize];
        if (TryDecrypt(ciphertext, password, plaintext))
        {
            return true;
        }
        else
        {
            plaintext = default;
            return false;
        }
    }

    /// <summary>
    /// Decrypts data encrypted with a UTF-8 password and returns the result in a new array.
    /// </summary>
    /// <param name="ciphertext">The output of <c>Encrypt</c>: salt (32), encrypted data, tag (16). Input shorter than 48 bytes returns <see langword="false"/>.</param>
    /// <param name="utf8Password">The password used for encryption, as UTF-8 bytes.</param>
    /// <param name="plaintext">The decrypted data (the ciphertext length - 48 bytes), or <see langword="null"/> on failure.</param>
    /// <returns><see langword="true"/> if the password is correct and the data is authentic; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> utf8Password, [MaybeNullWhen(false)] out byte[] plaintext)
    {
        if (ciphertext.Length < SaltSize + TagSize)
        {// Invalid size.
            plaintext = default;
            return false;
        }

        plaintext = new byte[ciphertext.Length - SaltSize - TagSize];
        if (TryDecrypt(ciphertext, utf8Password, plaintext))
        {
            return true;
        }
        else
        {
            plaintext = default;
            return false;
        }
    }

    /// <summary>
    /// Decrypts data encrypted with a password into a caller-provided buffer.
    /// </summary>
    /// <param name="ciphertext">The output of <c>Encrypt</c>: salt (32), encrypted data, tag (16). Input shorter than 48 bytes returns <see langword="false"/>.</param>
    /// <param name="password">The password used for encryption (encoded as UTF-8; unpaired surrogates become U+FFFD).</param>
    /// <param name="plaintext">The output buffer. The size must be exactly the ciphertext length - 48 bytes. It is cleared if authentication fails.<br/>
    /// It may overlap <paramref name="ciphertext"/> if it starts at or before offset <see cref="SaltSize"/> of it (in-place decryption).</param>
    /// <returns><see langword="true"/> if the password is correct and the data is authentic; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="password"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="plaintext"/> is invalid.</exception>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> overlaps <paramref name="ciphertext"/> and starts after offset <see cref="SaltSize"/> of it.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, string password, Span<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (ciphertext.Length < SaltSize + TagSize)
        {
            return false;
        }

        Span<byte> buffer = stackalloc byte[Utf8Password.StackSize];
        using var utf8 = new Utf8Password(password, buffer);
        return TryDecrypt(ciphertext, utf8.Bytes, plaintext);
    }

    /// <summary>
    /// Decrypts data encrypted with a UTF-8 password into a caller-provided buffer.
    /// </summary>
    /// <param name="ciphertext">The output of <c>Encrypt</c>: salt (32), encrypted data, tag (16). Input shorter than 48 bytes returns <see langword="false"/>.</param>
    /// <param name="utf8Password">The password used for encryption, as UTF-8 bytes.</param>
    /// <param name="plaintext">The output buffer. The size must be exactly the ciphertext length - 48 bytes. It is cleared if authentication fails.<br/>
    /// It may overlap <paramref name="ciphertext"/> if it starts at or before offset <see cref="SaltSize"/> of it (in-place decryption).</param>
    /// <returns><see langword="true"/> if the password is correct and the data is authentic; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="plaintext"/> is invalid.</exception>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> overlaps <paramref name="ciphertext"/> and starts after offset <see cref="SaltSize"/> of it.</exception>
    /// <exception cref="CryptographicException">Argon2id key derivation failed, typically because 64 MiB of memory could not be allocated.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> utf8Password, Span<byte> plaintext)
    {
        if (ciphertext.Length < SaltSize + TagSize)
        {
            return false;
        }

        var plainLength = ciphertext.Length - SaltSize - TagSize;
        if (plaintext.Length != plainLength)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(plaintext), plainLength);
        }

        Span<byte> key32 = stackalloc byte[Aegis256.KeySize];
        try
        {
            DeriveKey(utf8Password, ciphertext, key32);
            return Aegis256.TryDecrypt(plaintext, ciphertext.Slice(SaltSize), ciphertext.Slice(0, Aegis256.NonceSize), key32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key32);
        }
    }

    private static void DeriveKey(ReadOnlySpan<byte> utf8Password, ReadOnlySpan<byte> salt, Span<byte> key32)
    {
        if (utf8Password.Length == 0)
        {// Skip Argon2id if the password is empty.
            salt.Slice(0, Aegis256.KeySize).CopyTo(key32);
        }
        else
        {
            CryptoPasswordHash.DeriveKey(utf8Password, salt.Slice(0, CryptoPasswordHash.SaltSize), key32);
        }
    }
}

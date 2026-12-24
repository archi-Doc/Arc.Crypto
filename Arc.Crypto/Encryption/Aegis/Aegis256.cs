// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

namespace Arc.Crypto;

/// <summary>
/// AEGIS-256 authenticated encryption with associated data (AEAD). The default choice for encrypting data with a secret key.
/// </summary>
/// <remarks>
/// Sizes: key 32 bytes, nonce 32 bytes, tag 16 bytes (default) or 32 bytes.<br/>
/// Output layout: encrypted message, then tag. The nonce is not included; store or send it with the ciphertext.<br/>
/// Use a new nonce for every message encrypted with the same key. A random nonce from <see cref="CryptoRandom.NextBytes"/> is safe at this size.<br/>
/// The output buffer is the first parameter, unlike <see cref="CryptoSecretBox"/> and <see cref="CryptoBox"/>, where it is the last.<br/>
/// To encrypt with a password instead of a random key, use <see cref="PasswordEncryption"/>.<br/>
/// Uses x86 AES-NI or ARMv8 AES instructions. When hardware AES is unavailable or disabled, the portable fallback uses lookup tables
/// and is not constant-time, so it may leak the key through cache-timing side channels; <see cref="CryptoSecretBox"/> does not depend on AES.<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// var key = new byte[Aegis256.KeySize];
/// var nonce = new byte[Aegis256.NonceSize];
/// CryptoRandom.NextBytes(key);
/// CryptoRandom.NextBytes(nonce); // New nonce for every message.
///
/// var ciphertext = new byte[message.Length + Aegis256.MinTagSize];
/// Aegis256.Encrypt(ciphertext, message, nonce, key);
///
/// var plaintext = new byte[ciphertext.Length - Aegis256.MinTagSize];
/// if (!Aegis256.TryDecrypt(plaintext, ciphertext, nonce, key))
/// {
///     // Wrong key, nonce or associated data, or modified ciphertext.
/// }
/// </code>
/// </example>
public static class Aegis256
{
    /// <summary>
    /// The key size in bytes (32).
    /// </summary>
    public const int KeySize = 32;

    /// <summary>
    /// The nonce size in bytes (32).
    /// </summary>
    public const int NonceSize = 32;

    /// <summary>
    /// The default authentication tag size in bytes (16).
    /// </summary>
    public const int MinTagSize = 16;

    /// <summary>
    /// The larger authentication tag size in bytes (32). Pass it as <c>tagSize</c> to both <see cref="Encrypt"/> and <see cref="TryDecrypt"/>.
    /// </summary>
    public const int MaxTagSize = 32;

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> and appends the authentication tag.
    /// </summary>
    /// <param name="ciphertext">The output buffer: encrypted message, then tag.<br/>
    /// The size must be exactly the plaintext length + <paramref name="tagSize"/>.<br/>
    /// It may start at the same address as <paramref name="plaintext"/> (in-place encryption) or before it, but an overlapping buffer must not start after it.</param>
    /// <param name="plaintext">The message to encrypt. It may be empty.</param>
    /// <param name="nonce32">The nonce (exactly 32 bytes). Never reuse a nonce with the same key.</param>
    /// <param name="key32">The secret key (exactly 32 bytes).</param>
    /// <param name="associatedData">Optional data that is authenticated but neither encrypted nor stored in the output. Pass the same data to <see cref="TryDecrypt"/>.</param>
    /// <param name="tagSize"><see cref="MinTagSize"/> (16, default) or <see cref="MaxTagSize"/> (32).<br/>
    /// 0 appends no tag, so modified data cannot be detected; do not use it for normal encryption.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="tagSize"/> is not 0, 16 or 32, or the size of <paramref name="ciphertext"/>, <paramref name="nonce32"/> or <paramref name="key32"/> is invalid.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="ciphertext"/> overlaps <paramref name="plaintext"/> and starts after it.</exception>
    public static void Encrypt(Span<byte> ciphertext, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> nonce32, ReadOnlySpan<byte> key32, ReadOnlySpan<byte> associatedData = default, int tagSize = MinTagSize)
    {
        if (tagSize != MinTagSize && tagSize != MaxTagSize && tagSize != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tagSize), tagSize, $"{nameof(tagSize)} must be 0, {MinTagSize}, or {MaxTagSize}.");
        }

        if (ciphertext.Length != plaintext.Length + tagSize)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertext), ciphertext.Length, $"{nameof(ciphertext)} must be {plaintext.Length + tagSize} bytes long.");
        }

        if (nonce32.Length != NonceSize)
        {
            throw new ArgumentOutOfRangeException(nameof(nonce32), nonce32.Length, $"{nameof(nonce32)} must be {NonceSize} bytes long.");
        }

        if (key32.Length != KeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(key32), key32.Length, $"{nameof(key32)} must be {KeySize} bytes long.");
        }

        if (plaintext.Overlaps(ciphertext, out var offset) && offset > 0)
        {// Each block would overwrite plaintext that has not been read yet.
            throw new ArgumentException($"{nameof(ciphertext)} must not start after an overlapping {nameof(plaintext)}.", nameof(ciphertext));
        }

        if (Aegis256x86.IsSupported())
        {
            Aegis256x86.Encrypt(ciphertext, plaintext, nonce32, key32, associatedData, tagSize);
        }
        else if (Aegis256Arm.IsSupported())
        {
            Aegis256Arm.Encrypt(ciphertext, plaintext, nonce32, key32, associatedData, tagSize);
        }
        else
        {
            Aegis256Soft.Encrypt(ciphertext, plaintext, nonce32, key32, associatedData, tagSize);
        }
    }

    /// <summary>
    /// Verifies the authentication tag and decrypts <paramref name="ciphertext"/>. Always check the return value before using the plaintext.
    /// </summary>
    /// <param name="plaintext">The output buffer. The size must be exactly the ciphertext length - <paramref name="tagSize"/>. It is cleared if authentication fails.<br/>
    /// It may start at the same address as <paramref name="ciphertext"/> (in-place decryption, which overwrites the ciphertext even on failure) or before it,
    /// but an overlapping buffer must not start after it.</param>
    /// <param name="ciphertext">The output of <see cref="Encrypt"/>: encrypted message, then tag.</param>
    /// <param name="nonce32">The nonce used for encryption (exactly 32 bytes).</param>
    /// <param name="key32">The key used for encryption (exactly 32 bytes).</param>
    /// <param name="associatedData">The associated data used for encryption.</param>
    /// <param name="tagSize">The tag size used for encryption: 16 (default) or 32. 0 skips verification.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if the key, nonce, associated data, ciphertext or tag does not match.
    /// With a <paramref name="tagSize"/> of 0, always <see langword="true"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="tagSize"/> is not 0, 16 or 32, <paramref name="ciphertext"/> is shorter than the tag,
    /// or the size of <paramref name="plaintext"/>, <paramref name="nonce32"/> or <paramref name="key32"/> is invalid.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> overlaps <paramref name="ciphertext"/> and starts after it.</exception>
    public static bool TryDecrypt(Span<byte> plaintext, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce32, ReadOnlySpan<byte> key32, ReadOnlySpan<byte> associatedData = default, int tagSize = MinTagSize)
    {
        if (tagSize != MinTagSize && tagSize != MaxTagSize && tagSize != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tagSize), tagSize, $"{nameof(tagSize)} must be 0, {MinTagSize}, or {MaxTagSize}.");
        }

        if (ciphertext.Length < tagSize)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertext), ciphertext.Length, $"{nameof(ciphertext)} must be at least {tagSize} bytes long.");
        }

        if (plaintext.Length != ciphertext.Length - tagSize)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintext), plaintext.Length, $"{nameof(plaintext)} must be {ciphertext.Length - tagSize} bytes long.");
        }

        if (nonce32.Length != NonceSize)
        {
            throw new ArgumentOutOfRangeException(nameof(nonce32), nonce32.Length, $"{nameof(nonce32)} must be {NonceSize} bytes long.");
        }

        if (key32.Length != KeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(key32), key32.Length, $"{nameof(key32)} must be {KeySize} bytes long.");
        }

        if (ciphertext.Overlaps(plaintext, out var offset) && offset > 0)
        {// Each block would overwrite ciphertext that has not been read yet.
            throw new ArgumentException($"{nameof(plaintext)} must not start after an overlapping {nameof(ciphertext)}.", nameof(plaintext));
        }

        if (Aegis256x86.IsSupported())
        {
            return Aegis256x86.Decrypt(plaintext, ciphertext, nonce32, key32, associatedData, tagSize);
        }
        else if (Aegis256Arm.IsSupported())
        {
            return Aegis256Arm.Decrypt(plaintext, ciphertext, nonce32, key32, associatedData, tagSize);
        }
        else
        {
            return Aegis256Soft.Decrypt(plaintext, ciphertext, nonce32, key32, associatedData, tagSize);
        }
    }
}

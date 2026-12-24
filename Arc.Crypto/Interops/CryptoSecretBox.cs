// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

namespace Arc.Crypto;

/// <summary>
/// Secret-key authenticated encryption with XSalsa20-Poly1305 (Libsodium crypto_secretbox).<br/>
/// Use it for compatibility with Libsodium/NaCl, or when hardware AES may be unavailable; otherwise, prefer <see cref="Aegis256"/>.
/// </summary>
/// <remarks>
/// Sizes: key 32 bytes, nonce 24 bytes, MAC 16 bytes.<br/>
/// Output layout: MAC, then encrypted message. The nonce is not included; store or send it with the ciphertext.<br/>
/// Use a new nonce for every message encrypted with the same key. A random nonce from <see cref="CryptoRandom.NextBytes"/> is safe at this size.<br/>
/// The output buffer is the last parameter, unlike <see cref="Aegis256"/>, where it is the first. Associated data is not supported.<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// var key = new byte[CryptoSecretBox.KeySize];
/// var nonce = new byte[CryptoSecretBox.NonceSize];
/// CryptoSecretBox.CreateKey(key);
/// CryptoRandom.NextBytes(nonce); // New nonce for every message.
///
/// var ciphertext = new byte[message.Length + CryptoSecretBox.MacSize];
/// CryptoSecretBox.Encrypt(message, nonce, key, ciphertext);
///
/// var plaintext = new byte[ciphertext.Length - CryptoSecretBox.MacSize];
/// bool valid = CryptoSecretBox.TryDecrypt(ciphertext, nonce, key, plaintext);
/// </code>
/// </example>
public static class CryptoSecretBox
{
    /// <summary>
    /// The key size in bytes (32).
    /// </summary>
    public const int KeySize = 32;

    /// <summary>
    /// The nonce size in bytes (24).
    /// </summary>
    public const int NonceSize = 24; // crypto_secretbox_xsalsa20poly1305_NONCEBYTES

    /// <summary>
    /// The size of the message authentication code in bytes (16). The ciphertext is this much longer than the plaintext.
    /// </summary>
    public const int MacSize = 16; // crypto_secretbox_MACBYTES = crypto_secretbox_xsalsa20poly1305_MACBYTES

    /// <summary>
    /// Creates a random secret key.
    /// </summary>
    /// <param name="key">The buffer that receives the key. The size must be <see cref="KeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="key"/> is invalid.</exception>
    public static void CreateKey(Span<byte> key)
    {
        if (key.Length != KeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(key), KeySize);
        }

        LibsodiumInterops.crypto_secretbox_keygen(key);
    }

    /// <summary>
    /// Encrypts and authenticates a message.
    /// </summary>
    /// <param name="plaintext">The message to encrypt. It may be empty.</param>
    /// <param name="nonce24">The nonce. The size must be <see cref="NonceSize"/> (24 bytes). Never reuse a nonce with the same key.</param>
    /// <param name="key32">The secret key. The size must be <see cref="KeySize"/> (32 bytes).</param>
    /// <param name="ciphertext">The output buffer: MAC (16), then the encrypted message.<br/>
    /// The size must be exactly the plaintext length + <see cref="MacSize"/> (16 bytes). It may overlap <paramref name="plaintext"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> nonce24, ReadOnlySpan<byte> key32, Span<byte> ciphertext)
    {
        if (nonce24.Length != NonceSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(nonce24), NonceSize);
        }

        if (key32.Length != KeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(key32), KeySize);
        }

        if (ciphertext.Length != plaintext.Length + MacSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(ciphertext), plaintext.Length + MacSize);
        }

        LibsodiumInterops.crypto_secretbox_easy(ciphertext, plaintext, (ulong)plaintext.Length, nonce24, key32);
    }

    /// <summary>
    /// Verifies and decrypts a ciphertext produced by <see cref="Encrypt"/>. Always check the return value before using the plaintext.
    /// </summary>
    /// <param name="ciphertext">MAC (16), then the encrypted message. The size must be at least <see cref="MacSize"/> (16 bytes).</param>
    /// <param name="nonce24">The nonce used for encryption. The size must be <see cref="NonceSize"/> (24 bytes).</param>
    /// <param name="key32">The key used for encryption. The size must be <see cref="KeySize"/> (32 bytes).</param>
    /// <param name="plaintext">The output buffer. The size must be exactly the ciphertext length - <see cref="MacSize"/> (16 bytes).
    /// It may overlap <paramref name="ciphertext"/>. Do not use its content if the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if the key, nonce or ciphertext does not match.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce24, ReadOnlySpan<byte> key32, Span<byte> plaintext)
    {
        if (ciphertext.Length < MacSize)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertext), ciphertext.Length, $"The {nameof(ciphertext)} length must be at least {MacSize} bytes.");
        }

        if (nonce24.Length != NonceSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(nonce24), NonceSize);
        }

        if (key32.Length != KeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(key32), KeySize);
        }

        if (plaintext.Length != ciphertext.Length - MacSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(plaintext), ciphertext.Length - MacSize);
        }

        return LibsodiumInterops.crypto_secretbox_open_easy(plaintext, ciphertext, (ulong)ciphertext.Length, nonce24, key32) == 0;
    }
}

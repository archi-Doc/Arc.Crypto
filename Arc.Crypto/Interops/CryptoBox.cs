// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// Public-key authenticated encryption with X25519 and XSalsa20-Poly1305 (Libsodium crypto_box).<br/>
/// The sender encrypts with their own secret key and the recipient's public key; the recipient decrypts with their own secret key and the sender's public key.
/// </summary>
/// <remarks>
/// Sizes: seed, secret key and public key 32 bytes, nonce 24 bytes, MAC 16 bytes.<br/>
/// Output layout: MAC, then encrypted message. The nonce is not included; store or send it with the ciphertext.<br/>
/// Use a new nonce for every message between the same two key pairs, in either direction. A random nonce from <see cref="CryptoRandom.NextBytes"/> is safe at this size.<br/>
/// The output buffer is the last parameter, and the secret key comes before the public key.<br/>
/// These keys are not Ed25519 signing keys. To sign and encrypt with keys derived from one seed, use <see cref="CryptoDual"/>.<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// // Each side creates a key pair and sends the public key to the other side.
/// CryptoBox.CreateKeyPair(aliceSecretKey, alicePublicKey);
/// CryptoBox.CreateKeyPair(bobSecretKey, bobPublicKey);
///
/// // Alice encrypts a message for Bob.
/// var nonce = new byte[CryptoBox.NonceSize];
/// CryptoRandom.NextBytes(nonce); // New nonce for every message.
/// var ciphertext = new byte[message.Length + CryptoBox.MacSize];
/// CryptoBox.Encrypt(message, nonce, aliceSecretKey, bobPublicKey, ciphertext);
///
/// // Bob decrypts the message from Alice.
/// var plaintext = new byte[ciphertext.Length - CryptoBox.MacSize];
/// bool valid = CryptoBox.TryDecrypt(ciphertext, nonce, bobSecretKey, alicePublicKey, plaintext);
/// </code>
/// </example>
public static class CryptoBox
{
    /// <summary>
    /// The seed size in bytes (32).
    /// </summary>
    public const int SeedSize = 32; // crypto_box_SEEDBYTES = crypto_box_curve25519xsalsa20poly1305_SEEDBYTES

    /// <summary>
    /// The secret key size in bytes (32).
    /// </summary>
    public const int SecretKeySize = 32; // crypto_box_SECRETKEYBYTES = crypto_box_curve25519xsalsa20poly1305_SECRETKEYBYTES

    /// <summary>
    /// The public key size in bytes (32).
    /// </summary>
    public const int PublicKeySize = 32; // crypto_box_PUBLICKEYBYTES = crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES

    /// <summary>
    /// The nonce size in bytes (24).
    /// </summary>
    public const int NonceSize = 24; // crypto_box_curve25519xsalsa20poly1305_NONCEBYTES

    /// <summary>
    /// The size of the message authentication code in bytes (16). The ciphertext is this much longer than the plaintext.
    /// </summary>
    public const int MacSize = 16; // crypto_box_curve25519xsalsa20poly1305_MACBYTES

    /// <summary>
    /// The size of the raw X25519 shared secret in bytes (32).
    /// </summary>
    public const int SharedSecretSize = 32;

    /// <summary>
    /// Creates a random X25519 key pair.
    /// </summary>
    /// <param name="secretKey32">The buffer that receives the secret key. The size must be <see cref="SecretKeySize"/> (32 bytes).</param>
    /// <param name="publicKey32">The buffer that receives the public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(Span<byte> secretKey32, Span<byte> publicKey32)
    {
        if (secretKey32.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey32), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        LibsodiumInterops.crypto_box_keypair(publicKey32, secretKey32);
    }

    /// <summary>
    /// Creates an X25519 key pair from a seed. The same seed always gives the same key pair.
    /// </summary>
    /// <param name="seed32">The secret seed. The size must be <see cref="SeedSize"/> (32 bytes).</param>
    /// <param name="secretKey32">The buffer that receives the secret key. The size must be <see cref="SecretKeySize"/> (32 bytes).</param>
    /// <param name="publicKey32">The buffer that receives the public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(ReadOnlySpan<byte> seed32, Span<byte> secretKey32, Span<byte> publicKey32)
    {
        if (seed32.Length != SeedSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(seed32), SeedSize);
        }

        if (secretKey32.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey32), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        LibsodiumInterops.crypto_box_seed_keypair(publicKey32, secretKey32, seed32);
    }

    /// <summary>
    /// Encrypts and authenticates a message with the sender's secret key and the recipient's public key.
    /// </summary>
    /// <param name="plaintext">The message to encrypt. It may be empty.</param>
    /// <param name="nonce24">The nonce. The size must be <see cref="NonceSize"/> (24 bytes). Never reuse a nonce with the same pair of keys.</param>
    /// <param name="secretKey32">The sender's secret key. The size must be <see cref="SecretKeySize"/> (32 bytes).</param>
    /// <param name="publicKey32">The recipient's public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <param name="ciphertext">The output buffer: MAC (16), then the encrypted message.<br/>
    /// The size must be exactly the plaintext length + <see cref="MacSize"/> (16 bytes). It may overlap <paramref name="plaintext"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    /// <exception cref="CryptographicException">Libsodium rejected <paramref name="publicKey32"/> as unsafe (for example, all zeros); <paramref name="ciphertext"/> is cleared.</exception>
    public static void Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> nonce24, ReadOnlySpan<byte> secretKey32, ReadOnlySpan<byte> publicKey32, Span<byte> ciphertext)
    {
        if (nonce24.Length != NonceSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(nonce24), NonceSize);
        }

        if (secretKey32.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey32), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        if (ciphertext.Length != (plaintext.Length + MacSize))
        {
            BaseHelper.ThrowSizeMismatchException(nameof(ciphertext), plaintext.Length + MacSize);
        }

        if (LibsodiumInterops.crypto_box_easy(ciphertext, plaintext, (ulong)plaintext.Length, nonce24, publicKey32, secretKey32) != 0)
        {
            CryptographicOperations.ZeroMemory(ciphertext);
            throw new CryptographicException("The public key is not valid for key agreement.");
        }
    }

    /// <summary>
    /// Verifies and decrypts a ciphertext produced by <see cref="Encrypt"/>. Always check the return value before using the plaintext.
    /// </summary>
    /// <param name="ciphertext">MAC (16), then the encrypted message. The size must be at least <see cref="MacSize"/> (16 bytes).</param>
    /// <param name="nonce24">The nonce used for encryption. The size must be <see cref="NonceSize"/> (24 bytes).</param>
    /// <param name="secretKey32">The recipient's secret key. The size must be <see cref="SecretKeySize"/> (32 bytes).</param>
    /// <param name="publicKey32">The sender's public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <param name="plaintext">The output buffer. The size must be exactly the ciphertext length - <see cref="MacSize"/> (16 bytes).
    /// It may overlap <paramref name="ciphertext"/>. Do not use its content if the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if a key, the nonce or the ciphertext does not match, or if the public key is rejected.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce24, ReadOnlySpan<byte> secretKey32, ReadOnlySpan<byte> publicKey32, Span<byte> plaintext)
    {
        if (ciphertext.Length < MacSize)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertext), ciphertext.Length, $"The {nameof(ciphertext)} length must be at least {MacSize} bytes.");
        }

        if (nonce24.Length != NonceSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(nonce24), NonceSize);
        }

        if (secretKey32.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey32), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        if (plaintext.Length != (ciphertext.Length - MacSize))
        {
            BaseHelper.ThrowSizeMismatchException(nameof(plaintext), ciphertext.Length - MacSize);
        }

        return LibsodiumInterops.crypto_box_open_easy(plaintext, ciphertext, (ulong)ciphertext.Length, nonce24, publicKey32, secretKey32) == 0;
    }

    /// <summary>
    /// Computes the raw X25519 shared secret. Both sides get the same value from their own secret key and the other side's public key.
    /// </summary>
    /// <remarks>
    /// Do not use the result directly as an encryption key. Pass it through a KDF, such as <see cref="Blake3Hasher.NewDeriveKey(string)"/>,
    /// together with both public keys in a fixed order; the KDF context identifies the protocol.
    /// </remarks>
    /// <param name="secretKey32">Your own secret key. The size must be <see cref="SecretKeySize"/> (32 bytes).</param>
    /// <param name="publicKey32">The other side's public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <param name="sharedSecret">The output buffer. The size must be <see cref="SharedSecretSize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    /// <exception cref="CryptographicException">Libsodium rejected <paramref name="publicKey32"/> as unsafe (for example, all zeros); <paramref name="sharedSecret"/> is cleared.</exception>
    public static void DeriveSharedSecret(ReadOnlySpan<byte> secretKey32, ReadOnlySpan<byte> publicKey32, Span<byte> sharedSecret)
    {
        if (secretKey32.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey32), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        if (sharedSecret.Length != SharedSecretSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(sharedSecret), SharedSecretSize);
        }

        if (LibsodiumInterops.crypto_scalarmult_curve25519(sharedSecret, secretKey32, publicKey32) != 0)
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw new CryptographicException("The public key is not valid for key agreement.");
        }
    }
}

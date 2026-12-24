// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// Ed25519 signatures (RFC 8032, Libsodium crypto_sign) for messages that are in memory as a whole.
/// </summary>
/// <remarks>
/// Sizes: seed 32 bytes, secret key 64 bytes (seed, then public key), public key 32 bytes, signature 64 bytes.<br/>
/// Signatures are detached: the message is not part of the signature. They are deterministic and need no nonce.<br/>
/// For a message supplied in fragments, use <see cref="Ed25519ph"/>; its signatures are not compatible with <see cref="Verify"/>.<br/>
/// These keys cannot be passed to <see cref="CryptoBox"/>; convert them with <see cref="CryptoDual"/>.<br/>
/// All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// var secretKey = new byte[CryptoSign.SecretKeySize];
/// var publicKey = new byte[CryptoSign.PublicKeySize];
/// CryptoSign.CreateKeyPair(secretKey, publicKey);
///
/// var signature = new byte[CryptoSign.SignatureSize];
/// CryptoSign.Sign(message, secretKey, signature);
/// bool valid = CryptoSign.Verify(message, publicKey, signature);
/// </code>
/// </example>
public static class CryptoSign
{
    /// <summary>
    /// The seed size in bytes (32).
    /// </summary>
    public const int SeedSize = 32;

    /// <summary>
    /// The secret key size in bytes (64): the seed, then the public key.
    /// </summary>
    public const int SecretKeySize = 64;

    /// <summary>
    /// The public key size in bytes (32).
    /// </summary>
    public const int PublicKeySize = 32;

    /// <summary>
    /// The signature size in bytes (64).
    /// </summary>
    public const int SignatureSize = 64;

    /// <summary>
    /// Creates a random Ed25519 key pair.
    /// </summary>
    /// <param name="secretKey64">The buffer that receives the secret key. The size must be <see cref="SecretKeySize"/> (64 bytes).</param>
    /// <param name="publicKey32">The buffer that receives the public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(Span<byte> secretKey64, Span<byte> publicKey32)
    {
        if (secretKey64.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey64), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        LibsodiumInterops.crypto_sign_keypair(publicKey32, secretKey64);
    }

    /// <summary>
    /// Creates an Ed25519 key pair from a seed. The same seed always gives the same key pair.
    /// </summary>
    /// <param name="seed32">The secret seed. The size must be <see cref="SeedSize"/> (32 bytes). It may overlap the outputs.</param>
    /// <param name="secretKey64">The buffer that receives the secret key. The size must be <see cref="SecretKeySize"/> (64 bytes).</param>
    /// <param name="publicKey32">The buffer that receives the public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(ReadOnlySpan<byte> seed32, Span<byte> secretKey64, Span<byte> publicKey32)
    {
        if (seed32.Length != SeedSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(seed32), SeedSize);
        }

        if (secretKey64.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey64), SecretKeySize);
        }

        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        if (seed32.Overlaps(secretKey64) || seed32.Overlaps(publicKey32))
        {// Libsodium copies the seed into the secret key after writing both keys (e.g. seed32 = secretKey64[..32]), so work from a copy.
            Span<byte> copy = stackalloc byte[SeedSize];
            try
            {
                seed32.CopyTo(copy);
                LibsodiumInterops.crypto_sign_seed_keypair(publicKey32, secretKey64, copy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }

            return;
        }

        LibsodiumInterops.crypto_sign_seed_keypair(publicKey32, secretKey64, seed32);
    }

    /// <summary>
    /// Copies the seed (the first 32 bytes) from a secret key.
    /// </summary>
    /// <param name="secretKey64">The secret key. The size must be <see cref="SecretKeySize"/> (64 bytes).</param>
    /// <param name="seed32">The buffer that receives the seed: at least <see cref="SeedSize"/> (32) bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void SecretKeyToSeed(ReadOnlySpan<byte> secretKey64, Span<byte> seed32)
    {
        if (secretKey64.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey64), SecretKeySize);
        }

        if (seed32.Length < SeedSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(seed32), SeedSize);
        }

        secretKey64.Slice(0, SeedSize).CopyTo(seed32); // LibsodiumInterops.crypto_sign_ed25519_sk_to_seed(seed, secretKey);
    }

    /// <summary>
    /// Copies the public key (the last 32 bytes) from a secret key.
    /// </summary>
    /// <param name="secretKey64">The secret key. The size must be <see cref="SecretKeySize"/> (64 bytes).</param>
    /// <param name="publicKey32">The buffer that receives the public key: at least <see cref="PublicKeySize"/> (32) bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void SecretKeyToPublicKey(ReadOnlySpan<byte> secretKey64, Span<byte> publicKey32)
    {
        if (secretKey64.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey64), SecretKeySize);
        }

        if (publicKey32.Length < PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        secretKey64.Slice(SeedSize, PublicKeySize).CopyTo(publicKey32); // LibsodiumInterops.crypto_sign_ed25519_sk_to_pk(publicKey, secretKey);
    }

    /// <summary>
    /// Signs a message with a secret key.
    /// </summary>
    /// <param name="message">The message to sign. It may be empty.</param>
    /// <param name="secretKey64">The signer's secret key. The size must be <see cref="SecretKeySize"/> (64 bytes).</param>
    /// <param name="signature64">The buffer that receives the signature. The size must be <see cref="SignatureSize"/> (64 bytes).
    /// It may overlap <paramref name="message"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretKey64, Span<byte> signature64)
    {
        if (secretKey64.Length != SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(secretKey64), SecretKeySize);
        }

        if (signature64.Length != SignatureSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signature64), SignatureSize);
        }

        if (message.Overlaps(signature64))
        {// Libsodium writes R and A into the signature before hashing the message a second time, so sign into a separate buffer.
            Span<byte> temp = stackalloc byte[SignatureSize];
            LibsodiumInterops.crypto_sign_ed25519_detached(temp, out _, message, (ulong)message.Length, secretKey64);
            temp.CopyTo(signature64);
            return;
        }

        LibsodiumInterops.crypto_sign_ed25519_detached(signature64, out _, message, (ulong)message.Length, secretKey64);
    }

    /// <summary>
    /// Verifies the signature of a message with the signer's public key.
    /// </summary>
    /// <param name="message">The signed message.</param>
    /// <param name="publicKey32">The signer's public key. The size must be <see cref="PublicKeySize"/> (32 bytes).</param>
    /// <param name="signature64">The signature from <see cref="Sign"/>. The size must be <see cref="SignatureSize"/> (64 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid. Check the lengths of untrusted input first.</exception>
    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKey32, ReadOnlySpan<byte> signature64)
    {
        if (publicKey32.Length != PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey32), PublicKeySize);
        }

        if (signature64.Length != SignatureSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signature64), SignatureSize);
        }

        return LibsodiumInterops.crypto_sign_ed25519_verify_detached(signature64, message, (ulong)message.Length, publicKey32) == 0;
    }
}

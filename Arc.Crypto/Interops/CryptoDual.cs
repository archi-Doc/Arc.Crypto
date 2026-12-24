// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Security.Cryptography;
using Arc.Crypto.Ed25519;

namespace Arc.Crypto;

/// <summary>
/// Derives an Ed25519 signing key pair (for <see cref="CryptoSign"/>) and an X25519 encryption key pair (for <see cref="CryptoBox"/>) from one seed,
/// and converts between them. Publishing either public key is enough to recover the other.
/// </summary>
/// <remarks>
/// A standard X25519 public key does not contain the sign of the Ed25519 x coordinate, so it cannot be converted back.
/// CryptoDual stores that sign in the unused top bit (bit 7 of byte 31) of the encryption public key.<br/>
/// X25519 ignores this bit, so the keys work with <see cref="CryptoBox"/>, but they are not standard X25519 encodings. Compare them with <see cref="BoxPublicKeyEquals"/>, not byte by byte.<br/>
/// The conversions do not check that a public key is valid. All methods are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// var signSecretKey = new byte[CryptoSign.SecretKeySize];
/// var signPublicKey = new byte[CryptoSign.PublicKeySize];
/// var boxSecretKey = new byte[CryptoBox.SecretKeySize];
/// var boxPublicKey = new byte[CryptoBox.PublicKeySize];
/// CryptoDual.CreateKeyPair(signSecretKey, signPublicKey, boxSecretKey, boxPublicKey);
///
/// // The other side recovers the signing public key from the encryption public key.
/// var recovered = new byte[CryptoSign.PublicKeySize];
/// CryptoDual.ConvertBoxPublicKeyToSign(boxPublicKey, recovered);
/// </code>
/// </example>
public static class CryptoDual
{
    /// <summary>
    /// Creates a signing key pair and an encryption key pair from a random seed.
    /// </summary>
    /// <param name="signSecretKey64">The buffer that receives the Ed25519 secret key. The size must be <see cref="CryptoSign.SecretKeySize"/> (64 bytes).</param>
    /// <param name="signPublicKey32">The buffer that receives the Ed25519 public key. The size must be <see cref="CryptoSign.PublicKeySize"/> (32 bytes).</param>
    /// <param name="boxSecretKey32">The buffer that receives the X25519 secret key. The size must be <see cref="CryptoBox.SecretKeySize"/> (32 bytes).</param>
    /// <param name="boxPublicKey32">The buffer that receives the X25519 public key, with the Ed25519 sign bit in its top bit. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(Span<byte> signSecretKey64, Span<byte> signPublicKey32, Span<byte> boxSecretKey32, Span<byte> boxPublicKey32)
    {
        Span<byte> seed = stackalloc byte[CryptoSign.SeedSize];
        try
        {
            CryptoRandom.NextBytes(seed);
            CreateKeyPair(seed, signSecretKey64, signPublicKey32, boxSecretKey32, boxPublicKey32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Creates a signing key pair and an encryption key pair from a seed. The same seed always gives the same keys.
    /// </summary>
    /// <param name="seed32">The secret seed. The size must be <see cref="CryptoSign.SeedSize"/> (32 bytes). It may overlap the outputs.</param>
    /// <param name="signSecretKey64">The buffer that receives the Ed25519 secret key. The size must be <see cref="CryptoSign.SecretKeySize"/> (64 bytes).</param>
    /// <param name="signPublicKey32">The buffer that receives the Ed25519 public key. The size must be <see cref="CryptoSign.PublicKeySize"/> (32 bytes).</param>
    /// <param name="boxSecretKey32">The buffer that receives the X25519 secret key. The size must be <see cref="CryptoBox.SecretKeySize"/> (32 bytes).</param>
    /// <param name="boxPublicKey32">The buffer that receives the X25519 public key, with the Ed25519 sign bit in its top bit. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void CreateKeyPair(ReadOnlySpan<byte> seed32, Span<byte> signSecretKey64, Span<byte> signPublicKey32, Span<byte> boxSecretKey32, Span<byte> boxPublicKey32)
    {
        if (seed32.Length != CryptoSign.SeedSize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(seed32), CryptoSign.SeedSize);
        }

        if (signSecretKey64.Length != CryptoSign.SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signSecretKey64), CryptoSign.SecretKeySize);
        }

        if (signPublicKey32.Length != CryptoSign.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signPublicKey32), CryptoSign.PublicKeySize);
        }

        if (boxSecretKey32.Length != CryptoBox.SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(boxSecretKey32), CryptoBox.SecretKeySize);
        }

        if (boxPublicKey32.Length != CryptoBox.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(boxPublicKey32), CryptoBox.PublicKeySize);
        }

        if (seed32.Overlaps(signSecretKey64) || seed32.Overlaps(signPublicKey32) || seed32.Overlaps(boxSecretKey32) || seed32.Overlaps(boxPublicKey32))
        {// The seed is read again after the first keys are written (e.g. seed32 = signSecretKey64[..32]), so work from a copy.
            Span<byte> copy = stackalloc byte[CryptoSign.SeedSize];
            try
            {
                seed32.CopyTo(copy);
                CreateKeyPair(copy, signSecretKey64, signPublicKey32, boxSecretKey32, boxPublicKey32);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }

            return;
        }

        LibsodiumInterops.crypto_sign_seed_keypair(signPublicKey32, signSecretKey64, seed32);

        // Same keys as crypto_box_seed_keypair (sk = SHA-512(seed)[0..32], pk = X25519(sk, 9)) plus the sign bit,
        // but the public key is converted from the Ed25519 point instead of a second scalar multiplication.
        ConvertSignPublicKeyToBox(signPublicKey32, boxPublicKey32);
        Span<byte> hash = stackalloc byte[64];
        LibsodiumInterops.crypto_hash(hash, seed32, CryptoSign.SeedSize);
        hash.Slice(0, CryptoBox.SecretKeySize).CopyTo(boxSecretKey32);
        CryptographicOperations.ZeroMemory(hash);
    }

    /// <summary>
    /// Converts an Ed25519 secret key to the matching X25519 secret key.<br/>
    /// The result is SHA-512(seed)[0..32], the same as <see cref="CryptoBox.CreateKeyPair(ReadOnlySpan{byte}, Span{byte}, Span{byte})"/> produces from the seed.
    /// </summary>
    /// <param name="signSecretKey64">The Ed25519 secret key; only its seed (the first 32 bytes) is used. The size must be <see cref="CryptoSign.SecretKeySize"/> (64 bytes).</param>
    /// <param name="boxSecretKey32">The buffer that receives the X25519 secret key. The size must be <see cref="CryptoBox.SecretKeySize"/> (32 bytes). It may overlap the input.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void ConvertSignSecretKeyToBox(ReadOnlySpan<byte> signSecretKey64, Span<byte> boxSecretKey32)
    {
        if (signSecretKey64.Length != CryptoSign.SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signSecretKey64), CryptoSign.SecretKeySize);
        }

        if (boxSecretKey32.Length != CryptoBox.SecretKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(boxSecretKey32), CryptoBox.SecretKeySize);
        }

        // LibsodiumInterops.crypto_sign_ed25519_sk_to_curve25519(boxSecretKey, signSecretKey);
        Span<byte> hash = stackalloc byte[64];
        LibsodiumInterops.crypto_hash(hash, signSecretKey64.Slice(0, 32), 32); // Sha2Helper.Get512Span(signSecretKey.Slice(0, 32), hash);
        hash.Slice(0, 32).CopyTo(boxSecretKey32);
        CryptographicOperations.ZeroMemory(hash);
    }

    /// <summary>
    /// Converts an Ed25519 public key to the matching encryption public key, with the sign bit in its top bit. The input is not validated.
    /// </summary>
    /// <param name="signPublicKey32">The Ed25519 public key. The size must be <see cref="CryptoSign.PublicKeySize"/> (32 bytes).</param>
    /// <param name="boxPublicKey32">The buffer that receives the encryption public key. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes). It may overlap the input.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void ConvertSignPublicKeyToBox(ReadOnlySpan<byte> signPublicKey32, Span<byte> boxPublicKey32)
    {
        if (signPublicKey32.Length != CryptoSign.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signPublicKey32), CryptoSign.PublicKeySize);
        }

        if (boxPublicKey32.Length != CryptoBox.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(boxPublicKey32), CryptoBox.PublicKeySize);
        }

        // return LibsodiumInterops.crypto_sign_ed25519_pk_to_curve25519(boxPublicKey32, signPublicKey32) == 0;

        // Only y is needed: u = (1 + y) / (1 - y). Decoding the whole point would add a square root, and an
        // invalid key would silently map to u = 1; the input key is not validated, as in the reverse conversion.
        var signBit = (byte)(0x80 & signPublicKey32[31]);
        Ed25519Internal.fe25519_frombytes(out var y, signPublicKey32);
        var one = new fe25519(1);
        Ed25519Internal.fe25519_sub(out var xMinusOne, ref one, ref y);
        Ed25519Internal.fe25519_add(out var xPlusOne, ref one, ref y);
        Ed25519Internal.fe25519_invert(out var inv, ref xMinusOne);
        Ed25519Internal.fe25519_mul(out var res, ref xPlusOne, ref inv);
        Ed25519Internal.fe25519_tobytes(boxPublicKey32, ref res);

        boxPublicKey32[31] |= signBit;
    }

    /// <summary>
    /// Converts an encryption public key created by <see cref="CryptoDual"/> back to the Ed25519 public key. The input is not validated.
    /// </summary>
    /// <remarks>
    /// The result is correct only if the key contains the sign bit. A key from <see cref="CryptoBox.CreateKeyPair(Span{byte}, Span{byte})"/> does not.
    /// </remarks>
    /// <param name="boxPublicKey32">The encryption public key from <see cref="CryptoDual"/>. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes).</param>
    /// <param name="signPublicKey32">The buffer that receives the Ed25519 public key. The size must be <see cref="CryptoSign.PublicKeySize"/> (32 bytes). It may overlap the input.</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static void ConvertBoxPublicKeyToSign(ReadOnlySpan<byte> boxPublicKey32, Span<byte> signPublicKey32)
    {
        if (boxPublicKey32.Length != CryptoBox.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(boxPublicKey32), CryptoBox.PublicKeySize);
        }

        if (signPublicKey32.Length != CryptoSign.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(signPublicKey32), CryptoSign.PublicKeySize);
        }

        var signBit = (byte)(0x80 & boxPublicKey32[31]);
        Ed25519Internal.fe25519_frombytes(out var x, boxPublicKey32);
        var one = new fe25519(1);
        Ed25519Internal.fe25519_sub(out var xMinusOne, ref x, ref one);
        Ed25519Internal.fe25519_add(out var xPlusOne, ref x, ref one);
        Ed25519Internal.fe25519_invert(out var inv, ref xPlusOne);
        Ed25519Internal.fe25519_mul(out var res, ref xMinusOne, ref inv);
        Ed25519Internal.fe25519_tobytes(signPublicKey32, ref res);

        signPublicKey32[31] |= signBit;
    }

    /// <summary>
    /// Compares two encryption public keys, ignoring the sign bit that <see cref="CryptoDual"/> adds. A CryptoDual key and the matching standard X25519 key are equal.
    /// </summary>
    /// <param name="publicKey1">The first encryption public key. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes).</param>
    /// <param name="publicKey2">The second encryption public key. The size must be <see cref="CryptoBox.PublicKeySize"/> (32 bytes).</param>
    /// <returns><see langword="true"/> if the keys are equal apart from the sign bit; otherwise, <see langword="false"/>. The comparison is not constant-time.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of a span is invalid.</exception>
    public static bool BoxPublicKeyEquals(ReadOnlySpan<byte> publicKey1, ReadOnlySpan<byte> publicKey2)
    {
        if (publicKey1.Length != CryptoBox.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey1), CryptoBox.PublicKeySize);
        }

        if (publicKey2.Length != CryptoBox.PublicKeySize)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(publicKey2), CryptoBox.PublicKeySize);
        }

        if (!publicKey1.Slice(0, CryptoBox.PublicKeySize - 1).SequenceEqual(publicKey2.Slice(0, CryptoBox.PublicKeySize - 1)))
        {
            return false;
        }

        return (publicKey1[CryptoBox.PublicKeySize - 1] & 0x7F) == (publicKey2[CryptoBox.PublicKeySize - 1] & 0x7F);
    }
}

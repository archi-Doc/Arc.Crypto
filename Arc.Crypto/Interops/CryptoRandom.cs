// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

namespace Arc.Crypto;

/// <summary>
/// Cryptographically secure random bytes from Libsodium (randombytes_buf). Use it to create keys, nonces, salts and seeds.
/// </summary>
/// <remarks>
/// Thread-safe. The output is written directly into the caller's buffer and no copy is kept.<br/>
/// For many small random values, or random integers and floating-point numbers, <see cref="RandomVault.Default"/> is more convenient.
/// </remarks>
public static class CryptoRandom
{
    /// <summary>
    /// Fills the span with cryptographically secure random bytes.
    /// </summary>
    /// <param name="destination">The span to fill. It may be empty.</param>
    public static void NextBytes(Span<byte> destination)
    {
        LibsodiumInterops.randombytes_buf(destination, (nuint)destination.Length);
    }
}

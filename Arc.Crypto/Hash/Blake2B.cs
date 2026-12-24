// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.InteropServices;

namespace Arc.Crypto;

/// <summary>
/// One-shot BLAKE2b with a 256-bit or 512-bit digest (Libsodium crypto_generichash, without a key).
/// </summary>
/// <remarks>
/// All methods are thread-safe. The <c>Span</c>, <c>UInt64</c> and <c>Struct</c> methods do not allocate.<br/>
/// The 256-bit digest is not the first half of the 512-bit digest. For incremental or keyed hashing, use <see cref="Blake3Hasher"/>.
/// </remarks>
public static class Blake2B
{
    private const int Hash256Size = 32;
    private const int Hash512Size = 64;

    /// <summary>
    /// Computes the 256-bit BLAKE2b hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 32-byte array that contains the digest.</returns>
    public static byte[] Get256ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[Hash256Size];
        Get256Span(input, output);
        return output;
    }

    /*/// <summary>
    /// Computes a 256-bit BLAKE2B hash of the input data and returns it as a tuple of longs.
    /// </summary>
    /// <param name="input">The input data to hash.</param>
    /// <returns>A tuple containing the 256-bit hash as four longs.</returns>
    public static (long Hash0, long Hash1, long Hash2, long Hash3) Get256Int64(ReadOnlySpan<byte> input)
    {
        Span<long> hash = stackalloc long[4];
        Get256Span(input, MemoryMarshal.AsBytes(hash));
        return (hash[0], hash[1], hash[2], hash[3]);
    }*/

    /// <summary>
    /// Computes the 256-bit BLAKE2b hash as four 64-bit words.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>The digest bytes read as 64-bit words in native byte order. Store the digest bytes instead if the value must be portable.</returns>
    public static (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3) Get256UInt64(ReadOnlySpan<byte> input)
    {
        Span<ulong> hash = stackalloc ulong[4];
        Get256Span(input, MemoryMarshal.AsBytes(hash));
        return (hash[0], hash[1], hash[2], hash[3]);
    }

    /// <summary>
    /// Computes the 256-bit BLAKE2b hash as a <see cref="Struct256"/> (from Arc.Collections, namespace <c>Arc</c>).
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A <see cref="Struct256"/> that contains the digest bytes. Read them with <see cref="Struct256.AsSpan"/>.</returns>
    public static unsafe Struct256 Get256Struct(ReadOnlySpan<byte> input)
    {
        Struct256 st;
        byte* b = (byte*)&st;
        Get256Span(input, new(b, Struct256.Length));
        return st;
    }

    /// <summary>
    /// Computes the 256-bit BLAKE2b hash and writes the digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">The output buffer. The size must be exactly 32 bytes.</param>
    /// <exception cref="ArgumentException">The size of <paramref name="output"/> is not 32 bytes.</exception>
    public static void Get256Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.Length != Hash256Size)
        {
            throw new ArgumentException($"The {nameof(output)} length must be {Hash256Size} bytes.");
        }

        if (input.Length <= Blake3.LimitPreemptive)
        {
            LibsodiumInterops.crypto_generichash_blake2b_short(output, Hash256Size, input, (ulong)input.Length, nint.Zero, 0);
        }
        else
        {
            LibsodiumInterops.crypto_generichash_blake2b(output, Hash256Size, input, (ulong)input.Length, nint.Zero, 0);
        }
    }

    /// <summary>
    /// Computes the 512-bit BLAKE2b hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 64-byte array that contains the digest.</returns>
    public static byte[] Get512ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[Hash512Size];
        Get512Span(input, output);
        return output;
    }

    /// <summary>
    /// Computes the 512-bit BLAKE2b hash and writes the digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">The output buffer. The size must be exactly 64 bytes.</param>
    /// <exception cref="ArgumentException">The size of <paramref name="output"/> is not 64 bytes.</exception>
    public static void Get512Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.Length != Hash512Size)
        {
            throw new ArgumentException($"The {nameof(output)} length must be {Hash512Size} bytes.");
        }

        if (input.Length <= Blake3.LimitPreemptive)
        {
            LibsodiumInterops.crypto_generichash_blake2b_short(output, Hash512Size, input, (ulong)input.Length, nint.Zero, 0);
        }
        else
        {
            LibsodiumInterops.crypto_generichash_blake2b(output, Hash512Size, input, (ulong)input.Length, nint.Zero, 0);
        }
    }
}

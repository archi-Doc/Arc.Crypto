// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.InteropServices;

namespace Arc.Crypto;

/// <summary>
/// One-shot BLAKE3 with a 256-bit digest. A good default for fast cryptographic hashing.
/// </summary>
/// <remarks>
/// All methods are thread-safe. The <c>Span</c>, <c>UInt64</c> and <c>Struct</c> methods do not allocate.<br/>
/// For data supplied in parts, keyed hashing, key derivation or output longer than 32 bytes, use <see cref="Blake3Hasher"/>.<br/>
/// Do not hash passwords with it; use <see cref="CryptoPasswordHash"/>.
/// </remarks>
public static class Blake3
{
    /// <summary>
    /// The digest size in bytes (32).
    /// </summary>
    public const int HashLength = 32;
    internal const int LimitPreemptive = 1024;

    /// <summary>
    /// Computes the BLAKE3 hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 32-byte array that contains the digest.</returns>
    public static byte[] Get256ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[HashLength];
        Get256Span(input, output);
        return output;
    }

    /*
    /// <summary>
    /// Computes the BLAKE3 hash of the input data and returns the hash as a tuple of four long values.
    /// </summary>
    /// <param name="input">The input data to hash.</param>
    /// <returns>A tuple containing four long values representing the BLAKE3 hash.</returns>
    public static (long Hash0, long Hash1, long Hash2, long Hash3) Get256Int64(ReadOnlySpan<byte> input)
    {
        Span<long> hash = stackalloc long[4];
        Get256Span(input, MemoryMarshal.AsBytes(hash));
        return (hash[0], hash[1], hash[2], hash[3]);
    }*/

    /// <summary>
    /// Computes the BLAKE3 hash as four 64-bit words.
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
    /// Computes the BLAKE3 hash as a <see cref="Struct256"/> (from Arc.Collections, namespace <c>Arc</c>).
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
    /// Computes the BLAKE3 hash and writes the digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">The output buffer. The size must be exactly <see cref="HashLength"/> (32 bytes).</param>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="output"/> is not 32 bytes.</exception>
    public static unsafe void Get256Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.Length != HashLength)
        {
            BaseHelper.ThrowSizeMismatchException(nameof(output), HashLength);
        }

        // Rust's from_raw_parts requires a non-null pointer even when the length is zero.
        byte empty = 0;
        fixed (void* ptrOut = output, ptr = input)
        {
            var size = input.Length;
            if (size <= LimitPreemptive)
            {
                Blake3Interops.blake3_hash(input.IsEmpty ? &empty : ptr, (void*)size, ptrOut);
            }
            else
            {
                Blake3Interops.blake3_hash_preemptive(ptr, (void*)size, ptrOut);
            }
        }
    }
}

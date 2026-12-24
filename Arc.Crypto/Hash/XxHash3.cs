// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Arc.Crypto.XxHashShared;

namespace Arc.Crypto;

// Ported from System.IO.Hashing.XxHash3.

/// <summary>
/// XXH3 (64-bit), a fast non-cryptographic hash with an optional seed. A good default for hash tables, caches and fingerprints of trusted data.
/// </summary>
/// <remarks>
/// The values are the same as those of System.IO.Hashing.XxHash3. Methods that return or write bytes use big-endian byte order.<br/>
/// The static methods are thread-safe. An instance hashes data supplied in parts and is not thread-safe. This class does not implement <see cref="IHash"/>.
/// </remarks>
/// <example>
/// <code>
/// ulong hash = XxHash3.Hash64(data);
///
/// var xx = new XxHash3();
/// xx.Append(part1);
/// xx.Append(part2);
/// ulong hash2 = xx.GetCurrentHashAsUInt64(); // Same as Hash64(part1 + part2).
/// </code>
/// </example>
[SkipLocalsInit]
public sealed unsafe class XxHash3
{
    /// <summary>
    /// The hash size in bytes (8).
    /// </summary>
    public const int HashLength = 8;

    private State state;

    /// <summary>
    /// Computes the XXH3 hash.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <param name="seed">The seed. The default is 0. Different seeds give unrelated hash values.</param>
    /// <returns>The 64-bit hash.</returns>
    public static unsafe ulong Hash64(ReadOnlySpan<byte> source, long seed = 0)
    {
        uint length = (uint)source.Length;
        fixed (byte* sourcePtr = &MemoryMarshal.GetReference(source))
        {
            if (length <= 16)
            {
                return HashLength0To16(sourcePtr, length, (ulong)seed);
            }

            if (length <= 128)
            {
                return HashLength17To128(sourcePtr, length, (ulong)seed);
            }

            if (length <= MidSizeMaxBytes)
            {
                return HashLength129To240(sourcePtr, length, (ulong)seed);
            }

            return HashLengthOver240(sourcePtr, length, (ulong)seed);
        }
    }

    /// <summary>
    /// Computes the XXH3 hash (seed 0) of the characters' raw UTF-16 bytes, not of their UTF-8 bytes.
    /// </summary>
    /// <param name="input">The characters to hash.</param>
    /// <returns>The 64-bit hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static unsafe ulong Hash64(ReadOnlySpan<char> input)
        => Hash64(MemoryMarshal.Cast<char, byte>(input));

    /// <summary>
    /// Computes the XXH3 hash (seed 0) of the string's raw UTF-16 bytes, not of its UTF-8 bytes. A <see langword="null"/> string is treated as empty.
    /// </summary>
    /// <param name="str">The string to hash.</param>
    /// <returns>The 64-bit hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static unsafe ulong Hash64(string str)
        => Hash64(MemoryMarshal.Cast<char, byte>(str));

    /// <summary>
    /// Initializes a new instance of the <see cref="XxHash3"/> class with the seed 0, ready to receive data.
    /// </summary>
    public XxHash3()
        : this(0)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="XxHash3"/> class with the specified seed, ready to receive data.
    /// </summary>
    /// <param name="seed">The seed.</param>
    public XxHash3(long seed)
    {
        Initialize(ref this.state, (ulong)seed);
    }

    /// <summary>
    /// Computes the XXH3 hash (seed 0) as bytes.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <returns>A new 8-byte array that contains the hash in big-endian byte order.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="source"/> is <see langword="null"/>.</exception>
    public static byte[] Hash(byte[] source) => Hash(source, seed: 0);

    /// <summary>
    /// Computes the XXH3 hash as bytes with the specified seed.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>A new 8-byte array that contains the hash in big-endian byte order.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="source"/> is <see langword="null"/>.</exception>
    public static byte[] Hash(byte[] source, long seed)
    {
        ArgumentNullException.ThrowIfNull(source);
        return Hash(new ReadOnlySpan<byte>(source), seed);
    }

    /// <summary>
    /// Computes the XXH3 hash as bytes.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <param name="seed">The seed. The default is 0.</param>
    /// <returns>A new 8-byte array that contains the hash in big-endian byte order.</returns>
    public static byte[] Hash(ReadOnlySpan<byte> source, long seed = 0)
    {
        byte[] result = new byte[HashLength];
        ulong hash = Hash64(source, seed);
        BinaryPrimitives.WriteUInt64BigEndian(result, hash);
        return result;
    }

    /// <summary>
    /// Computes the XXH3 hash and writes it to <paramref name="destination"/> in big-endian byte order.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <param name="destination">A buffer of at least <see cref="HashLength"/> (8) bytes.</param>
    /// <param name="seed">The seed. The default is 0.</param>
    /// <returns>The number of bytes written, which is always 8.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="destination"/> is too small.</exception>
    public static int Hash(ReadOnlySpan<byte> source, Span<byte> destination, long seed = 0)
    {
        if (destination.Length < sizeof(long))
        {
            throw new ArgumentOutOfRangeException(nameof(destination));
        }

        ulong hash = Hash64(source, seed);
        if (BitConverter.IsLittleEndian)
        {
            hash = BinaryPrimitives.ReverseEndianness(hash);
        }

        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(destination), hash);
        return HashLength;
    }

    /// <summary>
    /// Discards the appended data, so that the instance can hash other data. The seed is kept.
    /// </summary>
    public void Reset()
    {
        XxHashShared.Reset(ref this.state);
    }

    /// <summary>
    /// Appends data to the hash. It can be called any number of times.
    /// </summary>
    /// <param name="source">The data to append.</param>
    public void Append(ReadOnlySpan<byte> source)
    {
        XxHashShared.Append(ref this.state, source);
    }

    /// <summary>
    /// Returns the hash of the data appended so far. The state is not changed, so more data can be appended afterward.
    /// </summary>
    /// <returns>The 64-bit hash, the same as <see cref="Hash64(ReadOnlySpan{byte}, long)"/> of the concatenated data with the same seed.</returns>
    public ulong GetCurrentHashAsUInt64()
    {
        ulong current;

        if (this.state.TotalLength > MidSizeMaxBytes)
        {
            // Digest on a local copy to ensure the accumulators remain unaltered.
            ulong* accumulators = stackalloc ulong[AccumulatorCount];
            CopyAccumulators(ref this.state, accumulators);

            fixed (byte* secret = this.state.Secret)
            {
                DigestLong(ref this.state, accumulators, secret);
                current = MergeAccumulators(accumulators, secret + SecretMergeAccsStartBytes, this.state.TotalLength * Prime64_1);
            }
        }
        else
        {
            fixed (byte* buffer = this.state.Buffer)
            {
                current = Hash64(new ReadOnlySpan<byte>(buffer, (int)this.state.TotalLength), (long)this.state.Seed);
            }
        }

        return current;
    }

    /// <summary>
    /// Computes the same value as <see cref="Hash64(ReadOnlySpan{byte}, long)"/>, but uses a secret precomputed by <see cref="CreateSecret(long)"/>
    /// for inputs over 240 bytes instead of deriving it from <paramref name="seed"/> on every call.
    /// </summary>
    /// <param name="source">The data to hash.</param>
    /// <param name="seed">The seed value for this hash computation.</param>
    /// <param name="secret">The secret returned by <see cref="CreateSecret(long)"/> for the same <paramref name="seed"/>.</param>
    /// <returns>The computed XXH3 hash.</returns>
    internal static unsafe ulong Hash64(ReadOnlySpan<byte> source, long seed, byte[] secret)
    {
        uint length = (uint)source.Length;
        if (length <= MidSizeMaxBytes)
        {
            return Hash64(source, seed);
        }

        fixed (byte* sourcePtr = &MemoryMarshal.GetReference(source))
        {
            fixed (byte* secretPtr = secret)
            {
                return HashLengthOver240WithSecret(sourcePtr, length, secretPtr);
            }
        }
    }

    /// <summary>
    /// Derives the secret that <see cref="Hash64(ReadOnlySpan{byte}, long)"/> uses for inputs over 240 bytes.
    /// </summary>
    /// <param name="seed">The seed value.</param>
    /// <returns>A new secret for <see cref="Hash64(ReadOnlySpan{byte}, long, byte[])"/>.</returns>
    internal static unsafe byte[] CreateSecret(long seed)
    {
        var secret = new byte[SecretLengthBytes];
        if (seed == 0)
        {
            DefaultSecret.CopyTo(secret);
        }
        else
        {
            fixed (byte* secretPtr = secret)
            {
                DeriveSecretFromSeed(secretPtr, (ulong)seed);
            }
        }

        return secret;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong XxHash64Avalanche(ulong hash)
    {
        hash ^= hash >> 33;
        hash *= Prime64_2;
        hash ^= hash >> 29;
        hash *= Prime64_3;
        hash ^= hash >> 32;
        return hash;
    }

    private static ulong HashLength0To16(byte* source, uint length, ulong seed)
    {
        if (length > 8)
        {
            return HashLength9To16(source, length, seed);
        }

        if (length >= 4)
        {
            return HashLength4To8(source, length, seed);
        }

        if (length != 0)
        {
            return HashLength1To3(source, length, seed);
        }

        const ulong SecretXor = DefaultSecretUInt64_7 ^ DefaultSecretUInt64_8;
        return XxHash64Avalanche(seed ^ SecretXor);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong HashLength1To3(byte* source, uint length, ulong seed)
    {
        byte c1 = *source;
        byte c2 = source[length >> 1];
        byte c3 = source[length - 1];
        uint combined = ((uint)c1 << 16) | ((uint)c2 << 24) | c3 | (length << 8);
        const uint SecretXor = unchecked((uint)DefaultSecretUInt64_0) ^ (uint)(DefaultSecretUInt64_0 >> 32);
        return XxHash64Avalanche(combined ^ (SecretXor + seed));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong HashLength4To8(byte* source, uint length, ulong seed)
    {
        seed ^= (ulong)BinaryPrimitives.ReverseEndianness((uint)seed) << 32;
        uint inputLow = ReadUInt32LE(source);
        uint inputHigh = ReadUInt32LE(source + length - sizeof(uint));
        const ulong SecretXor = DefaultSecretUInt64_1 ^ DefaultSecretUInt64_2;
        ulong bitflip = SecretXor - seed;
        ulong input64 = inputHigh + (((ulong)inputLow) << 32);
        return Rrmxmx(input64 ^ bitflip, length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong HashLength9To16(byte* source, uint length, ulong seed)
    {
        const ulong SecretXorL = DefaultSecretUInt64_3 ^ DefaultSecretUInt64_4;
        const ulong SecretXorR = DefaultSecretUInt64_5 ^ DefaultSecretUInt64_6;
        ulong bitflipLow = SecretXorL + seed;
        ulong bitflipHigh = SecretXorR - seed;

        ulong inputLow = ReadUInt64LE(source) ^ bitflipLow;
        ulong inputHigh = ReadUInt64LE(source + length - sizeof(ulong)) ^ bitflipHigh;

        return Avalanche(
            length +
            BinaryPrimitives.ReverseEndianness(inputLow) +
            inputHigh +
            Multiply64To128ThenFold(inputLow, inputHigh));
    }

    private static ulong HashLength17To128(byte* source, uint length, ulong seed)
    {
        ulong hash = length * Prime64_1;
        switch ((length - 1) / 32)
        {
            default: // case 3
                hash += Mix16Bytes(source + 48, DefaultSecretUInt64_12, DefaultSecretUInt64_13, seed);
                hash += Mix16Bytes(source + length - 64, DefaultSecretUInt64_14, DefaultSecretUInt64_15, seed);
                goto case 2;
            case 2:
                hash += Mix16Bytes(source + 32, DefaultSecretUInt64_8, DefaultSecretUInt64_9, seed);
                hash += Mix16Bytes(source + length - 48, DefaultSecretUInt64_10, DefaultSecretUInt64_11, seed);
                goto case 1;
            case 1:
                hash += Mix16Bytes(source + 16, DefaultSecretUInt64_4, DefaultSecretUInt64_5, seed);
                hash += Mix16Bytes(source + length - 32, DefaultSecretUInt64_6, DefaultSecretUInt64_7, seed);
                goto case 0;
            case 0:
                hash += Mix16Bytes(source, DefaultSecretUInt64_0, DefaultSecretUInt64_1, seed);
                hash += Mix16Bytes(source + length - 16, DefaultSecretUInt64_2, DefaultSecretUInt64_3, seed);
                break;
        }

        return Avalanche(hash);
    }

    private static ulong HashLength129To240(byte* source, uint length, ulong seed)
    {
        ulong hash = length * Prime64_1;
        hash += Mix16Bytes(source + (16 * 0), DefaultSecretUInt64_0, DefaultSecretUInt64_1, seed);
        hash += Mix16Bytes(source + (16 * 1), DefaultSecretUInt64_2, DefaultSecretUInt64_3, seed);
        hash += Mix16Bytes(source + (16 * 2), DefaultSecretUInt64_4, DefaultSecretUInt64_5, seed);
        hash += Mix16Bytes(source + (16 * 3), DefaultSecretUInt64_6, DefaultSecretUInt64_7, seed);
        hash += Mix16Bytes(source + (16 * 4), DefaultSecretUInt64_8, DefaultSecretUInt64_9, seed);
        hash += Mix16Bytes(source + (16 * 5), DefaultSecretUInt64_10, DefaultSecretUInt64_11, seed);
        hash += Mix16Bytes(source + (16 * 6), DefaultSecretUInt64_12, DefaultSecretUInt64_13, seed);
        hash += Mix16Bytes(source + (16 * 7), DefaultSecretUInt64_14, DefaultSecretUInt64_15, seed);
        hash = Avalanche(hash);

        switch ((length - (16 * 8)) / 16)
        {
            default: // case 7
                hash += Mix16Bytes(source + (16 * 14), DefaultSecret3UInt64_12, DefaultSecret3UInt64_13, seed);
                goto case 6;
            case 6:
                hash += Mix16Bytes(source + (16 * 13), DefaultSecret3UInt64_10, DefaultSecret3UInt64_11, seed);
                goto case 5;
            case 5:
                hash += Mix16Bytes(source + (16 * 12), DefaultSecret3UInt64_8, DefaultSecret3UInt64_9, seed);
                goto case 4;
            case 4:
                hash += Mix16Bytes(source + (16 * 11), DefaultSecret3UInt64_6, DefaultSecret3UInt64_7, seed);
                goto case 3;
            case 3:
                hash += Mix16Bytes(source + (16 * 10), DefaultSecret3UInt64_4, DefaultSecret3UInt64_5, seed);
                goto case 2;
            case 2:
                hash += Mix16Bytes(source + (16 * 9), DefaultSecret3UInt64_2, DefaultSecret3UInt64_3, seed);
                goto case 1;
            case 1:
                hash += Mix16Bytes(source + (16 * 8), DefaultSecret3UInt64_0, DefaultSecret3UInt64_1, seed);
                goto case 0;
            case 0:
                hash += Mix16Bytes(source + length - 16, 0x7378D9C97E9FC831, 0xEBD33483ACC5EA64, seed); // DefaultSecret[119], DefaultSecret[127]
                break;
        }

        return Avalanche(hash);
    }

    private static ulong HashLengthOver240(byte* source, uint length, ulong seed)
    {
        fixed (byte* defaultSecret = &MemoryMarshal.GetReference(DefaultSecret))
        {
            byte* secret = defaultSecret;
            if (seed != 0)
            {
                byte* customSecret = stackalloc byte[SecretLengthBytes];
                DeriveSecretFromSeed(customSecret, seed);
                secret = customSecret;
            }

            return HashLengthOver240WithSecret(source, length, secret);
        }
    }

    private static ulong HashLengthOver240WithSecret(byte* source, uint length, byte* secret)
    {
        ulong* accumulators = stackalloc ulong[AccumulatorCount];
        InitializeAccumulators(accumulators);

        HashInternalLoop(accumulators, source, length, secret);

        return MergeAccumulators(accumulators, secret + 11, length * Prime64_1);
    }
}

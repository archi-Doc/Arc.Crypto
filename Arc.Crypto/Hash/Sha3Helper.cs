// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

#pragma warning disable SA1124 // Do not use regions

namespace Arc.Crypto;

/// <summary>
/// One-shot SHA3-256, SHA3-384 and SHA3-512, implemented in managed code. The results are standard SHA-3 (FIPS 202) digests, not the older Keccak variant.
/// </summary>
/// <remarks>
/// All methods are thread-safe. The <c>Span</c> and <c>UInt64</c> methods do not allocate; the <c>ByteArray</c> methods allocate only the result.<br/>
/// For data supplied in parts, use <see cref="Sha3_256"/>, <see cref="Sha3_384"/> or <see cref="Sha3_512"/>.
/// </remarks>
public static class Sha3Helper
{
    /// <summary>
    /// Computes the SHA3-256 hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 32-byte array that contains the digest.</returns>
    [SkipLocalsInit]
    public static byte[] Get256ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[32];
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(256, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
        return output;
    }

    /// <summary>
    /// Computes the SHA3-256 hash and writes the 32-byte digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">A buffer of at least 32 bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="output"/> is too small.</exception>
    [SkipLocalsInit]
    public static void Get256Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(256, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-256 hash as four 64-bit words.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>The digest bytes read as 64-bit words in native byte order. Store the digest bytes instead if the value must be portable.</returns>
    [SkipLocalsInit]
    public static (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3) Get256UInt64(ReadOnlySpan<byte> input)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(256, state);
        sponge.Absorb(input);
        sponge.Squeeze();
        return (state[0], state[1], state[2], state[3]);
    }

    /// <summary>
    /// Computes the SHA3-384 hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 48-byte array that contains the digest.</returns>
    [SkipLocalsInit]
    public static byte[] Get384ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[48];
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(384, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
        return output;
    }

    /// <summary>
    /// Computes the SHA3-384 hash and writes the 48-byte digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">A buffer of at least 48 bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="output"/> is too small.</exception>
    [SkipLocalsInit]
    public static void Get384Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(384, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-384 hash as six 64-bit words.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>The digest bytes read as 64-bit words in native byte order. Store the digest bytes instead if the value must be portable.</returns>
    [SkipLocalsInit]
    public static (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3, ulong Hash4, ulong Hash5) Get384UInt64(ReadOnlySpan<byte> input)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(384, state);
        sponge.Absorb(input);
        sponge.Squeeze();
        return (state[0], state[1], state[2], state[3], state[4], state[5]);
    }

    /// <summary>
    /// Computes the SHA3-512 hash.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new 64-byte array that contains the digest.</returns>
    [SkipLocalsInit]
    public static byte[] Get512ByteArray(ReadOnlySpan<byte> input)
    {
        var output = new byte[64];
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(512, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
        return output;
    }

    /// <summary>
    /// Computes the SHA3-512 hash and writes the 64-byte digest to <paramref name="output"/>.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">A buffer of at least 64 bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="output"/> is too small.</exception>
    [SkipLocalsInit]
    public static void Get512Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(512, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-512 hash as eight 64-bit words.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>The digest bytes read as 64-bit words in native byte order. Store the digest bytes instead if the value must be portable.</returns>
    [SkipLocalsInit]
    public static (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3, ulong Hash4, ulong Hash5, ulong Hash6, ulong Hash7) Get512UInt64(ReadOnlySpan<byte> input)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(512, state);
        sponge.Absorb(input);
        sponge.Squeeze();
        return (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);
    }
}

/// <summary>
/// Represents a managed implementation of the Keccak sponge function and permutation.
/// </summary>
internal unsafe ref struct KeccakSpongeStruct
{
    /// <summary>
    /// Initializes a new instance of the <see cref="KeccakSpongeStruct"/> struct and clears the state.
    /// </summary>
    /// <param name="outputBits">The hash size in bits: 224, 256, 384, or 512.</param>
    /// <param name="state">The sponge state; only the first <see cref="StateLength"/> words are used.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputBits"/> is unsupported, or <paramref name="state"/> is too short.</exception>
    public KeccakSpongeStruct(int outputBits, Span<ulong> state)
    {
        if (outputBits != 224 && outputBits != 256 && outputBits != 384 && outputBits != 512)
        {
            throw new ArgumentOutOfRangeException(nameof(outputBits));
        }

        this.OutputBits = outputBits;
        this.Bitrate = 1600 - (this.OutputBits * 2);
        this.State = state[..StateLength];
        this.State.Clear();
        this.statePosition = 0;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="KeccakSpongeStruct"/> struct that resumes an existing sponge state.
    /// </summary>
    /// <param name="outputBits">The hash size in bits: 224, 256, 384, or 512.</param>
    /// <param name="state">The sponge state to resume; only the first <see cref="StateLength"/> words are used.</param>
    /// <param name="statePosition">The byte position within the rate, as returned by <see cref="StatePosition"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="outputBits"/> is unsupported, or <paramref name="state"/> is too short.</exception>
    public KeccakSpongeStruct(int outputBits, Span<ulong> state, int statePosition)
    {
        if (outputBits != 224 && outputBits != 256 && outputBits != 384 && outputBits != 512)
        {
            throw new ArgumentOutOfRangeException(nameof(outputBits));
        }

        this.OutputBits = outputBits;
        this.Bitrate = 1600 - (this.OutputBits * 2);
        this.State = state[..StateLength];
        this.statePosition = statePosition;
    }

    #region FieldAndProperty

    /// <summary>
    /// Gets the hash size in bits.
    /// </summary>
    public readonly int OutputBits;
    public readonly int Bitrate; // 1600 - (this.OutputBits * 2)
    public readonly Span<ulong> State;

    internal const int StateLength = 25;

    private int statePosition;

    /// <summary>
    /// Gets the byte position within the rate at which the next input is absorbed.
    /// </summary>
    public readonly int StatePosition => this.statePosition;

    private static ReadOnlySpan<ulong> RoundConstants =>
    [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    #endregion

    /// <summary>
    /// Absorbs data into the sponge state.
    /// </summary>
    /// <param name="bytes">The read-only span to absorb.</param>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public void Absorb(ReadOnlySpan<byte> bytes)
    {
        var length = bytes.Length;
        var rate = this.Bitrate / 8;
        var position = this.statePosition; // Kept in a register while absorbing.
        fixed (byte* b = bytes)
        {
            fixed (ulong* stateHead = this.State)
            {
                byte* input = b;
                byte* s = (byte*)stateHead + position;
                while (length > 0)
                {
                    int to_take = Math.Min(length, rate - position);
                    length -= to_take;

                    while ((to_take != 0) & ((position % 8) != 0))
                    {
                        /*this.state[this.statePosition / 8] ^= (ulong)input[0] << (8 * (this.statePosition % 8));
                        s++;
                        input++;*/
                        *s++ ^= *input++;
                        position++;
                        to_take--;
                    }

                    while (to_take >= Vector256<byte>.Count)
                    {
                        (Vector256.Load(s) ^ Vector256.Load(input)).Store(s);
                        s += Vector256<byte>.Count;
                        input += Vector256<byte>.Count;
                        position += Vector256<byte>.Count;
                        to_take -= Vector256<byte>.Count;
                    }

                    while (to_take >= sizeof(ulong))
                    {
                        *(ulong*)s ^= *(ulong*)input;
                        s += 8;
                        input += 8;
                        position += 8;
                        to_take -= 8;
                    }

                    while (to_take != 0)
                    {
                        /*this.state[this.statePosition / 8] ^= (ulong)input[0] << (8 * (this.statePosition % 8));
                        s++;
                        input++;*/
                        *s++ ^= *input++;
                        position++;
                        to_take--;
                    }

                    if (position == rate)
                    {
                        Permute(stateHead);
                        s = (byte*)stateHead;
                        position = 0;
                    }
                }
            }
        }

        this.statePosition = position;
    }

    /// <summary>
    /// Pads and permutes the state, then copies the hash to <paramref name="result"/>. Do not absorb more data afterward.
    /// </summary>
    /// <param name="result">A buffer of at least <see cref="OutputBits"/> / 8 bytes; any trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="result"/> is too small; the state is left unchanged.</exception>
    public void SqueezeTo(Span<byte> result)
    { // state 0..(this.Bitrate / 8) : data, (this.Bitrate / 8)..100
        var resultSize = this.OutputBits / 8;
        if (result.Length < resultSize)
        {
            throw new ArgumentException("The length of the result must be greater than or equal to (OutputBits / 8).");
        }

        this.Squeeze();

        // copy result from this.state.
        MemoryMarshal.AsBytes(this.State)[..resultSize].CopyTo(result);
    }

    internal void Squeeze()
    {
        this.State[this.statePosition / 8] ^= 0x06UL << (8 * (this.statePosition % 8));
        this.State[(this.Bitrate / 64) - 1] ^= 0x80UL << 56;
        fixed (ulong* stateHead = this.State)
        {
            Permute(stateHead);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    // private static ulong Rotl64(ulong val, int shift) => BitOperations.RotateLeft(val, shift);
    private static ulong Rotl64(ulong val, int shift) => shift == 0 ? val : (val << shift) | (val >> (64 - shift)); // same

    /// <summary>
    /// Computes one round from <paramref name="a"/> to <paramref name="t"/>.<br/>
    /// The column parities are accumulated while the lanes are still in registers, so the next round does not reload the state for them.
    /// </summary>
    /// <param name="t">Receives the state after the round.</param>
    /// <param name="a">The state before the round; must not overlap <paramref name="t"/>.</param>
    /// <param name="rc">The round constant.</param>
    /// <param name="c0">The parity of column 0; on return, that of the new state. The same applies to the other columns.</param>
    /// <param name="c1">The parity of column 1.</param>
    /// <param name="c2">The parity of column 2.</param>
    /// <param name="c3">The parity of column 3.</param>
    /// <param name="c4">The parity of column 4.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sha3_round(ulong* t, ulong* a, ulong rc, ref ulong c0, ref ulong c1, ref ulong c2, ref ulong c3, ref ulong c4)
    {
        ulong d0 = Rotl64(c0, 1) ^ c3;
        ulong d1 = Rotl64(c1, 1) ^ c4;
        ulong d2 = Rotl64(c2, 1) ^ c0;
        ulong d3 = Rotl64(c3, 1) ^ c1;
        ulong d4 = Rotl64(c4, 1) ^ c2;

        // One row at a time. The five variables are reused on purpose: with separate ones the JIT spills most of them to the stack.
        ulong b0 = a[0] ^ d1;
        ulong b1 = Rotl64(a[6] ^ d2, 44);
        ulong b2 = Rotl64(a[12] ^ d3, 43);
        ulong b3 = Rotl64(a[18] ^ d4, 21);
        ulong b4 = Rotl64(a[24] ^ d0, 14);
        t[0] = c0 = b0 ^ (~b1 & b2) ^ rc;
        t[1] = c1 = b1 ^ (~b2 & b3);
        t[2] = c2 = b2 ^ (~b3 & b4);
        t[3] = c3 = b3 ^ (~b4 & b0);
        t[4] = c4 = b4 ^ (~b0 & b1);

        b0 = Rotl64(a[3] ^ d4, 28);
        b1 = Rotl64(a[9] ^ d0, 20);
        b2 = Rotl64(a[10] ^ d1, 3);
        b3 = Rotl64(a[16] ^ d2, 45);
        b4 = Rotl64(a[22] ^ d3, 61);
        c0 ^= t[5] = b0 ^ (~b1 & b2);
        c1 ^= t[6] = b1 ^ (~b2 & b3);
        c2 ^= t[7] = b2 ^ (~b3 & b4);
        c3 ^= t[8] = b3 ^ (~b4 & b0);
        c4 ^= t[9] = b4 ^ (~b0 & b1);

        b0 = Rotl64(a[1] ^ d2, 1);
        b1 = Rotl64(a[7] ^ d3, 6);
        b2 = Rotl64(a[13] ^ d4, 25);
        b3 = Rotl64(a[19] ^ d0, 8);
        b4 = Rotl64(a[20] ^ d1, 18);
        c0 ^= t[10] = b0 ^ (~b1 & b2);
        c1 ^= t[11] = b1 ^ (~b2 & b3);
        c2 ^= t[12] = b2 ^ (~b3 & b4);
        c3 ^= t[13] = b3 ^ (~b4 & b0);
        c4 ^= t[14] = b4 ^ (~b0 & b1);

        b0 = Rotl64(a[4] ^ d0, 27);
        b1 = Rotl64(a[5] ^ d1, 36);
        b2 = Rotl64(a[11] ^ d2, 10);
        b3 = Rotl64(a[17] ^ d3, 15);
        b4 = Rotl64(a[23] ^ d4, 56);
        c0 ^= t[15] = b0 ^ (~b1 & b2);
        c1 ^= t[16] = b1 ^ (~b2 & b3);
        c2 ^= t[17] = b2 ^ (~b3 & b4);
        c3 ^= t[18] = b3 ^ (~b4 & b0);
        c4 ^= t[19] = b4 ^ (~b0 & b1);

        b0 = Rotl64(a[2] ^ d3, 62);
        b1 = Rotl64(a[8] ^ d4, 55);
        b2 = Rotl64(a[14] ^ d0, 39);
        b3 = Rotl64(a[15] ^ d1, 41);
        b4 = Rotl64(a[21] ^ d2, 2);
        c0 ^= t[20] = b0 ^ (~b1 & b2);
        c1 ^= t[21] = b1 ^ (~b2 & b3);
        c2 ^= t[22] = b2 ^ (~b3 & b4);
        c3 ^= t[23] = b3 ^ (~b4 & b0);
        c4 ^= t[24] = b4 ^ (~b0 & b1);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void Permute(ulong* a)
    {
        ulong* t = stackalloc ulong[StateLength];
        ulong c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        ulong c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        ulong c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        ulong c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        ulong c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

        var constants = RoundConstants;
        for (var i = 0; i < constants.Length; i += 2)
        {
            Sha3_round(t, a, constants[i], ref c0, ref c1, ref c2, ref c3, ref c4);
            Sha3_round(a, t, constants[i + 1], ref c0, ref c1, ref c2, ref c3, ref c4);
        }

        /*for (var i = 0; i != 24; i += 2)
        {
            this.Sha3_round(t, a, RoundConstants[i + 0]);
            this.Sha3_round(a, t, RoundConstants[i + 1]);
        }*/
    }
}

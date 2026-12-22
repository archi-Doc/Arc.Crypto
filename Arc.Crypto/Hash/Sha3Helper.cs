// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Arc.Collections;

#pragma warning disable SA1124 // Do not use regions

namespace Arc.Crypto;

/// <summary>
/// Thread-safe SHA-3 helpers. Array overloads allocate their result; span and tuple overloads use stack storage.
/// </summary>
public static class Sha3Helper
{
    /// <summary>
    /// Computes the SHA3-256 hash and returns a new 32-byte array.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The computed hash (32 bytes).</returns>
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
    /// Computes the SHA3-256 hash and writes 32 bytes to the output.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <param name="output">A buffer of at least 32 bytes; any trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException">The output buffer is too small.</exception>
    [SkipLocalsInit]
    public static void Get256Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(256, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-256 hash as 4 unsigned 64-bit words in native byte order.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The hash bytes interpreted as unsigned 64-bit words in native byte order.</returns>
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
    /// Computes the SHA3-384 hash and returns a new 48-byte array.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The computed hash (48 bytes).</returns>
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
    /// Computes the SHA3-384 hash and writes 48 bytes to the output.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <param name="output">A buffer of at least 48 bytes; any trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException">The output buffer is too small.</exception>
    [SkipLocalsInit]
    public static void Get384Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(384, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-384 hash as 6 unsigned 64-bit words in native byte order.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The hash bytes interpreted as unsigned 64-bit words in native byte order.</returns>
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
    /// Computes the SHA3-512 hash and returns a new 64-byte array.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The computed hash (64 bytes).</returns>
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
    /// Computes the SHA3-512 hash and writes 64 bytes to the output.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <param name="output">A buffer of at least 64 bytes; any trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException">The output buffer is too small.</exception>
    [SkipLocalsInit]
    public static void Get512Span(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct(512, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <summary>
    /// Computes the SHA3-512 hash as 8 unsigned 64-bit words in native byte order.
    /// </summary>
    /// <param name="input">The input to compute the hash for.</param>
    /// <returns>The hash bytes interpreted as unsigned 64-bit words in native byte order.</returns>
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

    private static readonly ulong[] RoundConstants = new ulong[]
    {
            0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
            0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
            0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    };

    private int statePosition;

    /// <summary>
    /// Gets the byte position within the rate at which the next input is absorbed.
    /// </summary>
    public readonly int StatePosition => this.statePosition;

    #endregion

    /// <summary>
    /// Absorbs data into the sponge state.
    /// </summary>
    /// <param name="bytes">The read-only span to absorb.</param>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public unsafe void Absorb(ReadOnlySpan<byte> bytes)
    {
        var length = bytes.Length;
        fixed (byte* b = bytes)
        {
            fixed (ulong* stateHead = this.State)
            {
                byte* input = b;
                byte* s = (byte*)stateHead + this.statePosition;
                while (length > 0)
                {
                    int to_take = Math.Min(length, (this.Bitrate / 8) - this.statePosition);
                    length -= to_take;

                    while ((to_take != 0) & ((this.statePosition % 8) != 0))
                    {
                        /*this.state[this.statePosition / 8] ^= (ulong)input[0] << (8 * (this.statePosition % 8));
                        s++;
                        input++;*/
                        *s++ ^= *input++;
                        this.statePosition++;
                        to_take--;
                    }

                    while (to_take >= sizeof(ulong))
                    {
                        *(ulong*)s ^= *(ulong*)input;
                        s += 8;
                        input += 8;
                        this.statePosition += 8;
                        to_take -= 8;
                    }

                    while (to_take != 0)
                    {
                        /*this.state[this.statePosition / 8] ^= (ulong)input[0] << (8 * (this.statePosition % 8));
                        s++;
                        input++;*/
                        *s++ ^= *input++;
                        this.statePosition++;
                        to_take--;
                    }

                    if (this.statePosition == (this.Bitrate / 8))
                    {
                        this.Permute(stateHead);
                        s = (byte*)stateHead;
                        this.statePosition = 0;
                    }
                }
            }
        }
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
            this.Permute(stateHead);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    // private static ulong Rotl64(ulong val, int shift) => BitOperations.RotateLeft(val, shift);
    private static ulong Rotl64(ulong val, int shift) => shift == 0 ? val : (val << shift) | (val >> (64 - shift)); // same

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private void Sha3_round(ulong* t, ulong* a, ulong rc)
    {
        ulong c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        ulong c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        ulong c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        ulong c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        ulong c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

        ulong d0 = Rotl64(c0, 1) ^ c3;
        ulong d1 = Rotl64(c1, 1) ^ c4;
        ulong d2 = Rotl64(c2, 1) ^ c0;
        ulong d3 = Rotl64(c3, 1) ^ c1;
        ulong d4 = Rotl64(c4, 1) ^ c2;

        ulong b00 = a[0] ^ d1;
        ulong b01 = Rotl64(a[6] ^ d2, 44);
        ulong b02 = Rotl64(a[12] ^ d3, 43);
        ulong b03 = Rotl64(a[18] ^ d4, 21);
        ulong b04 = Rotl64(a[24] ^ d0, 14);
        t[0] = b00 ^ (~b01 & b02) ^ rc;
        t[1] = b01 ^ (~b02 & b03);
        t[2] = b02 ^ (~b03 & b04);
        t[3] = b03 ^ (~b04 & b00);
        t[4] = b04 ^ (~b00 & b01);

        ulong b05 = Rotl64(a[3] ^ d4, 28);
        ulong b06 = Rotl64(a[9] ^ d0, 20);
        ulong b07 = Rotl64(a[10] ^ d1, 3);
        ulong b08 = Rotl64(a[16] ^ d2, 45);
        ulong b09 = Rotl64(a[22] ^ d3, 61);
        t[5] = b05 ^ (~b06 & b07);
        t[6] = b06 ^ (~b07 & b08);
        t[7] = b07 ^ (~b08 & b09);
        t[8] = b08 ^ (~b09 & b05);
        t[9] = b09 ^ (~b05 & b06);

        ulong b10 = Rotl64(a[1] ^ d2, 1);
        ulong b11 = Rotl64(a[7] ^ d3, 6);
        ulong b12 = Rotl64(a[13] ^ d4, 25);
        ulong b13 = Rotl64(a[19] ^ d0, 8);
        ulong b14 = Rotl64(a[20] ^ d1, 18);
        t[10] = b10 ^ (~b11 & b12);
        t[11] = b11 ^ (~b12 & b13);
        t[12] = b12 ^ (~b13 & b14);
        t[13] = b13 ^ (~b14 & b10);
        t[14] = b14 ^ (~b10 & b11);

        ulong b15 = Rotl64(a[4] ^ d0, 27);
        ulong b16 = Rotl64(a[5] ^ d1, 36);
        ulong b17 = Rotl64(a[11] ^ d2, 10);
        ulong b18 = Rotl64(a[17] ^ d3, 15);
        ulong b19 = Rotl64(a[23] ^ d4, 56);
        t[15] = b15 ^ (~b16 & b17);
        t[16] = b16 ^ (~b17 & b18);
        t[17] = b17 ^ (~b18 & b19);
        t[18] = b18 ^ (~b19 & b15);
        t[19] = b19 ^ (~b15 & b16);

        ulong b20 = Rotl64(a[2] ^ d3, 62);
        ulong b21 = Rotl64(a[8] ^ d4, 55);
        ulong b22 = Rotl64(a[14] ^ d0, 39);
        ulong b23 = Rotl64(a[15] ^ d1, 41);
        ulong b24 = Rotl64(a[21] ^ d2, 2);
        t[20] = b20 ^ (~b21 & b22);
        t[21] = b21 ^ (~b22 & b23);
        t[22] = b22 ^ (~b23 & b24);
        t[23] = b23 ^ (~b24 & b20);
        t[24] = b24 ^ (~b20 & b21);
    }

    [SkipLocalsInit]
    private void Permute(ulong* a)
    {
        Span<ulong> span = stackalloc ulong[25];
        fixed (ulong* t = span)
        {
            this.Sha3_round(t, a, RoundConstants[0]);
            this.Sha3_round(a, t, RoundConstants[1]);
            this.Sha3_round(t, a, RoundConstants[2]);
            this.Sha3_round(a, t, RoundConstants[3]);
            this.Sha3_round(t, a, RoundConstants[4]);
            this.Sha3_round(a, t, RoundConstants[5]);
            this.Sha3_round(t, a, RoundConstants[6]);
            this.Sha3_round(a, t, RoundConstants[7]);
            this.Sha3_round(t, a, RoundConstants[8]);
            this.Sha3_round(a, t, RoundConstants[9]);
            this.Sha3_round(t, a, RoundConstants[10]);
            this.Sha3_round(a, t, RoundConstants[11]);
            this.Sha3_round(t, a, RoundConstants[12]);
            this.Sha3_round(a, t, RoundConstants[13]);
            this.Sha3_round(t, a, RoundConstants[14]);
            this.Sha3_round(a, t, RoundConstants[15]);
            this.Sha3_round(t, a, RoundConstants[16]);
            this.Sha3_round(a, t, RoundConstants[17]);
            this.Sha3_round(t, a, RoundConstants[18]);
            this.Sha3_round(a, t, RoundConstants[19]);
            this.Sha3_round(t, a, RoundConstants[20]);
            this.Sha3_round(a, t, RoundConstants[21]);
            this.Sha3_round(t, a, RoundConstants[22]);
            this.Sha3_round(a, t, RoundConstants[23]);

            /*for (var i = 0; i != 24; i += 2)
            {
                this.Sha3_round(t, a, RoundConstants[i + 0]);
                this.Sha3_round(a, t, RoundConstants[i + 1]);
            }*/
        }
    }
}

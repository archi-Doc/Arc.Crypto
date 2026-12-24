// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// The xoroshiro128** pseudo-random number generator. It has a smaller state (16 bytes) than <see cref="Xoshiro256StarStar"/>, which is the recommended generator.
/// </summary>
/// <remarks>
/// Not cryptographically secure; use <see cref="RandomVault.Default"/> for secrets.<br/>
/// Not thread-safe; use one instance per thread, or wrap it in a <see cref="RandomVault"/>.<br/>
/// The same seed always gives the same sequence. The constructor without a seed uses a random seed.
/// </remarks>
public class Xoroshiro128StarStar : RandomUInt64Base
{
    // xoroshiro128** is based on the algorithm from https://prng.di.unimi.it/xoroshiro128starstar.c:
    //
    // Written in 2018 by David Blackman and Sebastiano Vigna (vigna@acm.org)
    //
    // To the extent possible under law, the author has dedicated all copyright
    // and related and neighboring rights to this software to the public domain
    // worldwide.This software is distributed without any warranty.
    //
    // See<http://creativecommons.org/publicdomain/zero/1.0/>.

    /// <summary>
    /// Low-level: expands a seed into a xoroshiro128** state with SplitMix64. The state is never all zeros.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid.</param>
    /// <param name="state0">Receives the first state word.</param>
    /// <param name="state1">Receives the second state word.</param>
    public static void InitializeState(ulong seed, out ulong state0, out ulong state1)
    {
        do
        {
            state0 = SplitMix64(ref seed);
            state1 = SplitMix64(ref seed);
        }
        while ((state0 | state1) == 0); // at least one value must be non-zero
    }

    /// <summary>
    /// Low-level: advances a xoroshiro128** state held by the caller and returns the generated value. For normal use, create an instance.
    /// </summary>
    /// <param name="state0">The first state word. The two words must not both be zero.</param>
    /// <param name="state1">The second state word.</param>
    /// <returns>A pseudo-random 64-bit unsigned integer.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong NextState(ref ulong state0, ref ulong state1)
    {
        var s0 = state0;
        var s1 = state1;

        var result = BitOperations.RotateLeft(s0 * 5, 7) * 9;

        s1 ^= s0;
        state0 = BitOperations.RotateLeft(s0, 24) ^ s1 ^ (s1 << 16);
        state1 = BitOperations.RotateLeft(s1, 37);

        return result;
    }

    private ulong ss0;
    private ulong ss1;

    /// <summary>
    /// Initializes a new instance of the <see cref="Xoroshiro128StarStar"/> class with a random seed from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public Xoroshiro128StarStar()
    {
        this.Reset();
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Xoroshiro128StarStar"/> class with the specified seed. The same seed always gives the same sequence.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public Xoroshiro128StarStar(ulong seed)
    {
        this.Reset(seed);
    }

    /// <summary>
    /// Restarts the generator with a random seed from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public void Reset()
    {
        Span<byte> span = stackalloc byte[2 * sizeof(ulong)];
        var d = MemoryMarshal.Cast<byte, ulong>(span);
        do
        {
            RandomNumberGenerator.Fill(span);
        }
        while ((d[0] | d[1]) == 0); // at least one value must be non-zero.

        this.ss0 = d[0];
        this.ss1 = d[1];
    }

    /// <summary>
    /// Restarts the generator with the specified seed, as if it had just been created with it.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public void Reset(ulong seed)
    {
        InitializeState(seed, out this.ss0, out this.ss1);
    }

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public override ulong NextUInt64()
    {
        return NextState(ref this.ss0, ref this.ss1);

        /*var s0 = this.ss0;
        var s1 = this.ss1;

        var result = BitOperations.RotateLeft(s0 * 5, 7) * 9;

        s1 ^= s0;
        this.ss0 = BitOperations.RotateLeft(s0, 24) ^ s1 ^ (s1 << 16);
        this.ss1 = BitOperations.RotateLeft(s1, 37);

        return result;*/
    }

    /// <inheritdoc/>
    public override unsafe void NextBytes(Span<byte> destination)
    {
        var s0 = this.ss0;
        var s1 = this.ss1;

        while (destination.Length >= sizeof(ulong))
        {
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(destination), BitOperations.RotateLeft(s0 * 5, 7) * 9);

            s1 ^= s0;
            s0 = BitOperations.RotateLeft(s0, 24) ^ s1 ^ (s1 << 16);
            s1 = BitOperations.RotateLeft(s1, 37);

            destination = destination.Slice(sizeof(ulong));
        }

        if (!destination.IsEmpty)
        {
            var next = BitOperations.RotateLeft(s0 * 5, 7) * 9;
            byte* remainingBytes = (byte*)&next;
            for (var i = 0; i < destination.Length; i++)
            {
                destination[i] = remainingBytes[i];
            }

            s1 ^= s0;
            s0 = BitOperations.RotateLeft(s0, 24) ^ s1 ^ (s1 << 16);
            s1 = BitOperations.RotateLeft(s1, 37);
        }

        this.ss0 = s0;
        this.ss1 = s1;
    }
}

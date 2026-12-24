// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// The xoshiro256** pseudo-random number generator. The recommended generator for simulations, games and tests.
/// </summary>
/// <remarks>
/// Not cryptographically secure; use <see cref="RandomVault.Default"/> for secrets.<br/>
/// Not thread-safe; use one instance per thread, or <see cref="RandomVault.Xoshiro"/>.<br/>
/// The same seed always gives the same sequence. The constructor without a seed uses a random seed.
/// </remarks>
public class Xoshiro256StarStar : RandomUInt64Base
{
    // xoshiro256** is based on the algorithm from http://prng.di.unimi.it/xoshiro256starstar.c:
    //
    //     Written in 2018 by David Blackman and Sebastiano Vigna (vigna@acm.org)
    //
    //     To the extent possible under law, the author has dedicated all copyright
    //     and related and neighboring rights to this software to the public domain
    //     worldwide. This software is distributed without any warranty.
    //
    //     See <http://creativecommons.org/publicdomain/zero/1.0/>.

    /// <summary>
    /// Low-level: expands a seed into a xoshiro256** state with SplitMix64. The state is never all zeros.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid.</param>
    /// <param name="state0">Receives the first state word.</param>
    /// <param name="state1">Receives the second state word.</param>
    /// <param name="state2">Receives the third state word.</param>
    /// <param name="state3">Receives the fourth state word.</param>
    public static void InitializeState(ulong seed, out ulong state0, out ulong state1, out ulong state2, out ulong state3)
    {
        do
        {
            state0 = SplitMix64(ref seed);
            state1 = SplitMix64(ref seed);
            state2 = SplitMix64(ref seed);
            state3 = SplitMix64(ref seed);
        }
        while ((state0 | state1 | state2 | state3) == 0); // at least one value must be non-zero
    }

    /// <summary>
    /// Low-level: advances a xoshiro256** state held by the caller and returns the generated value. For normal use, create an instance.
    /// </summary>
    /// <param name="state0">The first state word. The four words must not all be zero.</param>
    /// <param name="state1">The second state word.</param>
    /// <param name="state2">The third state word.</param>
    /// <param name="state3">The fourth state word.</param>
    /// <returns>A pseudo-random 64-bit unsigned integer.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong NextState(ref ulong state0, ref ulong state1, ref ulong state2, ref ulong state3)
    {
        var s0 = state0;
        var s1 = state1;
        var s2 = state2;
        var s3 = state3;

        var result = BitOperations.RotateLeft(s1 * 5, 7) * 9;

        var t = s1 << 17;
        s2 ^= s0;
        s3 ^= s1;
        s1 ^= s2;
        s0 ^= s3;
        s2 ^= t;
        s3 = BitOperations.RotateLeft(s3, 45);

        state0 = s0;
        state1 = s1;
        state2 = s2;
        state3 = s3;

        return result;
    }

    private ulong ss0;
    private ulong ss1;
    private ulong ss2;
    private ulong ss3;

    /// <summary>
    /// Initializes a new instance of the <see cref="Xoshiro256StarStar"/> class with a random seed from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public unsafe Xoshiro256StarStar()
    {
        this.Reset();
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Xoshiro256StarStar"/> class with the specified seed. The same seed always gives the same sequence.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public Xoshiro256StarStar(ulong seed)
    {
        this.Reset(seed);
    }

    /// <summary>
    /// Restarts the generator with a random seed from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public void Reset()
    {
        Span<byte> span = stackalloc byte[4 * sizeof(ulong)];
        var d = MemoryMarshal.Cast<byte, ulong>(span);
        do
        {
            RandomNumberGenerator.Fill(span);
        }
        while ((d[0] | d[1] | d[2] | d[3]) == 0); // at least one value must be non-zero.

        this.ss0 = d[0];
        this.ss1 = d[1];
        this.ss2 = d[2];
        this.ss3 = d[3];
    }

    /// <summary>
    /// Restarts the generator with the specified seed, as if it had just been created with it.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public void Reset(ulong seed)
    {
        InitializeState(seed, out this.ss0, out this.ss1, out this.ss2, out this.ss3);
    }

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public override ulong NextUInt64()
    {
        return NextState(ref this.ss0, ref this.ss1, ref this.ss2, ref this.ss3);

        /*var s0 = this.ss0;
        var s1 = this.ss1;
        var s2 = this.ss2;
        var s3 = this.ss3;

        var result = BitOperations.RotateLeft(s1 * 5, 7) * 9;

        var t = s1 << 17;
        s2 ^= s0;
        s3 ^= s1;
        s1 ^= s2;
        s0 ^= s3;
        s2 ^= t;
        s3 = BitOperations.RotateLeft(s3, 45);

        this.ss0 = s0;
        this.ss1 = s1;
        this.ss2 = s2;
        this.ss3 = s3;

        return result;*/
    }

    /// <inheritdoc/>
    public override unsafe void NextBytes(Span<byte> destination)
    {
        var s0 = this.ss0;
        var s1 = this.ss1;
        var s2 = this.ss2;
        var s3 = this.ss3;

        while (destination.Length >= sizeof(ulong))
        {
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(destination), BitOperations.RotateLeft(s1 * 5, 7) * 9);

            var t = s1 << 17;
            s2 ^= s0;
            s3 ^= s1;
            s1 ^= s2;
            s0 ^= s3;
            s2 ^= t;
            s3 = BitOperations.RotateLeft(s3, 45);

            destination = destination.Slice(sizeof(ulong));
        }

        if (!destination.IsEmpty)
        {
            var next = BitOperations.RotateLeft(s1 * 5, 7) * 9;
            byte* remainingBytes = (byte*)&next;
            for (var i = 0; i < destination.Length; i++)
            {
                destination[i] = remainingBytes[i];
            }

            var t = s1 << 17;
            s2 ^= s0;
            s3 ^= s1;
            s1 ^= s2;
            s0 ^= s3;
            s2 ^= t;
            s3 = BitOperations.RotateLeft(s3, 45);
        }

        this.ss0 = s0;
        this.ss1 = s1;
        this.ss2 = s2;
        this.ss3 = s3;
    }
}

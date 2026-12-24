// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

#pragma warning disable SA1310 // Field names should not contain underscore

using System;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// The 64-bit Mersenne Twister pseudo-random number generator (MT19937-64). Use it to reproduce sequences of the reference implementation; otherwise, <see cref="Xoshiro256StarStar"/> is smaller and faster to create.
/// </summary>
/// <remarks>
/// Not cryptographically secure; use <see cref="RandomVault.Default"/> for secrets.<br/>
/// Not thread-safe; use one instance per thread, or wrap it in a <see cref="RandomVault"/>.<br/>
/// A single seed is expanded like <c>init_genrand64</c> and a seed array like <c>init_by_array64</c> of the reference implementation. The constructor without a seed uses a random seed.
/// </remarks>
public class MersenneTwister : RandomUInt64Base
{
    /// <summary>
    /// The size of the internal state in bytes (2496).
    /// </summary>
    public const int StateSize = NN * sizeof(ulong);
    private const int NN = 312;
    private const int MM = 156;
    private const ulong MATRIX_A = 0xB5026F5AA96619E9UL;
    private const ulong UM = 0xFFFFFFFF80000000UL;
    private const ulong LM = 0x7FFFFFFFUL;
    private const ulong TemperB = 0x5555555555555555UL;
    private const ulong TemperC = 0x71D67FFFEDA60000UL;
    private const ulong TemperD = 0xFFF7EEE000000000UL;

    /// <summary>
    /// Initializes a new instance of the <see cref="MersenneTwister"/> class with a random seed from <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public unsafe MersenneTwister()
    {
        const int seedLength = 16;
        Span<byte> span = stackalloc byte[seedLength * sizeof(ulong)];
        fixed (byte* b = span)
        {
            ulong* d = (ulong*)b;
            RandomNumberGenerator.Fill(span);
            this.Reset(d, seedLength);
        }
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="MersenneTwister"/> class with the specified seed. It is equivalent to <see cref="MersenneTwister(ulong)"/> with the same value.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public MersenneTwister(uint seed)
    {
        this.Reset(seed);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="MersenneTwister"/> class with the specified seed. The same seed always gives the same sequence.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public MersenneTwister(ulong seed)
    {
        this.Reset(seed);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="MersenneTwister"/> class with the specified array of seed words.
    /// </summary>
    /// <param name="seedArray">A non-empty array of 64-bit words.</param>
    /// <exception cref="ArgumentNullException"><paramref name="seedArray"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="seedArray"/> is empty.</exception>
    public MersenneTwister(ulong[] seedArray)
    {
        this.Reset(seedArray);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="MersenneTwister"/> class with the specified array of seed bytes.
    /// </summary>
    /// <param name="seedArray">A non-empty array whose length is a multiple of 8, read as 64-bit words in native byte order.</param>
    /// <exception cref="ArgumentNullException"><paramref name="seedArray"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The length of <paramref name="seedArray"/> is zero or not a multiple of 8.</exception>
    public MersenneTwister(byte[] seedArray)
    {
        this.Reset(seedArray);
    }

    /// <summary>
    /// Restarts the generator with the specified seed, as if it had just been created with it.
    /// </summary>
    /// <param name="seed">The seed. Any value is valid, including 0.</param>
    public void Reset(ulong seed)
    {
        var mt = this.mt;
        mt[0] = seed;
        for (var i = 1; i < mt.Length; i++)
        {// The previous word stays in a register; reloading it from the array would add a store-to-load delay to every step.
            seed = (6364136223846793005UL * (seed ^ (seed >> 62))) + (ulong)i;
            mt[i] = seed;
        }

        this.mti = NN;
    }

    /// <summary>
    /// Restarts the generator with the specified array of seed bytes.
    /// </summary>
    /// <param name="seedArray">A non-empty array whose length is a multiple of 8, read as 64-bit words in native byte order.</param>
    /// <exception cref="ArgumentNullException"><paramref name="seedArray"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The length of <paramref name="seedArray"/> is zero or not a multiple of 8.</exception>
    public unsafe void Reset(byte[] seedArray)
    {
        ArgumentNullException.ThrowIfNull(seedArray);
        if (seedArray.Length == 0 || (seedArray.Length % sizeof(ulong)) != 0)
        {
            throw new ArgumentException("The seed must contain a non-empty sequence of 64-bit words.", nameof(seedArray));
        }

        var seedLength = seedArray.Length / sizeof(ulong);
        fixed (byte* seed = seedArray)
        {
            this.Reset((ulong*)seed, seedLength);
        }
    }

    /// <summary>
    /// Restarts the generator with the specified array of seed words.
    /// </summary>
    /// <param name="seedArray">A non-empty array of 64-bit words.</param>
    /// <exception cref="ArgumentNullException"><paramref name="seedArray"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="seedArray"/> is empty.</exception>
    public unsafe void Reset(ulong[] seedArray)
    {
        ArgumentNullException.ThrowIfNull(seedArray);
        if (seedArray.Length == 0)
        {
            throw new ArgumentException("At least one seed is required.", nameof(seedArray));
        }

        fixed (ulong* seed = seedArray)
        {
            this.Reset(seed, seedArray.Length);
        }
    }

    /// <inheritdoc/>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public override ulong NextUInt64() => this.NextCore();

    /// <inheritdoc/>
    /// <remarks>Draws words directly from the generator state; an override of <see cref="NextUInt64"/> in a derived class is not used.</remarks>
    public override void NextBytes(Span<byte> destination)
    {
        while (destination.Length >= sizeof(ulong))
        {
            if (this.mti >= NN)
            {
                this.Generate();
            }

            var source = this.mt.AsSpan(this.mti);
            source = source.Slice(0, Math.Min(source.Length, destination.Length / sizeof(ulong)));
            Temper(source, destination);
            this.mti += source.Length;
            destination = destination.Slice(source.Length * sizeof(ulong));
        }

        if (!destination.IsEmpty)
        {
            var u = this.NextCore();
            MemoryMarshal.AsBytes(new Span<ulong>(ref u)).Slice(0, destination.Length).CopyTo(destination);
        }
    }

    /*public uint NextUInt()
    {
        if (this.nextUIntIsAvailable)
        {
            this.nextUIntIsAvailable = false;
            return this.nextUInt;
        }
        else
        {
            var u = this.NextULong();
            this.nextUInt = (uint)(u >> 32);
            this.nextUIntIsAvailable = true;
            return (uint)u;
        }
    }*/

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Temper(ulong x)
    {
        x ^= (x >> 29) & TemperB;
        x ^= (x << 17) & TemperC;
        x ^= (x << 37) & TemperD;
        x ^= x >> 43;
        return x;
    }

    private static void Temper(ReadOnlySpan<ulong> source, Span<byte> destination)
    {// Tempers every source word and writes the results in native byte order.
        ref var s = ref MemoryMarshal.GetReference(source);
        ref var d = ref MemoryMarshal.GetReference(destination.Slice(0, source.Length * sizeof(ulong)));
        nuint i = 0;
        if (Vector.IsHardwareAccelerated)
        {
            var b = new Vector<ulong>(TemperB);
            var c = new Vector<ulong>(TemperC);
            var e = new Vector<ulong>(TemperD);
            for (; i + (nuint)Vector<ulong>.Count <= (nuint)source.Length; i += (nuint)Vector<ulong>.Count)
            {
                var x = Vector.LoadUnsafe(ref s, i);
                x ^= (x >>> 29) & b;
                x ^= (x << 17) & c;
                x ^= (x << 37) & e;
                x ^= x >>> 43;
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref d, i * sizeof(ulong)), x);
            }
        }

        for (; i < (nuint)source.Length; i++)
        {
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref d, i * sizeof(ulong)), Temper(Unsafe.Add(ref s, i)));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Twist(ulong upper, ulong lower, ulong other)
    {
        var x = (upper & UM) | (lower & LM);
        return other ^ (x >> 1) ^ ((0UL - (x & 1)) & MATRIX_A);
    }

    private static void Twist(Span<ulong> state, ReadOnlySpan<ulong> other)
    {// Twists state[i] with state[i + 1] and other[i] for every word of other; state is one word longer.
        ref var s = ref MemoryMarshal.GetReference(state.Slice(0, other.Length + 1));
        ref var o = ref MemoryMarshal.GetReference(other);
        nuint i = 0;
        if (Vector.IsHardwareAccelerated)
        {
            var um = new Vector<ulong>(UM);
            var lm = new Vector<ulong>(LM);
            var a = new Vector<ulong>(MATRIX_A);
            for (; i + (nuint)Vector<ulong>.Count <= (nuint)other.Length; i += (nuint)Vector<ulong>.Count)
            {
                var x = (Vector.LoadUnsafe(ref s, i) & um) | (Vector.LoadUnsafe(ref s, i + 1) & lm);
                x = Vector.LoadUnsafe(ref o, i) ^ (x >>> 1) ^ ((Vector<ulong>.Zero - (x & Vector<ulong>.One)) & a);
                x.StoreUnsafe(ref s, i);
            }
        }

        for (; i < (nuint)other.Length; i++)
        {
            Unsafe.Add(ref s, i) = Twist(Unsafe.Add(ref s, i), Unsafe.Add(ref s, i + 1), Unsafe.Add(ref o, i));
        }
    }

    private unsafe void Reset(ulong* seedArray, int seedLength)
    {
        this.Reset(19650218UL);

        var mt = this.mt;
        var previous = mt[0]; // Always mt[i - 1].
        var i = 1;
        var j = 0;
        var k = (seedLength < NN) ? NN : seedLength;
        for (; k > 0; k--)
        {
            previous = (mt[i] ^ ((previous ^ (previous >> 62)) * 3935559000370003845UL)) + seedArray[j] + (ulong)j;
            mt[i] = previous;
            i++;
            j++;

            if (i >= NN)
            {
                mt[0] = mt[NN - 1];
                i = 1;
            }

            if (j >= seedLength)
            {
                j = 0;
            }
        }

        for (k = NN - 1; k > 0; k--)
        {
            previous = (mt[i] ^ ((previous ^ (previous >> 62)) * 2862933555777941757UL)) - (ulong)i;
            mt[i] = previous;

            i++;
            if (i >= NN)
            {
                mt[0] = mt[NN - 1];
                i = 1;
            }
        }

        mt[0] = 1UL << 63;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ulong NextCore()
    {
        if (this.mti >= NN)
        {
            this.Generate();
        }

        return Temper(this.mt[this.mti++]);
    }

    private void Generate()
    {
        // The words of other are at least MM - 1 positions away from the word being written, so whole vectors can be processed at once.
        var mt = this.mt.AsSpan();
        Twist(mt.Slice(0, NN - MM + 1), mt.Slice(MM));
        Twist(mt.Slice(NN - MM), mt.Slice(0, MM - 1));
        mt[NN - 1] = Twist(mt[NN - 1], mt[0], mt[MM - 1]);
        this.mti = 0;
    }

    private readonly ulong[] mt = new ulong[NN]; // The array for the state vector
    private int mti; // Index of the next state word; NN means the state must be regenerated
}

// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

namespace Arc.Crypto;

/// <summary>
/// The 64-bit Xorshift pseudo-random number generator (shifts 13, 7, 17). It is very simple; <see cref="Xoshiro256StarStar"/> has better statistical quality.
/// </summary>
/// <remarks>
/// Not cryptographically secure; use <see cref="RandomVault.Default"/> for secrets.<br/>
/// Not thread-safe; use one instance per thread, or wrap it in a <see cref="RandomVault"/>.<br/>
/// Unlike the other generators, the constructor without a seed uses a FIXED seed, so every such instance gives the same sequence.
/// </remarks>
public class Xorshift : RandomUInt64Base
{
    /// <summary>
    /// Low-level: advances a 32-bit Xorshift state in place. The new state is the random value. A zero state becomes 2463534242.
    /// </summary>
    /// <param name="x">The state to advance.</param>
    public static void NextState32(ref uint x)
    {
        if (x == 0)
        {
            x = 2463534242;
            return;
        }

        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
    }

    /// <summary>
    /// Low-level: returns the 32-bit Xorshift state that follows <paramref name="x"/>. The new state is the random value. A zero state gives 2463534242.
    /// </summary>
    /// <param name="x">The current state.</param>
    /// <returns>The next state. It is never zero.</returns>
    public static uint NextState32(uint x)
    {
        if (x == 0)
        {
            return 2463534242;
        }

        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        return x;
    }

    /// <summary>
    /// Low-level: advances a 64-bit Xorshift state in place. The new state is the random value. A zero state becomes 88172645463325252.
    /// </summary>
    /// <param name="x">The state to advance.</param>
    public static void NextState64(ref ulong x)
    {
        if (x == 0)
        {
            x = 88172645463325252UL;
            return;
        }

        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }

    /// <summary>
    /// Low-level: returns the 64-bit Xorshift state that follows <paramref name="x"/>. The new state is the random value. A zero state gives 88172645463325252.
    /// </summary>
    /// <param name="x">The current state.</param>
    /// <returns>The next state. It is never zero.</returns>
    public static ulong NextState64(ulong x)
    {
        if (x == 0)
        {
            return 88172645463325252UL;
        }

        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return x;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Xorshift"/> class with the FIXED seed 88172645463325252. Every instance created this way gives the same sequence; pass a seed to get a different one.
    /// </summary>
    public Xorshift()
        : this(0)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="Xorshift"/> class with the specified seed. The same seed always gives the same sequence.
    /// </summary>
    /// <param name="seed">The initial state. 0 is replaced with 88172645463325252.</param>
    public Xorshift(ulong seed)
    {
        if (seed == 0)
        {
            this.seed = 88172645463325252UL;
        }
        else
        {
            this.seed = seed;
        }
    }

    /// <summary>
    /// Returns a random integer in [1, 2^64-1]. Zero never occurs because the state is never zero.
    /// </summary>
    /// <returns>A non-zero 64-bit unsigned integer.</returns>
    public override ulong NextUInt64()
    {
        var x = this.seed;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        this.seed = x;
        return x;
    }

    private ulong seed;
}

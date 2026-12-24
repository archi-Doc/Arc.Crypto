// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace Arc.Crypto;

/// <summary>
/// Base class of the random number generators <see cref="Xoshiro256StarStar"/>, <see cref="Xoroshiro128StarStar"/>, <see cref="Xorshift"/> and <see cref="MersenneTwister"/>, and of <see cref="RandomVault"/>.<br/>
/// It provides integers, floating-point numbers and bytes on top of <see cref="NextUInt64"/>, the only method a derived class must implement.
/// </summary>
/// <remarks>
/// The generators are not cryptographically secure and not thread-safe. <see cref="RandomVault"/> is thread-safe, and secure except for <see cref="RandomVault.Xoshiro"/>.<br/>
/// Upper bounds are exclusive, and bounded integers have no modulo bias.
/// </remarks>
/// <example>
/// <code>
/// var random = new Xoshiro256StarStar();
/// int dice = random.NextInt32(1, 7); // 1 to 6.
/// double fraction = random.NextDouble(); // [0, 1)
///
/// // Thread-safe and cryptographically secure.
/// int code = RandomVault.Default.NextInt32(1_000_000); // 0 to 999999.
/// </code>
/// </example>
public abstract class RandomUInt64Base
{
    /// <summary>
    /// Returns the base-2 logarithm of <paramref name="value"/>, rounded up. Zero and one give 0.
    /// </summary>
    /// <param name="value">The value to measure.</param>
    /// <returns>The number of bits needed to represent every integer below <paramref name="value"/>, from 0 to 64.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Log2Ceiling(ulong value)
    {
        return value <= 1 ? 0 : 64 - BitOperations.LeadingZeroCount(value - 1);
    }

    /// <summary>
    /// Advances a SplitMix64 state and returns the generated value. It is typically used to expand one seed into the state of another generator.
    /// </summary>
    /// <param name="state">The state to advance. Any value is valid.</param>
    /// <returns>A pseudo-random 64-bit unsigned integer.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong SplitMix64(ref ulong state)
    {
        var result = state += 0x9E3779B97f4A7C15;
        result = (result ^ (result >> 30)) * 0xBF58476D1CE4E5B9;
        result = (result ^ (result >> 27)) * 0x94D049BB133111EB;
        return result ^ (result >> 31);
    }

    /// <summary>
    /// Returns a random integer in [0, 2^64-1].
    /// </summary>
    /// <returns>A 64-bit unsigned integer; every value is possible.</returns>
    public abstract ulong NextUInt64();

    /// <summary>
    /// Returns a non-negative random integer in [0, <see cref="long.MaxValue"/>].
    /// </summary>
    /// <returns>A non-negative 64-bit signed integer, including <see cref="long.MaxValue"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public long NextInt63() => (long)(this.NextUInt64() >> 1);

    /// <summary>
    /// Returns a random integer in [0, 2^32-1].
    /// </summary>
    /// <returns>A 32-bit unsigned integer; every value is possible.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint NextUInt32() => (uint)(this.NextUInt64() >> 32);

    /// <summary>
    /// Returns a random integer in [<see cref="int.MinValue"/>, <see cref="int.MaxValue"/>]. It can be negative, unlike <see cref="System.Random.Next()"/>; for non-negative values, use <see cref="NextInt31"/>.
    /// </summary>
    /// <returns>A 32-bit signed integer; every value is possible.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int NextInt32() => unchecked((int)(this.NextUInt64() >> 32));

    /// <summary>
    /// Returns a non-negative random integer in [0, <see cref="int.MaxValue"/>].
    /// </summary>
    /// <returns>A non-negative 32-bit signed integer, including <see cref="int.MaxValue"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int NextInt31() => (int)(this.NextUInt64() >> 33);

    /// <summary>
    /// Returns a random integer in [0, <paramref name="maxValue"/>).
    /// </summary>
    /// <param name="maxValue">The exclusive upper bound. It must not be negative.</param>
    /// <returns>A value from 0 to <paramref name="maxValue"/> - 1, or 0 if <paramref name="maxValue"/> is 0.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxValue"/> is negative.</exception>
    public int NextInt32(int maxValue)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxValue);
        if (maxValue > 1)
        {
            int bits = Log2Ceiling((uint)maxValue);
            while (true)
            {
                ulong result = this.NextUInt64() >> ((sizeof(ulong) * 8) - bits);
                if (result < (uint)maxValue)
                {
                    return (int)result;
                }
            }
        }

        return 0;
    }

    /// <summary>
    /// Returns a random integer in [<paramref name="minValue"/>, <paramref name="maxValue"/>).
    /// </summary>
    /// <param name="minValue">The inclusive lower bound. It may be negative.</param>
    /// <param name="maxValue">The exclusive upper bound. It must not be less than <paramref name="minValue"/>.</param>
    /// <returns>A value from <paramref name="minValue"/> to <paramref name="maxValue"/> - 1, or <paramref name="minValue"/> if the bounds are equal.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxValue"/> is less than <paramref name="minValue"/>.</exception>
    public int NextInt32(int minValue, int maxValue)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxValue, minValue);
        ulong exclusiveRange = (ulong)((long)maxValue - minValue);

        if (exclusiveRange > 1)
        {
            int bits = Log2Ceiling(exclusiveRange);
            while (true)
            {
                ulong result = this.NextUInt64() >> ((sizeof(ulong) * 8) - bits);
                if (result < exclusiveRange)
                {
                    return (int)result + minValue;
                }
            }
        }

        return minValue;
    }

    /// <summary>
    /// Returns a random integer in [<see cref="long.MinValue"/>, <see cref="long.MaxValue"/>]. It can be negative; for non-negative values, use <see cref="NextInt63"/>.
    /// </summary>
    /// <returns>A 64-bit signed integer; every value is possible.</returns>
    public long NextInt64()
        => (long)this.NextUInt64();

    /// <summary>
    /// Returns a random integer in [0, <paramref name="maxValue"/>).
    /// </summary>
    /// <param name="maxValue">The exclusive upper bound. It must not be negative.</param>
    /// <returns>A value from 0 to <paramref name="maxValue"/> - 1, or 0 if <paramref name="maxValue"/> is 0.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxValue"/> is negative.</exception>
    public long NextInt64(long maxValue)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxValue);
        if (maxValue > 1)
        {
            int bits = Log2Ceiling((ulong)maxValue);
            while (true)
            {
                ulong result = this.NextUInt64() >> ((sizeof(ulong) * 8) - bits);
                if (result < (ulong)maxValue)
                {
                    return (long)result;
                }
            }
        }

        return 0;
    }

    /// <summary>
    /// Returns a random integer in [<paramref name="minValue"/>, <paramref name="maxValue"/>).
    /// </summary>
    /// <param name="minValue">The inclusive lower bound. It may be negative.</param>
    /// <param name="maxValue">The exclusive upper bound. It must not be less than <paramref name="minValue"/>.</param>
    /// <returns>A value from <paramref name="minValue"/> to <paramref name="maxValue"/> - 1, or <paramref name="minValue"/> if the bounds are equal.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxValue"/> is less than <paramref name="minValue"/>.</exception>
    public long NextInt64(long minValue, long maxValue)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxValue, minValue);
        var exclusiveRange = unchecked((ulong)(maxValue - minValue));

        if (exclusiveRange > 1)
        {
            var bits = Log2Ceiling(exclusiveRange);
            while (true)
            {
                var result = this.NextUInt64() >> ((sizeof(ulong) * 8) - bits);
                if (result < exclusiveRange)
                {
                    return unchecked((long)result + minValue);
                }
            }
        }

        return minValue;
    }

    /// <summary>
    /// Returns a random floating-point number in [0, 1).
    /// </summary>
    /// <returns>A double-precision number that is at least 0.0 and less than 1.0.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public double NextDouble() => (this.NextUInt64() >> 11) * (1.0 / 9007199254740992.0);

    /// <summary>
    /// Returns a random floating-point number in [0, 1].
    /// </summary>
    /// <returns>A double-precision number that is at least 0.0 and at most 1.0.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public double NextDoubleInclusive() => (this.NextUInt64() >> 11) * (1.0 / 9007199254740991.0);

    /// <summary>
    /// Returns a random floating-point number in (0, 1). Use it when zero is not allowed, such as before taking a logarithm.
    /// </summary>
    /// <returns>A double-precision number that is greater than 0.0 and less than 1.0.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public double NextDoubleExclusive() => ((this.NextUInt64() >> 12) + 0.5) * (1.0 / 4503599627370496.0);

    /// <summary>
    /// Returns a random floating-point number in [0, 1).
    /// </summary>
    /// <returns>A single-precision number that is at least 0.0 and less than 1.0.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public float NextSingle() => (this.NextUInt64() >> 40) * (1.0f / 16777216.0f);

    /// <summary>
    /// Fills the span with random bytes.
    /// </summary>
    /// <remarks>
    /// The default implementation writes successive <see cref="NextUInt64"/> values in native byte order. If the length is not a multiple of 8, the last bytes use up a whole value.
    /// </remarks>
    /// <param name="destination">The span to fill. It may be empty.</param>
    public unsafe virtual void NextBytes(Span<byte> destination)
    {
        var remaining = destination.Length;
        fixed (byte* pb = destination)
        {
            byte* dest = pb;
            while (remaining >= sizeof(ulong))
            {
                *(ulong*)dest = this.NextUInt64();
                dest += sizeof(ulong);
                remaining -= sizeof(ulong);
            }

            if (remaining == 0)
            {
                return;
            }

            // 0 < remaining < 8: copy the first bytes of the value in native byte order, like the full words above.
            var u = this.NextUInt64();
            Unsafe.CopyBlockUnaligned(dest, &u, (uint)remaining);
        }
    }
}

// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Arc.Crypto.EC;

#pragma warning disable SA1202 // Elements should be ordered by access (fast paths are kept next to their portable fallbacks)
#pragma warning disable SA1203
#pragma warning disable SA1405 // Debug.Assert should provide message text

/// <summary>
/// The secp256k1 elliptic curve, used by Bitcoin and other systems. Use the shared <see cref="Instance"/>; see <see cref="ECCurveBase"/> for the operations and data formats.
/// </summary>
public class Secp256k1Curve : ECCurveBase
{
    /// <summary>
    /// The number of 32-bit words in a field element (8).
    /// </summary>
    public const int P256UIntLength = 8;

    /// <summary>
    /// The field prime, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexQ = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";

    /// <summary>
    /// The curve coefficient <c>a</c>, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexA = "0000000000000000000000000000000000000000000000000000000000000000";

    /// <summary>
    /// The curve coefficient <c>b</c>, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexB = "0000000000000000000000000000000000000000000000000000000000000007";

    /// <summary>
    /// The order of the base point, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexOrder = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";

    /// <summary>
    /// The shared, thread-safe instance.
    /// </summary>
    public static readonly Secp256k1Curve Instance = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="Secp256k1Curve"/> class. Prefer the shared <see cref="Instance"/>.
    /// </summary>
    public Secp256k1Curve()
        : base(P256UIntLength, HexQ, HexA, HexB, HexOrder)
    {
    }

    private static readonly uint[] P = new uint[]
    {
        0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    };

    private const uint P7 = 0xFFFFFFFF;
    private const uint PInv33 = 0x3D1;

    /// <inheritdoc/>
    public override string CurveName => "secp256k1";

    /// <inheritdoc/>
    public override int ElementIsZero(ReadOnlySpan<uint> x)
    {
        uint d = 0;
        for (int i = 0; i < 8; ++i)
        {
            d |= x[i];
        }

        d = (d >> 1) | (d & 1);
        return ((int)d - 1) >> 31;
    }

    /// <inheritdoc/>
    public override void ElementSquare(ReadOnlySpan<uint> x, Span<uint> z)
        => ElementSquareN(x, 1, z);

    /// <inheritdoc/>
    public override void ElementAdd(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
    {
        uint c = Nat256.Add(x, y, z);
        if (c != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            Nat.Add33To(8, PInv33, z);
        }
    }

    /// <inheritdoc/>
    public override void ElementMultiply(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
    {
        scoped Span<uint> tmp = stackalloc uint[P256UIntLength * 2];
        Nat256.Mul(x, y, tmp);
        Reduce(tmp, z);
    }

    /// <inheritdoc/>
    public override bool ElementSqrt(ReadOnlySpan<uint> x, Span<uint> z)
    {
        if (Nat256.IsZero(x) || Nat256.IsOne(x))
        {
            x.CopyTo(z);
            return true;
        }

        scoped Span<uint> x2 = stackalloc uint[P256UIntLength];
        scoped Span<uint> x3 = stackalloc uint[P256UIntLength];
        scoped Span<uint> x6 = stackalloc uint[P256UIntLength];

        this.ElementSquare(x, x2);
        this.ElementMultiply(x2, x, x2);
        this.ElementSquare(x2, x3);
        this.ElementMultiply(x3, x, x3);
        ElementSquareN(x3, 3, x6);
        this.ElementMultiply(x6, x3, x6);
        var x9 = x6;
        ElementSquareN(x6, 3, x9);
        this.ElementMultiply(x9, x3, x9);
        var x11 = x9;
        ElementSquareN(x9, 2, x11);
        this.ElementMultiply(x11, x2, x11);
        scoped Span<uint> x22 = stackalloc uint[P256UIntLength];
        ElementSquareN(x11, 11, x22);
        this.ElementMultiply(x22, x11, x22);
        var x44 = x11;
        ElementSquareN(x22, 22, x44);
        this.ElementMultiply(x44, x22, x44);
        scoped Span<uint> x88 = stackalloc uint[P256UIntLength];
        ElementSquareN(x44, 44, x88);
        this.ElementMultiply(x88, x44, x88);
        scoped Span<uint> x176 = stackalloc uint[P256UIntLength];
        ElementSquareN(x88, 88, x176);
        this.ElementMultiply(x176, x88, x176);
        var x220 = x88;
        ElementSquareN(x176, 44, x220);
        this.ElementMultiply(x220, x44, x220);
        var x223 = x44;
        ElementSquareN(x220, 3, x223);
        this.ElementMultiply(x223, x3, x223);

        var t1 = x223;
        ElementSquareN(t1, 23, t1);
        this.ElementMultiply(t1, x22, t1);
        ElementSquareN(t1, 6, t1);
        this.ElementMultiply(t1, x2, t1);
        ElementSquareN(t1, 2, t1);

        var t2 = x2;
        this.ElementSquare(t1, t2);

        if (x.SequenceEqual(t2))
        {
            t1.CopyTo(z);
            return true;
        }
        else
        {
            return false;
        }
    }

    /// <inheritdoc/>
    public override void ElementNegate(ReadOnlySpan<uint> x, Span<uint> z)
    {
        if (this.ElementIsZero(x) != 0)
        {
            Nat256.Sub(P, P, z);
        }
        else
        {
            Nat256.Sub(P, x, z);
        }
    }

    /// <summary>
    /// Computes <c>z = x^(2^n) mod p</c> by <paramref name="n"/> successive squarings.
    /// </summary>
    /// <remarks>
    /// The value stays in five registers of radix 2^52 across all rounds; memory is touched only on entry and exit.<br/>
    /// The factors are shifted so that every partial product is <c>a * b * 2^12</c>, which splits at bit 52 of <c>a * b</c>:
    /// the high word is <c>a * b / 2^52</c> and the low word shifted right by 12 is <c>a * b mod 2^52</c>.
    /// The 64-bit columns collecting these halves have room for every sum, so there are no 128-bit sums and
    /// a single parallel carry per round is enough.
    /// </remarks>
    /// <param name="x">The field element, eight 32-bit words, least significant first.</param>
    /// <param name="n">The number of squarings; must be positive.</param>
    /// <param name="z">Receives the result. It may be the same span as <paramref name="x"/>.</param>
    internal static void ElementSquareN(ReadOnlySpan<uint> x, int n, Span<uint> z)
    {
        Debug.Assert(n > 0);

        if (!BitConverter.IsLittleEndian)
        {
            ElementSquareNSoft(x, n, z);
            return;
        }

        const ulong M52 = (1UL << 52) - 1;
        const ulong M48 = (1UL << 48) - 1;
        const ulong Fold = C << 8; // 2^260 mod p = C << 4, shifted by another 4 bits. The columns it multiplies are shifted by 8.

        ReadOnlySpan<ulong> xd = MemoryMarshal.Cast<uint, ulong>(x);
        ulong x3 = xd[3], x2 = xd[2], x1 = xd[1], x0 = xd[0];
        ulong f0 = x0 & M52;
        ulong f1 = ((x0 >> 52) | (x1 << 12)) & M52;
        ulong f2 = ((x1 >> 40) | (x2 << 24)) & M52;
        ulong f3 = ((x2 >> 28) | (x3 << 36)) & M52;
        ulong f4 = x3 >> 16;
        ulong hi, lo;

        do
        {
            f0 <<= 6;
            f1 <<= 6;
            f2 <<= 6;
            f3 <<= 6;
            f4 <<= 6;

            // ---- columns 4 to 9 of the square, all below 2^55 ----
            ulong t = f0 << 1;
            hi = Math.BigMul(t, f4, out lo);
            ulong c4 = lo >> 12;
            ulong c5 = hi;
            t = f1 << 1;
            hi = Math.BigMul(t, f3, out lo);
            c4 += lo >> 12;
            c5 += hi;
            hi = Math.BigMul(f2, f2, out lo);
            c4 += lo >> 12;
            c5 += hi;
            hi = Math.BigMul(t, f4, out lo);
            c5 += lo >> 12;
            ulong c6 = hi;
            t = f2 << 1;
            hi = Math.BigMul(t, f3, out lo);
            c5 += lo >> 12;
            c6 += hi;
            hi = Math.BigMul(t, f4, out lo);
            c6 += lo >> 12;
            ulong c7 = hi;
            hi = Math.BigMul(f3, f3, out lo);
            c6 += lo >> 12;
            c7 += hi;
            t = f3 << 1;
            hi = Math.BigMul(t, f4, out lo);
            c7 += lo >> 12;
            ulong c8 = hi;
            hi = Math.BigMul(f4, f4, out lo);
            c8 += lo >> 12;
            ulong c9 = hi;

            // ---- fold columns 5 to 9 (multiples of 2^260) into columns 0 to 5; f4 serves as column 5 ----
            c9 <<= 8;
            hi = Math.BigMul(Fold, c9, out lo);
            c4 += lo >> 12;
            f4 = hi;
            c8 <<= 8;
            hi = Math.BigMul(Fold, c8, out lo);
            c4 += hi;
            ulong c3 = lo >> 12;
            c7 <<= 8;
            hi = Math.BigMul(Fold, c7, out lo);
            c3 += hi;
            ulong c2 = lo >> 12;
            c6 <<= 8;
            hi = Math.BigMul(Fold, c6, out lo);
            c2 += hi;
            ulong c1 = lo >> 12;
            c5 <<= 8;
            hi = Math.BigMul(Fold, c5, out lo);
            c1 += hi;
            ulong c0 = lo >> 12;

            // ---- columns 0 to 3 of the square ----
            hi = Math.BigMul(f0, f0, out lo);
            c0 += lo >> 12;
            c1 += hi;
            t = f0 << 1;
            hi = Math.BigMul(t, f1, out lo);
            c1 += lo >> 12;
            c2 += hi;
            hi = Math.BigMul(t, f2, out lo);
            c2 += lo >> 12;
            c3 += hi;
            hi = Math.BigMul(t, f3, out lo);
            c3 += lo >> 12;
            c4 += hi;
            hi = Math.BigMul(f1, f1, out lo);
            c2 += lo >> 12;
            c3 += hi;
            t = f1 << 1;
            hi = Math.BigMul(t, f2, out lo);
            c3 += lo >> 12;
            c4 += hi;

            // ---- fold the bits above 2^256: t < 2^33, and t * C = t * 0x3D1 + t * 2^32 ----
            t = (f4 << 4) + (c4 >> 48);
            c0 += (t * PInv33) + ((t & 0xFFFFF) << 32);
            c1 += t >> 20;

            f0 = c0 & M52;
            f1 = (c1 & M52) + (c0 >> 52);
            f2 = (c2 & M52) + (c1 >> 52);
            f3 = (c3 & M52) + (c2 >> 52);
            f4 = (c4 & M48) + (c3 >> 52);
        }
        while (--n > 0);

        // Finish the carries. The value is now below 2^256 + 2^212, so subtracting p once is enough.
        f2 += f1 >> 52;
        f1 &= M52;
        f3 += f2 >> 52;
        f2 &= M52;
        f4 += f3 >> 52;
        f3 &= M52;

        Span<ulong> zd = MemoryMarshal.Cast<uint, ulong>(z);
        zd[3] = (f3 >> 36) | (f4 << 16);
        zd[2] = (f2 >> 24) | (f3 << 28);
        zd[1] = (f1 >> 12) | (f2 << 40);
        zd[0] = f0 | (f1 << 52);
        if ((f4 >> 48) != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            Nat.Add33To(8, PInv33, z);
        }
    }

    /// <summary>
    /// Portable word-based repeated squaring, used on big-endian platforms.
    /// </summary>
    /// <param name="x">The field element, eight 32-bit words, least significant first.</param>
    /// <param name="n">The number of squarings; must be positive.</param>
    /// <param name="z">Receives the result. It may be the same span as <paramref name="x"/>.</param>
    internal static void ElementSquareNSoft(ReadOnlySpan<uint> x, int n, Span<uint> z)
    {
        scoped Span<uint> tmp = stackalloc uint[P256UIntLength * 2];
        Nat256.Square(x, tmp);
        Reduce(tmp, z);

        while (--n > 0)
        {
            Nat256.Square(z, tmp);
            Reduce(tmp, z);
        }
    }

    /// <summary>
    /// Reduces a 512-bit value modulo <c>p</c>, using <see cref="Reduce64"/> on little-endian platforms and <see cref="ReduceSoft"/> otherwise.
    /// </summary>
    /// <param name="xx">The 512-bit input as sixteen 32-bit words, least significant first.</param>
    /// <param name="z">Receives the reduced value as eight 32-bit words.</param>
    internal static void Reduce(ReadOnlySpan<uint> xx, Span<uint> z)
    {
        if (BitConverter.IsLittleEndian)
        {
            Reduce64(xx, z);
        }
        else
        {
            ReduceSoft(xx, z);
        }
    }

    /// <summary>
    /// Reduction on 64-bit limbs. With <c>p = 2^256 - c</c> (<c>c = 0x1000003D1</c>),
    /// a 512-bit value <c>hi * 2^256 + lo</c> is congruent to <c>hi * c + lo</c>.
    /// The first fold leaves a value below 2^290 (top limb below 2^34); a second fold of that limb
    /// and at most one conditional subtraction of <c>p</c> (implemented as adding <c>c</c>)
    /// bring it into <c>[0, p)</c>. Little-endian only.
    /// </summary>
    private static void Reduce64(ReadOnlySpan<uint> xx, Span<uint> z)
    {
        ReadOnlySpan<ulong> xd = MemoryMarshal.Cast<uint, ulong>(xx);
        Span<ulong> zd = MemoryMarshal.Cast<uint, ulong>(z);

        ulong q7 = xd[7], q6 = xd[6], q5 = xd[5], q4 = xd[4];
        ulong q3 = xd[3], q2 = xd[2], q1 = xd[1], q0 = xd[0];

        // First fold: z = lo + hi * c. No overflow: product + limb + carry stays far below 2^128.
        UInt128 t = ((UInt128)q4 * C) + q0;
        ulong z0 = (ulong)t;
        t >>= 64;
        t += ((UInt128)q5 * C) + q1;
        ulong z1 = (ulong)t;
        t >>= 64;
        t += ((UInt128)q6 * C) + q2;
        ulong z2 = (ulong)t;
        t >>= 64;
        t += ((UInt128)q7 * C) + q3;
        ulong z3 = (ulong)t;
        ulong z4 = (ulong)(t >> 64); // < 2^34

        // Second fold: absorb the small top limb.
        t = ((UInt128)z4 * C) + z0;
        z0 = (ulong)t;
        t = (t >> 64) + z1;
        z1 = (ulong)t;
        t = (t >> 64) + z2;
        z2 = (ulong)t;
        t = (t >> 64) + z3;
        z3 = (ulong)t;

        zd[3] = z3;
        zd[2] = z2;
        zd[1] = z1;
        zd[0] = z0;

        // At most one subtraction of p is needed. When the fold carried out of 2^256 the wrapped
        // value is tiny, so the two conditions are mutually exclusive and a single correction suffices.
        // Random inputs get here with negligible probability (far below 2^-128).
        if ((t >> 64) != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            Nat.Add33To(8, PInv33, z);
        }
    }

    private const ulong C = 0x1000003D1UL; // 2^256 - p

    /// <summary>
    /// Portable 32-bit word reduction, used on big-endian platforms.
    /// </summary>
    /// <param name="xx">The 512-bit input as sixteen 32-bit words, least significant first.</param>
    /// <param name="z">Receives the reduced value as eight 32-bit words.</param>
    internal static void ReduceSoft(ReadOnlySpan<uint> xx, Span<uint> z)
    {
        ulong cc = Nat256.Mul33Add(PInv33, xx, 8, xx, 0, z, 0);
        uint c = Nat256.Mul33DWordAdd(PInv33, cc, z, 0);

        Debug.Assert(c == 0 || c == 1);

        if (c != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            Nat.Add33To(8, PInv33, z);
        }
    }
}

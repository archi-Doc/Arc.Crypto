// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Arc.Crypto.EC;

#pragma warning disable SA1202 // Elements should be ordered by access (fast paths are kept next to their portable fallbacks)
#pragma warning disable SA1203
#pragma warning disable SA1405 // Debug.Assert should provide message text

/// <summary>
/// The secp256r1 elliptic curve, also known as NIST P-256 and prime256v1. Use the shared <see cref="Instance"/>; see <see cref="ECCurveBase"/> for the operations and data formats.
/// </summary>
public class Secp256r1Curve : ECCurveBase
{
    /// <summary>
    /// The number of 32-bit words in a field element (8).
    /// </summary>
    public const int P256UIntLength = 8;

    /// <summary>
    /// The field prime, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexQ = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";

    /// <summary>
    /// The curve coefficient <c>a</c>, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexA = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC";

    /// <summary>
    /// The curve coefficient <c>b</c>, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexB = "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B";

    /// <summary>
    /// The order of the base point, as a big-endian hexadecimal string.
    /// </summary>
    public const string HexOrder = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";

    /// <summary>
    /// The shared, thread-safe instance.
    /// </summary>
    public static readonly Secp256r1Curve Instance = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="Secp256r1Curve"/> class. Prefer the shared <see cref="Instance"/>.
    /// </summary>
    public Secp256r1Curve()
        : base(P256UIntLength, HexQ, HexA, HexB, HexOrder)
    {
    }

    private static readonly uint[] P = new uint[]
    {
        0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF,
    };

    private const uint P7 = 0xFFFFFFFF;

    /// <inheritdoc/>
    public override string CurveName => "secp256r1";

    /// <inheritdoc/>
    public override int ElementIsZero(ReadOnlySpan<uint> x)
    {
        uint d = 0;
        for (var i = 0; i < 8; ++i)
        {
            d |= x[i];
        }

        d = (d >> 1) | (d & 1);
        return ((int)d - 1) >> 31;
    }

    /// <inheritdoc/>
    public override void ElementSquare(ReadOnlySpan<uint> x, Span<uint> z)
    {
        scoped Span<uint> tmp = stackalloc uint[P256UIntLength * 2];
        Nat256.Square(x, tmp);
        Reduce(tmp, z);
    }

    /// <inheritdoc/>
    public override void ElementAdd(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
    {
        uint c = Nat256.Add(x, y, z);
        if (c != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            AddPInvTo(z);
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

        scoped Span<uint> t1 = stackalloc uint[P256UIntLength];
        scoped Span<uint> t2 = stackalloc uint[P256UIntLength];

        this.ElementSquare(x, t1);
        this.ElementMultiply(t1, x, t1);

        ElementSquareN(t1, 2, t2);
        this.ElementMultiply(t2, t1, t2);

        ElementSquareN(t2, 4, t1);
        this.ElementMultiply(t1, t2, t1);

        ElementSquareN(t1, 8, t2);
        this.ElementMultiply(t2, t1, t2);

        ElementSquareN(t2, 16, t1);
        this.ElementMultiply(t1, t2, t1);

        ElementSquareN(t1, 32, t1);
        this.ElementMultiply(t1, x, t1);

        ElementSquareN(t1, 96, t1);
        this.ElementMultiply(t1, x, t1);

        ElementSquareN(t1, 94, t1);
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
    /// Gets <c>2^260 mod p</c>, which brings a field element into the Montgomery form of <see cref="ElementSquareN"/>.
    /// </summary>
    private static ReadOnlySpan<uint> MontgomeryOne => [0x00000010, 0x00000000, 0x00000000, 0xFFFFFFF0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFEF, 0x0000000F];

    /// <summary>
    /// Computes <c>z = x^(2^n) mod p</c> by <paramref name="n"/> successive squarings.
    /// </summary>
    /// <remarks>
    /// The value stays in five registers of radix 2^52 across all rounds, in Montgomery form with <c>R = 2^260</c>.<br/>
    /// The factors are shifted so that every partial product is <c>a * b * 2^12</c>, which splits at bit 52 of <c>a * b</c>:
    /// the high word is <c>a * b / 2^52</c> and the low word shifted right by 12 is <c>a * b mod 2^52</c>.
    /// The 64-bit columns collecting these halves have room for every sum, so there are no 128-bit sums.<br/>
    /// As <c>p = -1 mod 2^52</c>, the Montgomery quotient of a column is its low 52 bits <c>q</c>, and the limbs of <c>p</c> are
    /// <c>{ 2^52 - 1, 2^44 - 1, 0, 2^36, P4 }</c>: adding <c>q * p</c> clears the column and adds <c>q * 2^44</c> one column,
    /// <c>q * 2^36</c> three columns and <c>q * P4</c> four columns further up.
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
        const ulong P4 = 0xFFFFFFFF0000UL;

        scoped Span<uint> tmp = stackalloc uint[P256UIntLength * 2];
        Nat256.Mul(x, MontgomeryOne, tmp);
        Reduce(tmp, z);

        Span<ulong> zd = MemoryMarshal.Cast<uint, ulong>(z);
        ulong z3 = zd[3], z2 = zd[2], z1 = zd[1], z0 = zd[0];
        ulong f0 = z0 & M52;
        ulong f1 = ((z0 >> 52) | (z1 << 12)) & M52;
        ulong f2 = ((z1 >> 40) | (z2 << 24)) & M52;
        ulong f3 = ((z2 >> 28) | (z3 << 36)) & M52;
        ulong f4 = z3 >> 16;
        ulong hi, lo;

        do
        {
            f0 <<= 6;
            f1 <<= 6;
            f2 <<= 6;
            f3 <<= 6;
            f4 <<= 6;

            // ---- column 0 and its reduction ----
            hi = Math.BigMul(f0, f0, out lo);
            ulong q = lo >> 12;
            ulong c1 = hi;
            ulong t = f0 << 1;
            hi = Math.BigMul(t, f1, out lo);
            c1 += lo >> 12;
            ulong c2 = hi;
            c1 += (q << 44) & M52;
            c2 += q >> 8;
            ulong c3 = (q << 36) & M52;
            ulong c4 = q >> 16;
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            c4 += lo >> 12;
            ulong c5 = hi;

            // ---- column 1 ----
            hi = Math.BigMul(t, f2, out lo);
            c2 += lo >> 12;
            c3 += hi;
            hi = Math.BigMul(f1, f1, out lo);
            c2 += lo >> 12;
            c3 += hi;
            q = c1 & M52;
            c2 += (c1 >> 52) + ((q << 44) & M52);
            c3 += q >> 8;
            c4 += (q << 36) & M52;
            c5 += q >> 16;
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            c5 += lo >> 12;
            ulong c6 = hi;

            // ---- column 2 ----
            hi = Math.BigMul(t, f3, out lo);
            c3 += lo >> 12;
            c4 += hi;
            ulong u = f1 << 1;
            hi = Math.BigMul(u, f2, out lo);
            c3 += lo >> 12;
            c4 += hi;
            q = c2 & M52;
            c3 += (c2 >> 52) + ((q << 44) & M52);
            c4 += q >> 8;
            c5 += (q << 36) & M52;
            c6 += q >> 16;
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            c6 += lo >> 12;
            ulong c7 = hi;

            // ---- column 3 ----
            hi = Math.BigMul(t, f4, out lo);
            c4 += lo >> 12;
            c5 += hi;
            hi = Math.BigMul(u, f3, out lo);
            c4 += lo >> 12;
            c5 += hi;
            hi = Math.BigMul(f2, f2, out lo);
            c4 += lo >> 12;
            c5 += hi;
            q = c3 & M52;
            c4 += (c3 >> 52) + ((q << 44) & M52);
            c5 += q >> 8;
            c6 += (q << 36) & M52;
            c7 += q >> 16;
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            c7 += lo >> 12;
            ulong c8 = hi;

            // ---- column 4 ----
            hi = Math.BigMul(u, f4, out lo);
            c5 += lo >> 12;
            c6 += hi;
            t = f2 << 1;
            hi = Math.BigMul(t, f3, out lo);
            c5 += lo >> 12;
            c6 += hi;
            q = c4 & M52;
            c5 += (c4 >> 52) + ((q << 44) & M52);
            c6 += q >> 8;
            c7 += (q << 36) & M52;
            c8 += q >> 16;
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            c8 += lo >> 12;
            ulong c9 = hi;

            // ---- columns 6 to 9 of the square ----
            hi = Math.BigMul(t, f4, out lo);
            c6 += lo >> 12;
            c7 += hi;
            hi = Math.BigMul(f3, f3, out lo);
            c6 += lo >> 12;
            c7 += hi;
            t = f3 << 1;
            hi = Math.BigMul(t, f4, out lo);
            c7 += lo >> 12;
            c8 += hi;
            hi = Math.BigMul(f4, f4, out lo);
            c8 += lo >> 12;
            c9 += hi;

            f0 = c5 & M52;
            f1 = (c6 & M52) + (c5 >> 52);
            f2 = (c7 & M52) + (c6 >> 52);
            f3 = (c8 & M52) + (c7 >> 52);
            f4 = c9 + (c8 >> 52);
        }
        while (--n > 0);

        // Leave the Montgomery form: divide by 2^260, one limb at a time.
        for (var i = 0; i < 5; i++)
        {
            ulong q = f0 & M52;
            f0 = f1 + (f0 >> 52) + ((q << 44) & M52);
            f1 = f2 + (q >> 8);
            f2 = f3 + ((q << 36) & M52);
            f3 = f4 + (q >> 16);
            q <<= 12;
            hi = Math.BigMul(q, P4, out lo);
            f3 += lo >> 12;
            f4 = hi;
        }

        f1 += f0 >> 52;
        f0 &= M52;
        f2 += f1 >> 52;
        f1 &= M52;
        f3 += f2 >> 52;
        f2 &= M52;
        f4 += f3 >> 52;
        f3 &= M52;

        zd[3] = (f3 >> 36) | (f4 << 16);
        zd[2] = (f2 >> 24) | (f3 << 28);
        zd[1] = (f1 >> 12) | (f2 << 40);
        zd[0] = f0 | (f1 << 52);

        // The value before the division was below 2^257, so the result is at most p, and it would be p only for a
        // non-zero multiple of p. The Montgomery form of 0 is 0, hence the result is always canonical.
        Debug.Assert((f4 >> 48) == 0 && !Nat256.Gte(z, P));
    }

    /// <summary>
    /// Portable word-based repeated squaring, used on big-endian platforms.
    /// </summary>
    /// <param name="x">The field element, eight 32-bit words, least significant first.</param>
    /// <param name="n">The number of squarings; must be positive.</param>
    /// <param name="z">Receives the result. It may be the same span as <paramref name="x"/>.</param>
    internal static void ElementSquareNSoft(ReadOnlySpan<uint> x, int n, Span<uint> z)
    {
        scoped Span<uint> tt = stackalloc uint[P256UIntLength * 2];
        Nat256.Square(x, tt);
        Reduce(tt, z);

        while (--n > 0)
        {
            Nat256.Square(z, tt);
            Reduce(tt, z);
        }
    }

    private static void AddPInvTo(Span<uint> z)
    {
        long c = (long)z[0] + 1;
        z[0] = (uint)c;
        c >>= 32;
        if (c != 0)
        {
            c += (long)z[1];
            z[1] = (uint)c;
            c >>= 32;
            c += (long)z[2];
            z[2] = (uint)c;
            c >>= 32;
        }

        c += (long)z[3] - 1;
        z[3] = (uint)c;
        c >>= 32;
        if (c != 0)
        {
            c += (long)z[4];
            z[4] = (uint)c;
            c >>= 32;
            c += (long)z[5];
            z[5] = (uint)c;
            c >>= 32;
        }

        c += (long)z[6] - 1;
        z[6] = (uint)c;
        c >>= 32;
        c += (long)z[7] + 1;
        z[7] = (uint)c;
    }

    /// <summary>
    /// Reduces a 512-bit value modulo <c>p</c> (word-based, endianness-neutral).
    /// </summary>
    /// <param name="xx">The 512-bit input as sixteen 32-bit words, least significant first.</param>
    /// <param name="z">Receives the reduced value as eight 32-bit words.</param>
    internal static void Reduce(ReadOnlySpan<uint> xx, Span<uint> z)
    {
        long xx08 = xx[8], xx09 = xx[9], xx10 = xx[10], xx11 = xx[11];
        long xx12 = xx[12], xx13 = xx[13], xx14 = xx[14], xx15 = xx[15];

        const long n = 6;

        xx08 -= n;

        long t0 = xx08 + xx09;
        long t1 = xx09 + xx10;
        long t2 = xx10 + xx11 - xx15;
        long t3 = xx11 + xx12;
        long t4 = xx12 + xx13;
        long t5 = xx13 + xx14;
        long t6 = xx14 + xx15;
        long t7 = t5 - t0;

        long cc = 0;
        cc += (long)xx[0] - t3 - t7;
        z[0] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[1] + t1 - t4 - t6;
        z[1] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[2] + t2 - t5;
        z[2] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[3] + (t3 << 1) + t7 - t6;
        z[3] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[4] + (t4 << 1) + xx14 - t1;
        z[4] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[5] + (t5 << 1) - t2;
        z[5] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[6] + (t6 << 1) + t7;
        z[6] = (uint)cc;
        cc >>= 32;
        cc += (long)xx[7] + (xx15 << 1) + xx08 - t2 - t4;
        z[7] = (uint)cc;
        cc >>= 32;
        cc += n;

        Debug.Assert(cc >= 0);

        Reduce32((uint)cc, z);
    }

    private static void Reduce32(uint x, Span<uint> z)
    {
        long cc = 0;

        if (x != 0)
        {
            long xx08 = x;

            cc += (long)z[0] + xx08;
            z[0] = (uint)cc;
            cc >>= 32;
            if (cc != 0)
            {
                cc += (long)z[1];
                z[1] = (uint)cc;
                cc >>= 32;
                cc += (long)z[2];
                z[2] = (uint)cc;
                cc >>= 32;
            }

            cc += (long)z[3] - xx08;
            z[3] = (uint)cc;
            cc >>= 32;
            if (cc != 0)
            {
                cc += (long)z[4];
                z[4] = (uint)cc;
                cc >>= 32;
                cc += (long)z[5];
                z[5] = (uint)cc;
                cc >>= 32;
            }

            cc += (long)z[6] - xx08;
            z[6] = (uint)cc;
            cc >>= 32;
            cc += (long)z[7] + xx08;
            z[7] = (uint)cc;
            cc >>= 32;

            Debug.Assert(cc == 0 || cc == 1);
        }

        if (cc != 0 || (z[7] == P7 && Nat256.Gte(z, P)))
        {
            AddPInvTo(z);
        }
    }
}

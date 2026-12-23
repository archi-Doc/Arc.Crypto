// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Buffers.Binary;
using Arc.Crypto.EC;

#pragma warning disable SA1310 // Field names should not contain underscore
#pragma warning disable SA1307 // Accessible fields should begin with upper-case letter

namespace Arc.Crypto.Ed25519;

/// <summary>
/// Field arithmetic modulo <c>p = 2^255 - 19</c> on <see cref="fe25519"/>, ported from libsodium (fe_51).<br/>
/// Used to convert between Ed25519 and X25519 public keys.
/// </summary>
internal static partial class Ed25519Internal
{
    private const ulong Mask = 0x7ffffffffffffUL;

    /// <summary>
    /// Loads a field element from 32 little-endian bytes.<br/>
    /// Bit 255 is ignored, and values in <c>[p, 2^255)</c> are accepted without reduction.
    /// </summary>
    /// <param name="h">Receives the field element.</param>
    /// <param name="s">The 32-byte encoding.</param>
    public static void fe25519_frombytes(out fe25519 h, ReadOnlySpan<byte> s)
    {// checked
        ulong h0, h1, h2, h3, h4;

        h0 = BinaryPrimitives.ReadUInt64LittleEndian(s) & Mask;
        h1 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(6)) >> 3) & Mask;
        h2 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(12)) >> 6) & Mask;
        h3 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(19)) >> 1) & Mask;
        h4 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(24)) >> 12) & Mask;

        h.h0 = h0;
        h.h1 = h1;
        h.h2 = h2;
        h.h3 = h3;
        h.h4 = h4;
    }

    /// <summary>
    /// Writes the canonical (fully reduced) 32-byte little-endian encoding of a field element.
    /// </summary>
    /// <param name="s">The span that receives the encoding; at least 32 bytes.</param>
    /// <param name="h">The field element.</param>
    public static void fe25519_tobytes(Span<byte> s, ref fe25519 h)
    {// checked
        fe25519 t;
        ulong t0, t1, t2, t3;

        fe25519_reduce(out t, ref h);
        t0 = t.h0 | (t.h1 << 51);
        t1 = (t.h1 >> 13) | (t.h2 << 38);
        t2 = (t.h2 >> 26) | (t.h3 << 25);
        t3 = (t.h3 >> 39) | (t.h4 << 12);
        BinaryPrimitives.WriteUInt64LittleEndian(s, t0);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(8), t1);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(16), t2);
        BinaryPrimitives.WriteUInt64LittleEndian(s.Slice(24), t3);
    }

    /// <summary>
    /// Reduces a field element to its canonical form: the value is below <c>p</c> and every limb is below 2^51.
    /// </summary>
    /// <param name="h">Receives the reduced field element.</param>
    /// <param name="f">The field element to reduce; every limb must be below 2^63 so that the carries fit in 64 bits.</param>
    public static void fe25519_reduce(out fe25519 h, ref fe25519 f)
    {// checked
        ulong t0, t1, t2, t3, t4;

        t0 = f.h0;
        t1 = f.h1;
        t2 = f.h2;
        t3 = f.h3;
        t4 = f.h4;

        t1 += t0 >> 51;
        t0 &= Mask;
        t2 += t1 >> 51;
        t1 &= Mask;
        t3 += t2 >> 51;
        t2 &= Mask;
        t4 += t3 >> 51;
        t3 &= Mask;
        t0 += 19 * (t4 >> 51);
        t4 &= Mask;

        t1 += t0 >> 51;
        t0 &= Mask;
        t2 += t1 >> 51;
        t1 &= Mask;
        t3 += t2 >> 51;
        t2 &= Mask;
        t4 += t3 >> 51;
        t3 &= Mask;
        t0 += 19 * (t4 >> 51);
        t4 &= Mask;

        t0 += 19UL;

        t1 += t0 >> 51;
        t0 &= Mask;
        t2 += t1 >> 51;
        t1 &= Mask;
        t3 += t2 >> 51;
        t2 &= Mask;
        t4 += t3 >> 51;
        t3 &= Mask;
        t0 += 19UL * (t4 >> 51);
        t4 &= Mask;

        t0 += 0x8000000000000 - 19UL;
        t1 += 0x8000000000000 - 1UL;
        t2 += 0x8000000000000 - 1UL;
        t3 += 0x8000000000000 - 1UL;
        t4 += 0x8000000000000 - 1UL;

        t1 += t0 >> 51;
        t0 &= Mask;
        t2 += t1 >> 51;
        t1 &= Mask;
        t3 += t2 >> 51;
        t2 &= Mask;
        t4 += t3 >> 51;
        t3 &= Mask;
        t4 &= Mask;

        h.h0 = t0;
        h.h1 = t1;
        h.h2 = t2;
        h.h3 = t3;
        h.h4 = t4;
    }

    /// <summary>
    /// Computes <c>h = f + g</c> limb by limb, without carry propagation.
    /// </summary>
    /// <param name="h">Receives the sum.</param>
    /// <param name="f">The first operand.</param>
    /// <param name="g">The second operand.</param>
    public static void fe25519_add(out fe25519 h, ref fe25519 f, ref fe25519 g)
    {// checked
        h = new(f.h0 + g.h0, f.h1 + g.h1, f.h2 + g.h2, f.h3 + g.h3, f.h4 + g.h4);
    }

    /// <summary>
    /// Computes <c>h = f - g</c> (as <c>f + 2p - g</c>); <paramref name="g"/> is carried first so that every limb stays non-negative.
    /// </summary>
    /// <param name="h">Receives the difference.</param>
    /// <param name="f">The minuend.</param>
    /// <param name="g">The subtrahend.</param>
    public static void fe25519_sub(out fe25519 h, ref fe25519 f, ref fe25519 g)
    {// checked
        ulong h0, h1, h2, h3, h4;

        h0 = g.h0;
        h1 = g.h1;
        h2 = g.h2;
        h3 = g.h3;
        h4 = g.h4;

        h1 += h0 >> 51;
        h0 &= Mask;
        h2 += h1 >> 51;
        h1 &= Mask;
        h3 += h2 >> 51;
        h2 &= Mask;
        h4 += h3 >> 51;
        h3 &= Mask;
        h0 += 19UL * (h4 >> 51);
        h4 &= Mask;

        h0 = (f.h0 + 0xfffffffffffdaUL) - h0;
        h1 = (f.h1 + 0xffffffffffffeUL) - h1;
        h2 = (f.h2 + 0xffffffffffffeUL) - h2;
        h3 = (f.h3 + 0xffffffffffffeUL) - h3;
        h4 = (f.h4 + 0xffffffffffffeUL) - h4;

        h = new fe25519(h0, h1, h2, h3, h4);
    }

    /// <summary>
    /// Computes <c>h = f^2</c>.
    /// </summary>
    /// <param name="h">Receives the square; every limb is below 2^52.</param>
    /// <param name="f">The operand; every limb must be below 2^54.</param>
    public static void fe25519_sq(out fe25519 h, ref fe25519 f)
        => fe25519_sqn(out h, ref f, 1);

    /// <summary>
    /// Computes <c>h = f^(2^n)</c> by <paramref name="n"/> successive squarings, keeping the limbs in registers between them.<br/>
    /// The columns are built as in <see cref="fe25519_mul"/>, with the symmetric products merged.
    /// </summary>
    /// <param name="h">Receives the result; every limb is below 2^52.</param>
    /// <param name="f">The operand; every limb must be below 2^54.</param>
    /// <param name="n">The number of squarings; must be positive.</param>
    public static void fe25519_sqn(out fe25519 h, ref fe25519 f, int n)
    {
        ulong f0 = f.h0, f1 = f.h1, f2 = f.h2, f3 = f.h3, f4 = f.h4;
        ulong hi, lo;
        do
        {
            f0 <<= 4;
            f1 <<= 4;
            f2 <<= 4;
            f3 <<= 4;
            f4 <<= 4;
            ulong g1 = f1 << 5, g2 = f2 << 5, g3 = f3 << 5, g4 = f4 << 5;

            ulong x = f0 << 5;
            hi = Math.BigMul(f0, x, out lo);
            ulong r0 = lo >> 13;
            ulong r1 = hi;
            x = 38 * f1;
            hi = Math.BigMul(x, g4, out lo);
            r0 += lo >> 13;
            r1 += hi;
            x = 38 * f2;
            hi = Math.BigMul(x, g3, out lo);
            r0 += lo >> 13;
            r1 += hi;
            hi = Math.BigMul(x, g4, out lo);
            r1 += lo >> 13;
            ulong r2 = hi;
            x = 19 * f3;
            hi = Math.BigMul(x, g3, out lo);
            r1 += lo >> 13;
            r2 += hi;
            x <<= 1;
            hi = Math.BigMul(x, g4, out lo);
            r2 += lo >> 13;
            ulong r3 = hi;
            x = 19 * f4;
            hi = Math.BigMul(x, g4, out lo);
            r3 += lo >> 13;
            ulong r4 = hi;

            x = f0 << 1;
            hi = Math.BigMul(x, g1, out lo);
            r1 += lo >> 13;
            r2 += hi;
            hi = Math.BigMul(x, g2, out lo);
            r2 += lo >> 13;
            r3 += hi;
            hi = Math.BigMul(x, g3, out lo);
            r3 += lo >> 13;
            r4 += hi;
            hi = Math.BigMul(x, g4, out lo);
            r4 += lo >> 13;
            ulong r5 = hi;

            hi = Math.BigMul(f1, g1, out lo);
            r2 += lo >> 13;
            r3 += hi;
            x = f1 << 1;
            hi = Math.BigMul(x, g2, out lo);
            r3 += lo >> 13;
            r4 += hi;
            hi = Math.BigMul(x, g3, out lo);
            r4 += lo >> 13;
            r5 += hi;
            hi = Math.BigMul(f2, g2, out lo);
            r4 += lo >> 13;
            r5 += hi;
            r0 += 19 * r5;

            f0 = (r0 & Mask) + (19 * (r4 >> 51));
            f1 = (r1 & Mask) + (r0 >> 51);
            f2 = (r2 & Mask) + (r1 >> 51);
            f3 = (r3 & Mask) + (r2 >> 51);
            f4 = (r4 & Mask) + (r3 >> 51);
        }
        while (--n > 0);

        h = new(f0, f1, f2, f3, f4);
    }

    /// <summary>
    /// Computes <c>h = f * g</c>.<br/>
    /// The operands are shifted so that every partial product is <c>a * b * 2^13</c>, which splits at bit 51 of <c>a * b</c>:
    /// the high word is <c>a * b / 2^51</c> and the low word shifted right by 13 is <c>a * b mod 2^51</c>.<br/>
    /// Each half goes to its own 64-bit column (r0 to r5), so there are no 128-bit sums and no carries to track in between.
    /// </summary>
    /// <param name="h">Receives the product; every limb is below 2^52.</param>
    /// <param name="f">The first operand; every limb must be below 2^54 so that no column exceeds 64 bits.</param>
    /// <param name="g">The second operand; same limb bound as <paramref name="f"/>.</param>
    public static void fe25519_mul(out fe25519 h, ref fe25519 f, ref fe25519 g)
    {
        // r0 = f0 * g0 + f1_19 * g4 + f2_19 * g3 + f3_19 * g2 + f4_19 * g1
        // r1 = f0 * g1 + f1 * g0 + f2_19 * g4 + f3_19 * g3 + f4_19 * g2
        // r2 = f0 * g2 + f1 * g1 + f2 * g0 + f3_19 * g4 + f4_19 * g3
        // r3 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4_19 * g4
        // r4 = f0 * g4 + f1 * g3 + f2 * g2 + f3 * g1 + f4 * g0
        // The low half of a product stays in the column shown here, and the high half goes to the next one.
        ulong g0 = g.h0 << 9, g1 = g.h1 << 9, g2 = g.h2 << 9, g3 = g.h3 << 9, g4 = g.h4 << 9;
        ulong hi, lo;

        ulong x = f.h0 << 4;
        hi = Math.BigMul(x, g0, out lo);
        ulong r0 = lo >> 13;
        ulong r1 = hi;
        hi = Math.BigMul(x, g1, out lo);
        r1 += lo >> 13;
        ulong r2 = hi;
        hi = Math.BigMul(x, g2, out lo);
        r2 += lo >> 13;
        ulong r3 = hi;
        hi = Math.BigMul(x, g3, out lo);
        r3 += lo >> 13;
        ulong r4 = hi;
        hi = Math.BigMul(x, g4, out lo);
        r4 += lo >> 13;
        ulong r5 = hi;

        // From here on, the columns at and above 2^255 wrap around to the bottom multiplied by 19.
        x = f.h1 << 4;
        hi = Math.BigMul(x, g0, out lo);
        r1 += lo >> 13;
        r2 += hi;
        hi = Math.BigMul(x, g1, out lo);
        r2 += lo >> 13;
        r3 += hi;
        hi = Math.BigMul(x, g2, out lo);
        r3 += lo >> 13;
        r4 += hi;
        hi = Math.BigMul(x, g3, out lo);
        r4 += lo >> 13;
        r5 += hi;
        x *= 19;
        hi = Math.BigMul(x, g4, out lo);
        r0 += lo >> 13;
        r1 += hi;

        x = f.h2 << 4;
        hi = Math.BigMul(x, g0, out lo);
        r2 += lo >> 13;
        r3 += hi;
        hi = Math.BigMul(x, g1, out lo);
        r3 += lo >> 13;
        r4 += hi;
        hi = Math.BigMul(x, g2, out lo);
        r4 += lo >> 13;
        r5 += hi;
        x *= 19;
        hi = Math.BigMul(x, g3, out lo);
        r0 += lo >> 13;
        r1 += hi;
        hi = Math.BigMul(x, g4, out lo);
        r1 += lo >> 13;
        r2 += hi;

        x = f.h3 << 4;
        hi = Math.BigMul(x, g0, out lo);
        r3 += lo >> 13;
        r4 += hi;
        hi = Math.BigMul(x, g1, out lo);
        r4 += lo >> 13;
        r5 += hi;
        x *= 19;
        hi = Math.BigMul(x, g2, out lo);
        r0 += lo >> 13;
        r1 += hi;
        hi = Math.BigMul(x, g3, out lo);
        r1 += lo >> 13;
        r2 += hi;
        hi = Math.BigMul(x, g4, out lo);
        r2 += lo >> 13;
        r3 += hi;

        x = f.h4 << 4;
        hi = Math.BigMul(x, g0, out lo);
        r4 += lo >> 13;
        r5 += hi;
        x *= 19;
        hi = Math.BigMul(x, g1, out lo);
        r0 += lo >> 13;
        r1 += hi;
        hi = Math.BigMul(x, g2, out lo);
        r1 += lo >> 13;
        r2 += hi;
        hi = Math.BigMul(x, g3, out lo);
        r2 += lo >> 13;
        r3 += hi;
        hi = Math.BigMul(x, g4, out lo);
        r3 += lo >> 13;
        r4 += hi;
        r0 += 19 * r5;

        // Every column is below 2^64, so a single parallel carry leaves every limb below 2^51 + 2^18.
        h = new(
            (r0 & Mask) + (19 * (r4 >> 51)),
            (r1 & Mask) + (r0 >> 51),
            (r2 & Mask) + (r1 >> 51),
            (r3 & Mask) + (r2 >> 51),
            (r4 & Mask) + (r3 >> 51));
    }

    /// <summary>
    /// Computes <c>h = z^(p - 2)</c>, the inverse of <paramref name="z"/> (0 when <paramref name="z"/> is 0).
    /// </summary>
    /// <param name="h">Receives the inverse.</param>
    /// <param name="z">The field element to invert.</param>
    public static void fe25519_invert(out fe25519 h, ref fe25519 z)
    {// checked: the comments give the exponent of z.
        fe25519_sq(out var t0, ref z); // 2
        fe25519_sqn(out var t1, ref t0, 2); // 8
        fe25519_mul(out t1, ref z, ref t1); // 9
        fe25519_mul(out t0, ref t0, ref t1); // 11
        fe25519_sq(out var t2, ref t0); // 22
        fe25519_mul(out t1, ref t1, ref t2); // 2^5 - 1
        fe25519_sqn(out t2, ref t1, 5);
        fe25519_mul(out t1, ref t2, ref t1); // 2^10 - 1
        fe25519_sqn(out t2, ref t1, 10);
        fe25519_mul(out t2, ref t2, ref t1); // 2^20 - 1
        fe25519_sqn(out var t3, ref t2, 20);
        fe25519_mul(out t2, ref t3, ref t2); // 2^40 - 1
        fe25519_sqn(out t2, ref t2, 10);
        fe25519_mul(out t1, ref t2, ref t1); // 2^50 - 1
        fe25519_sqn(out t2, ref t1, 50);
        fe25519_mul(out t2, ref t2, ref t1); // 2^100 - 1
        fe25519_sqn(out t3, ref t2, 100);
        fe25519_mul(out t2, ref t3, ref t2); // 2^200 - 1
        fe25519_sqn(out t2, ref t2, 50);
        fe25519_mul(out t1, ref t2, ref t1); // 2^250 - 1
        fe25519_sqn(out t1, ref t1, 5);
        fe25519_mul(out h, ref t1, ref t0); // 2^255 - 21
    }
}

/// <summary>
/// A field element modulo <c>2^255 - 19</c> in radix 2^51 (limb <c>h0</c> is least significant).<br/>
/// Limbs may exceed 51 bits between operations; <see cref="Ed25519Internal.fe25519_tobytes"/> reduces fully.
/// </summary>
internal struct fe25519
{
    public ulong h0;
    public ulong h1;
    public ulong h2;
    public ulong h3;
    public ulong h4;

    public fe25519(ulong h0)
    {
        this.h0 = h0;
    }

    public fe25519(ulong h0, ulong h1, ulong h2, ulong h3, ulong h4)
    {
        this.h0 = h0;
        this.h1 = h1;
        this.h2 = h2;
        this.h3 = h3;
        this.h4 = h4;
    }
}

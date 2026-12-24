// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Buffers.Binary;
using System.Numerics;

namespace Arc.Crypto.EC;

/// <summary>
/// Base class of <see cref="Secp256k1Curve"/> and <see cref="Secp256r1Curve"/>: elliptic curves of the form <c>y² = x³ + ax + b</c> over a prime field.<br/>
/// It provides point compression, seed (private key) validation and field arithmetic. It does not provide ECDSA, ECDH or key generation; use the classes in <c>System.Security.Cryptography</c> for them.
/// </summary>
/// <remarks>
/// Bytes (coordinates, seeds and curve parameters) are big-endian.<br/>
/// A field element is a span of <see cref="UIntLength"/> 32-bit words, least significant word first, that holds a value below the field prime.
/// The <c>Element*</c> methods do not check this; the result for other values is unspecified, so check untrusted input first.
/// They write fully reduced results, and the output may be the same span as an operand.<br/>
/// Instances are thread-safe. The arrays returned by the properties are shared; do not modify them.
/// </remarks>
/// <example>
/// <code>
/// var curve = Secp256k1Curve.Instance;
///
/// // Store a point as x (32 bytes, big-endian) and one bit instead of x and y.
/// uint yBit = curve.CompressY(y);
/// byte[]? y2 = curve.DecompressY(x, yBit); // null if x is not on the curve.
///
/// bool usable = curve.IsValidSeed(privateKey);
/// </code>
/// </example>
public abstract class ECCurveBase
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ECCurveBase"/> class. It is needed only to define another curve.
    /// </summary>
    /// <param name="uintLength">The number of 32-bit words in a field element, from 1 to <see cref="int.MaxValue"/> / 32.</param>
    /// <param name="hexQ">The field prime, as a big-endian hexadecimal string of exactly <paramref name="uintLength"/> * 8 digits.</param>
    /// <param name="hexA">The curve coefficient <c>a</c>, in the same format as <paramref name="hexQ"/>.</param>
    /// <param name="hexB">The curve coefficient <c>b</c>, in the same format as <paramref name="hexQ"/>.</param>
    /// <param name="hexOrder">The order of the base point, in the same format as <paramref name="hexQ"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="uintLength"/> is out of range.</exception>
    /// <exception cref="ArgumentNullException">A hexadecimal string is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">A hexadecimal string does not have exactly <paramref name="uintLength"/> * 8 digits.</exception>
    /// <exception cref="FormatException">A hexadecimal string contains a non-hexadecimal character.</exception>
    public ECCurveBase(int uintLength, string hexQ, string hexA, string hexB, string hexOrder)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(uintLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(uintLength, int.MaxValue / 32); // Keeps ByteLength, BitLength and the digit count from overflowing.
        this.UIntLength = uintLength;

        this.ByteQ = DecodeHex(hexQ, this.ByteLength, nameof(hexQ));
        // this.Q = new BigInteger(this.ByteQ, true, true);
        this.UIntQ = BytesToUInt(this.ByteQ);

        this.ByteA = DecodeHex(hexA, this.ByteLength, nameof(hexA));
        // this.A = new BigInteger(this.ByteA, true, true);
        this.UIntA = BytesToUInt(this.ByteA);

        this.ByteB = DecodeHex(hexB, this.ByteLength, nameof(hexB));
        // this.B = new BigInteger(this.ByteB, true, true);
        this.UIntB = BytesToUInt(this.ByteB);

        this.ByteOrder = DecodeHex(hexOrder, this.ByteLength, nameof(hexOrder));
        // this.Order = new BigInteger(this.ByteOrder, true, true);
        this.UIntOrder = BytesToUInt(this.ByteOrder);

        static byte[] DecodeHex(string hex, int byteLength, string paramName)
        {// Every parameter must fill a whole field element; the arithmetic assumes full-length arrays.
            ArgumentNullException.ThrowIfNull(hex, paramName);
            if (hex.Length != byteLength * 2)
            {
                throw new ArgumentException($"The value must have exactly {byteLength * 2} hexadecimal digits ({byteLength} bytes), but it has {hex.Length}.", paramName);
            }

            return Hex.FromStringToByteArray(hex);
        }

        uint[] BytesToUInt(ReadOnlySpan<byte> b)
        {
            var length = b.Length / 4;
            var x = new uint[length];
            for (var i = length - 1; i >= 0; i--)
            {
                x[i] = BinaryPrimitives.ReadUInt32BigEndian(b);
                b = b.Slice(sizeof(uint));
            }

            return x;
        }
    }

    /// <summary>
    /// Gets the standard name of the curve, such as "secp256k1".
    /// </summary>
    public abstract string CurveName { get; }

    /// <summary>
    /// Gets the number of 32-bit words in a field element (8 for 256-bit curves).
    /// </summary>
    public int UIntLength { get; }

    /// <summary>
    /// Gets the number of bytes in a coordinate or seed (32 for 256-bit curves).
    /// </summary>
    public int ByteLength => this.UIntLength * sizeof(uint);

    /// <summary>
    /// Gets the number of bits in a field element (256 for 256-bit curves).
    /// </summary>
    public int BitLength => this.UIntLength * sizeof(uint) * 8;

    /*public BigInteger Q { get; }

    public BigInteger A { get; }

    public BigInteger B { get; }

    public BigInteger Order { get; }*/

    /// <summary>
    /// Gets the field prime as big-endian bytes.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public byte[] ByteQ { get; }

    /// <summary>
    /// Gets the curve coefficient <c>a</c> as big-endian bytes.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public byte[] ByteA { get; }

    /// <summary>
    /// Gets the curve coefficient <c>b</c> as big-endian bytes.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public byte[] ByteB { get; }

    /// <summary>
    /// Gets the order of the base point as big-endian bytes.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public byte[] ByteOrder { get; }

    /// <summary>
    /// Gets the field prime as 32-bit words, ordered from least to most significant.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public uint[] UIntQ { get; }

    /// <summary>
    /// Gets the curve coefficient <c>a</c> as 32-bit words, ordered from least to most significant.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public uint[] UIntA { get; }

    /// <summary>
    /// Gets the curve coefficient <c>b</c> as 32-bit words, ordered from least to most significant.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public uint[] UIntB { get; }

    /// <summary>
    /// Gets the order of the base point as 32-bit words, ordered from least to most significant.<br/>
    /// The array is shared; do not modify it.
    /// </summary>
    public uint[] UIntOrder { get; }

    /// <summary>
    /// Determines whether a field element is zero.
    /// </summary>
    /// <param name="x">The field element to test: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <returns>A non-zero value if <paramref name="x"/> is zero; otherwise, 0.</returns>
    public abstract int ElementIsZero(ReadOnlySpan<uint> x);

    /// <summary>
    /// Squares a field element.
    /// </summary>
    /// <param name="x">The field element to square: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <param name="z">The span that receives the reduced result. It may be the same span as <paramref name="x"/>.</param>
    public abstract void ElementSquare(ReadOnlySpan<uint> x, Span<uint> z);

    /// <summary>
    /// Adds two field elements.
    /// </summary>
    /// <param name="x">The first operand: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <param name="y">The second operand, in the same format as <paramref name="x"/>.</param>
    /// <param name="z">The span that receives the reduced result. It may be the same span as an operand.</param>
    public abstract void ElementAdd(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z);

    /// <summary>
    /// Multiplies two field elements.
    /// </summary>
    /// <param name="x">The first operand: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <param name="y">The second operand, in the same format as <paramref name="x"/>.</param>
    /// <param name="z">The span that receives the reduced result. It may be the same span as an operand.</param>
    public abstract void ElementMultiply(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z);

    /// <summary>
    /// Computes a square root of a field element.
    /// </summary>
    /// <param name="x">The field element: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <param name="z">The span that receives a square root of <paramref name="x"/>. It may be the same span as <paramref name="x"/>,
    /// and it is not written when the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="x"/> is a square (zero or a quadratic residue); otherwise, <see langword="false"/>.</returns>
    public abstract bool ElementSqrt(ReadOnlySpan<uint> x, Span<uint> z);

    /// <summary>
    /// Negates a field element (the negation of zero is zero).
    /// </summary>
    /// <param name="x">The field element to negate: <see cref="UIntLength"/> words, least significant first, below the field prime.</param>
    /// <param name="z">The span that receives the reduced result. It may be the same span as <paramref name="x"/>.</param>
    public abstract void ElementNegate(ReadOnlySpan<uint> x, Span<uint> z);

    /// <summary>
    /// Determines whether a seed is usable as a private key: it must be <see cref="ByteLength"/> bytes long, non-zero, below the order of the base point, and not trivially weak.
    /// </summary>
    /// <remarks>
    /// Trivially weak means a non-adjacent form (NAF) weight below <see cref="BitLength"/> / 4. This heuristic also rejects some values that are mathematically valid private keys,
    /// such as very small numbers, and it does not measure entropy. Always create seeds with a secure generator, such as <see cref="CryptoRandom"/>.
    /// </remarks>
    /// <param name="seed">The big-endian seed to check. Any length is accepted.</param>
    /// <returns><see langword="true"/> if the seed is usable; otherwise, <see langword="false"/>.</returns>
    public bool IsValidSeed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != this.ByteLength)
        {
            return false;
        }

        // One branch-free pass over the secret seed, least significant word first; only the outcome is revealed.
        // The borrow of seed - order tells whether the seed is below the order, and the NAF weight is the number of
        // set bits in (3 * seed) XOR seed. Zero has weight 0, so it needs no check of its own.
        ReadOnlySpan<uint> order = this.UIntOrder;
        long borrow = 0;
        ulong carry = 0;
        var weight = 0;
        for (var i = 0; i < order.Length; i++)
        {
            var word = BinaryPrimitives.ReadUInt32BigEndian(seed.Slice(seed.Length - sizeof(uint)));
            seed = seed.Slice(0, seed.Length - sizeof(uint));

            borrow = ((long)word - order[i] + borrow) >> 32; // 0 or -1

            var product = ((ulong)word * 3) + carry;
            weight += BitOperations.PopCount((uint)product ^ word);
            carry = product >> 32;
        }

        weight += BitOperations.PopCount(carry);
        return (borrow != 0) & (weight >= (this.BitLength >> 2));
    }

    /// <summary>
    /// Reduces the y coordinate of a point to its parity bit. Together with x, it is enough to recover y with <see cref="DecompressY"/>.
    /// </summary>
    /// <param name="y">The big-endian y coordinate.</param>
    /// <returns>0 or 1: the least significant bit of <paramref name="y"/>, or 0 if <paramref name="y"/> is empty.</returns>
    public uint CompressY(ReadOnlySpan<byte> y)
    {
        if (y.Length == 0)
        {
            return 0;
        }

        return (uint)y[y.Length - 1] & 1;
    }

    /// <summary>
    /// Recovers the y coordinate of a point from its x coordinate and the parity bit of y. It also checks that x belongs to a point on the curve.
    /// </summary>
    /// <param name="x">The big-endian x coordinate (<see cref="ByteLength"/> bytes).</param>
    /// <param name="yBit">The parity bit from <see cref="CompressY(ReadOnlySpan{byte})"/>. Only the least significant bit is used, so the SEC 1 prefixes 0x02 and 0x03 also work.</param>
    /// <returns>A new array that contains the big-endian y coordinate (<see cref="ByteLength"/> bytes), or <see langword="null"/> if <paramref name="x"/>
    /// has the wrong size, is not below the field prime, or does not belong to a point on the curve.</returns>
    public byte[]? DecompressY(ReadOnlySpan<byte> x, uint yBit)
    {
        if (x.Length != this.ByteLength || x.SequenceCompareTo(this.ByteQ) >= 0)
        {
            return null;
        }

        return this.DecompressPoint(yBit, x);
    }

    private byte[]? DecompressPoint(uint yTilde, ReadOnlySpan<byte> x1)
    {
        yTilde &= 1; // Only the least significant bit is meaningful (see CompressY).

        var length = x1.Length / 4;
        scoped Span<uint> x = stackalloc uint[length];
        for (var i = length - 1; i >= 0; i--)
        {
            x[i] = BinaryPrimitives.ReadUInt32BigEndian(x1);
            x1 = x1.Slice(sizeof(uint));
        }

        scoped Span<uint> tmp = stackalloc uint[x.Length];
        scoped Span<uint> tmp2 = stackalloc uint[x.Length];

        this.ElementSquare(x, tmp);
        this.ElementAdd(tmp, this.UIntA, tmp2);
        this.ElementMultiply(tmp2, x, tmp);
        this.ElementAdd(tmp, this.UIntB, tmp2);

        if (!this.ElementSqrt(tmp2, tmp))
        {
            return null;
        }

        var y = new byte[length * 4];
        var span = y.AsSpan();
        scoped Span<uint> src;
        if ((tmp[0] & 1) != yTilde)
        {
            this.ElementNegate(tmp, tmp2);

            src = tmp2;
        }
        else
        {
            src = tmp;
        }

        for (var i = src.Length - 1; i >= 0; i--)
        {
            BinaryPrimitives.WriteUInt32BigEndian(span, src[i]);
            span = span.Slice(sizeof(uint));
        }

        return y;
    }
}

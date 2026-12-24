// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.CompilerServices;

namespace Arc.Crypto;

/// <summary>
/// Sortable Base32: encoded strings sort in the same order as the source bytes under ordinal comparison. Use <see cref="Default"/> to encode and decode.
/// </summary>
/// <remarks>
/// Alphabet: <c>0123456789ABCEFGHJKMNPQRSTUVWXYZ</c>, without padding. It is not compatible with RFC 4648 Base32 or Crockford's Base32.<br/>
/// Decoding accepts lower-case letters, reads <c>I</c>, <c>i</c> and <c>l</c> as <c>1</c>, reads <c>O</c> and <c>o</c> as <c>0</c>, and rejects <c>D</c>, <c>d</c> and <c>L</c>.<br/>
/// Decoding ignores trailing bits that do not complete a byte, including a whole trailing character when the length is 1, 3 or 6 modulo 8 (it must still be a valid character).
/// Different strings can therefore decode to the same bytes: <c>04</c> to <c>07</c> all give <c>0x01</c>, and <c>0</c> gives no bytes.<br/>
/// All members are thread-safe.
/// </remarks>
/// <example>
/// <code>
/// string text = Base32Sort.Default.FromBytesToString(data);
/// byte[] bytes = Base32Sort.Default.FromStringToByteArray(text); // Empty if text is invalid.
///
/// // To detect invalid input, decode into a buffer.
/// var buffer = new byte[Base32Sort.GetDecodedLength(text.Length)];
/// bool valid = Base32Sort.Default.FromStringToSpan(text, buffer, out int written);
/// </code>
/// </example>
public static class Base32Sort
{
    /// <summary>
    /// The converter to use. Currently the same instance as <see cref="Table"/>.
    /// </summary>
    public static readonly IBase32Converter Default;

    /// <summary>
    /// A simple, slower converter with the same results as <see cref="Table"/>. It exists to test <see cref="Table"/>.
    /// </summary>
    public static readonly IBase32Converter Reference;

    /// <summary>
    /// The fast, table-based converter, which uses SSSE3 or AdvSimd when available.
    /// </summary>
    public static readonly IBase32Converter Table;

    private static readonly char[] Utf16EncodeTable =
    {
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
        'A', 'B', 'C', 'E', 'F', 'G', 'H', 'J', 'K', 'M',
        'N', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
        'Y', 'Z',
    };

    private static readonly byte[] Utf8EncodeTable;
    private static readonly byte[] DecodeTable;

    static Base32Sort()
    {
        // Prepare tables
        Utf8EncodeTable = new byte[Utf16EncodeTable.Length];
        for (var i = 0; i < Utf8EncodeTable.Length; i++)
        {
            Utf8EncodeTable[i] = (byte)Utf16EncodeTable[i];
        }

        // The table is indexed by a whole byte/latin-1 char, so it must hold 256 entries.
        DecodeTable = new byte[byte.MaxValue + 1];
        for (var i = 0; i < DecodeTable.Length; i++)
        {
            DecodeTable[i] = byte.MaxValue;
        }

        byte b = 0;
        foreach (var x in Utf8EncodeTable)
        {
            DecodeTable[x] = b++;
            if (x >= (byte)'A' && x <= (byte)'Z')
            {
                DecodeTable[x - (byte)'A' + (byte)'a'] = DecodeTable[x];
            }
        }

        DecodeTable['I'] = DecodeTable['1']; // I -> 1
        DecodeTable['i'] = DecodeTable['1']; // i -> 1
        DecodeTable['l'] = DecodeTable['1']; // l -> 1
        DecodeTable['O'] = DecodeTable['0']; // O -> 0
        DecodeTable['o'] = DecodeTable['0']; // o -> 0

        Reference = new Base32SortReference(Utf16EncodeTable, Utf8EncodeTable, DecodeTable);
        Table = new Base32SortTable(Utf16EncodeTable, Utf8EncodeTable, DecodeTable);
        Default = Table;
    }

    /// <summary>
    /// Returns the exact number of characters produced by encoding <paramref name="sourceLength"/> bytes.
    /// </summary>
    /// <param name="sourceLength">The number of bytes to encode.</param>
    /// <returns>The encoded length in characters.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="sourceLength"/> is negative, or the result exceeds <see cref="int.MaxValue"/>.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int GetEncodedLength(int sourceLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sourceLength);
        var length = (((long)sourceLength * 8) + 4) / 5;
        if (length > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceLength), "Encoded length exceeds Int32.MaxValue.");
        }

        return (int)length;
    }

    /// <summary>
    /// Returns the exact number of bytes produced by decoding <paramref name="encodedLength"/> characters.
    /// </summary>
    /// <param name="encodedLength">The number of Base32 characters.</param>
    /// <returns>The decoded length in bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="encodedLength"/> is negative.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int GetDecodedLength(int encodedLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(encodedLength);
        return (int)(((long)encodedLength * 5) >> 3);
    }

    /// <summary>
    /// Computes <c>(uint)value % 5</c>. An arithmetic helper of the converters; it is not needed for encoding or decoding.
    /// </summary>
    /// <param name="value">The value, treated as an unsigned 32-bit integer.</param>
    /// <returns>The remainder, from 0 to 4.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int FastMod5(int value)
    {
        if (Environment.Is64BitProcess)
        {
            return Mod5ByMultiplication(value);
        }
        else
        {
            return Mod5ByDivision(value);
        }
    }

    /// <summary>
    /// The 64-bit path of <see cref="FastMod5(int)"/>: computes <c>(uint)value % 5</c> with a 64-bit multiplication.
    /// </summary>
    /// <param name="value">The value to reduce, treated as an unsigned 32-bit integer.</param>
    /// <returns>The remainder, from 0 to 4.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int Mod5ByMultiplication(int value)
    {
        ulong lowbits = ((ulong.MaxValue / 5) + 1) * (uint)value;
        uint highbits = (uint)Math.BigMul(lowbits, 5, out _);
        return (int)highbits;
    }

    /// <summary>
    /// The 32-bit path of <see cref="FastMod5(int)"/>: computes <c>(uint)value % 5</c> with a division.
    /// </summary>
    /// <param name="value">The value to reduce, treated as an unsigned 32-bit integer.</param>
    /// <returns>The remainder, from 0 to 4.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int Mod5ByDivision(int value)
        => (int)((uint)value % 5u);
}

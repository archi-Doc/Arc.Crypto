// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;

namespace Arc.Crypto;

/// <summary>
/// Converts between bytes and hexadecimal strings. Encoding writes lower-case digits; decoding accepts both cases. There is no prefix or separator.
/// </summary>
public static class Hex
{
    /// <summary>
    /// Converts bytes to a lower-case hexadecimal string, such as <c>00ff</c>.
    /// </summary>
    /// <param name="bytes">The bytes to convert.</param>
    /// <returns>A string with two digits per byte.</returns>
    public static string FromBytesToString(ReadOnlySpan<byte> bytes)
        => Convert.ToHexStringLower(bytes); // Vectorized in the BCL, and writes straight into the string.

    /// <summary>
    /// Converts a hexadecimal string to bytes.
    /// </summary>
    /// <param name="hex">The hexadecimal string, upper-case or lower-case, without a prefix or separators. Its length must be even.</param>
    /// <returns>A new array with one byte per two digits.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="hex"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The length of <paramref name="hex"/> is odd.</exception>
    /// <exception cref="FormatException"><paramref name="hex"/> contains a character outside <c>0-9</c>, <c>a-f</c> and <c>A-F</c>.</exception>
    public static byte[] FromStringToByteArray(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        if ((hex.Length & 1) != 0)
        {
            throw new ArgumentException($"The length of {nameof(hex)} must be even.", nameof(hex));
        }

        return Convert.FromHexString(hex); // Vectorized in the BCL, and validates every digit.
    }
}

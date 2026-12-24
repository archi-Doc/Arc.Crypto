// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;

namespace Arc.Crypto;

/// <summary>
/// Encodes and decodes sortable Base32 text as UTF-8 bytes, UTF-16 characters or strings. Get an instance from <see cref="Base32Sort.Default"/>.
/// </summary>
/// <remarks>
/// See <see cref="Base32Sort"/> for the alphabet and the decoding rules. Implementations are thread-safe.
/// </remarks>
public interface IBase32Converter
{
    /// <summary>
    /// Encodes bytes to Base32 text and writes it as UTF-8 bytes.
    /// </summary>
    /// <param name="source">The bytes to encode.</param>
    /// <param name="destination">A buffer of at least <see cref="Base32Sort.GetEncodedLength(int)"/>(<c>source.Length</c>) bytes.</param>
    /// <param name="written">The number of bytes written, or 0 on failure.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if <paramref name="destination"/> is too small, in which case nothing is written.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The encoded length exceeds <see cref="int.MaxValue"/>.</exception>
    public bool FromBytesToSpan(ReadOnlySpan<byte> source, Span<byte> destination, out int written);

    /// <summary>
    /// Encodes bytes to Base32 text and writes it as UTF-16 characters.
    /// </summary>
    /// <param name="source">The bytes to encode.</param>
    /// <param name="destination">A buffer of at least <see cref="Base32Sort.GetEncodedLength(int)"/>(<c>source.Length</c>) characters.</param>
    /// <param name="written">The number of characters written, or 0 on failure.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if <paramref name="destination"/> is too small, in which case nothing is written.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The encoded length exceeds <see cref="int.MaxValue"/>.</exception>
    public bool FromBytesToSpan(ReadOnlySpan<byte> source, Span<char> destination, out int written);

    /// <summary>
    /// Encodes bytes to Base32 text as UTF-8 bytes.
    /// </summary>
    /// <param name="source">The bytes to encode.</param>
    /// <returns>A new array that contains the text as UTF-8 bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The encoded length exceeds <see cref="int.MaxValue"/>.</exception>
    public byte[] FromBytesToUtf8(ReadOnlySpan<byte> source);

    /// <summary>
    /// Encodes bytes to a Base32 string.
    /// </summary>
    /// <param name="source">The bytes to encode.</param>
    /// <returns>The encoded string.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The encoded length exceeds <see cref="int.MaxValue"/>.</exception>
    public string FromBytesToString(ReadOnlySpan<byte> source);

    /// <summary>
    /// Decodes Base32 text given as UTF-8 bytes.
    /// </summary>
    /// <param name="base32">The Base32 text as UTF-8 bytes.</param>
    /// <param name="destination">A buffer of at least <see cref="Base32Sort.GetDecodedLength(int)"/>(<c>base32.Length</c>) bytes.</param>
    /// <param name="written">The number of bytes written, or 0 on failure.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if <paramref name="destination"/> is too small (nothing is written)
    /// or <paramref name="base32"/> contains an invalid character (<paramref name="destination"/> may be partially written).</returns>
    /// <remarks>
    /// Trailing bits that do not complete a byte are ignored (see <see cref="Base32Sort"/>).
    /// </remarks>
    public bool FromUtf8ToSpan(ReadOnlySpan<byte> base32, Span<byte> destination, out int written);

    /// <summary>
    /// Decodes Base32 text given as a string or UTF-16 characters.
    /// </summary>
    /// <param name="base32">The Base32 text.</param>
    /// <param name="destination">A buffer of at least <see cref="Base32Sort.GetDecodedLength(int)"/>(<c>base32.Length</c>) bytes.</param>
    /// <param name="written">The number of bytes written, or 0 on failure.</param>
    /// <returns><see langword="true"/> on success; <see langword="false"/> if <paramref name="destination"/> is too small (nothing is written)
    /// or <paramref name="base32"/> contains an invalid character (<paramref name="destination"/> may be partially written).</returns>
    /// <remarks>
    /// Trailing bits that do not complete a byte are ignored (see <see cref="Base32Sort"/>).
    /// </remarks>
    public bool FromStringToSpan(ReadOnlySpan<char> base32, Span<byte> destination, out int written);

    /// <summary>
    /// Decodes Base32 text given as UTF-8 bytes. It does not throw on invalid input.
    /// </summary>
    /// <param name="base32">The Base32 text as UTF-8 bytes.</param>
    /// <returns>A new array that contains the decoded bytes, or an empty array if <paramref name="base32"/> contains an invalid character.
    /// Empty input also gives an empty array; to tell the cases apart, use <see cref="FromUtf8ToSpan(ReadOnlySpan{byte}, Span{byte}, out int)"/>.</returns>
    /// <remarks>
    /// Trailing bits that do not complete a byte are ignored (see <see cref="Base32Sort"/>).
    /// </remarks>
    public byte[] FromUtf8ToByteArray(ReadOnlySpan<byte> base32);

    /// <summary>
    /// Decodes Base32 text given as a string or UTF-16 characters. It does not throw on invalid input.
    /// </summary>
    /// <param name="base32">The Base32 text.</param>
    /// <returns>A new array that contains the decoded bytes, or an empty array if <paramref name="base32"/> contains an invalid character.
    /// Empty input also gives an empty array; to tell the cases apart, use <see cref="FromStringToSpan(ReadOnlySpan{char}, Span{byte}, out int)"/>.</returns>
    /// <remarks>
    /// Trailing bits that do not complete a byte are ignored (see <see cref="Base32Sort"/>).
    /// </remarks>
    public byte[] FromStringToByteArray(ReadOnlySpan<char> base32);
}

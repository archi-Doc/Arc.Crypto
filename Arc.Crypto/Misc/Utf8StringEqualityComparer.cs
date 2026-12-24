// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// Compares byte arrays, typically UTF-8 text, by content, so that they can be used as dictionary keys. It supports lookups with a <see cref="ReadOnlySpan{T}"/>, without allocation.
/// </summary>
/// <remarks>
/// Thread-safe. The comparison is ordinal: no case folding or Unicode normalization.<br/>
/// Hash codes are XXH3 values with a random seed per process. They differ between processes, so do not store them.<br/>
/// Do not modify an array while it is a dictionary key.
/// </remarks>
/// <example>
/// <code>
/// var dictionary = new Dictionary&lt;byte[], int&gt;(Utf8StringEqualityComparer.Default);
/// dictionary["key"u8.ToArray()] = 1;
///
/// var lookup = dictionary.GetAlternateLookup&lt;ReadOnlySpan&lt;byte&gt;&gt;();
/// bool found = lookup.TryGetValue("key"u8, out int value);
/// </code>
/// </example>
public sealed class Utf8StringEqualityComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
{
    // Shared by the array and span overloads so that both produce the same hash for the same content.
    private static readonly long Seed = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(sizeof(long)));
    private static readonly byte[] Secret = XxHash3.CreateSecret(Seed); // Avoids deriving the secret on every hash of a key over 240 bytes.

    /// <summary>
    /// Gets the shared instance. Pass it to the constructor of a dictionary or set.
    /// </summary>
    public static IEqualityComparer<byte[]> Default { get; } = new Utf8StringEqualityComparer();

    /// <summary>
    /// Determines whether two byte arrays have the same content.
    /// </summary>
    /// <param name="x">The first array.</param>
    /// <param name="y">The second array.</param>
    /// <returns><see langword="true"/> if both are <see langword="null"/> or have the same content; otherwise, <see langword="false"/>.</returns>
    public bool Equals(byte[]? x, byte[]? y)
    {
        if (x is null && y is null)
        {
            return true;
        }

        if (x is null || y is null)
        {
            return false;
        }

        return x.AsSpan().SequenceEqual(y);
    }

    /// <summary>
    /// Returns a hash code for the content of a byte array.
    /// </summary>
    /// <param name="obj">The array.</param>
    /// <returns>A hash code, equal to that of <see cref="GetHashCode(ReadOnlySpan{byte})"/> for the same bytes.</returns>
    public int GetHashCode([DisallowNull] byte[] obj)
        => unchecked((int)XxHash3.Hash64(obj.AsSpan(), Seed, Secret));

    /// <summary>
    /// Copies a span into a new array. A dictionary calls it when a key is added through a span lookup.
    /// </summary>
    /// <param name="alternate">The bytes to copy.</param>
    /// <returns>A new array that contains the bytes.</returns>
    public byte[] Create(ReadOnlySpan<byte> alternate)
        => alternate.ToArray();

    /// <summary>
    /// Determines whether a span and a byte array have the same content.
    /// </summary>
    /// <param name="alternate">The span.</param>
    /// <param name="other">The array.</param>
    /// <returns><see langword="true"/> if <paramref name="other"/> is not <see langword="null"/> and has the same content as <paramref name="alternate"/>; otherwise, <see langword="false"/>.</returns>
    public bool Equals(ReadOnlySpan<byte> alternate, byte[] other)
        => other is not null && other.AsSpan().SequenceEqual(alternate);

    /// <summary>
    /// Returns a hash code for the content of a span.
    /// </summary>
    /// <param name="alternate">The span.</param>
    /// <returns>A hash code, equal to that of <see cref="GetHashCode(byte[])"/> for the same bytes.</returns>
    public int GetHashCode(ReadOnlySpan<byte> alternate)
        => unchecked((int)XxHash3.Hash64(alternate, Seed, Secret));
}

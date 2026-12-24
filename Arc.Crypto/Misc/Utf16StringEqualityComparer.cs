// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// Compares character arrays by content, so that they can be used as dictionary keys. It supports lookups with a <see cref="ReadOnlySpan{T}"/>, without allocation.
/// </summary>
/// <remarks>
/// Thread-safe. The comparison is ordinal: no case folding or Unicode normalization. For <see cref="string"/> keys, use <see cref="StringComparer.Ordinal"/>.<br/>
/// Hash codes are XXH3 values with a random seed per process. They differ between processes, so do not store them.<br/>
/// Do not modify an array while it is a dictionary key.
/// </remarks>
/// <example>
/// <code>
/// var dictionary = new Dictionary&lt;char[], int&gt;(Utf16StringEqualityComparer.Default);
/// dictionary["key".ToCharArray()] = 1;
///
/// var lookup = dictionary.GetAlternateLookup&lt;ReadOnlySpan&lt;char&gt;&gt;();
/// bool found = lookup.TryGetValue("key", out int value);
/// </code>
/// </example>
public sealed class Utf16StringEqualityComparer : IEqualityComparer<char[]>, IAlternateEqualityComparer<ReadOnlySpan<char>, char[]>
{
    // Shared by the array and span overloads so that both produce the same hash for the same content.
    private static readonly long Seed = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(sizeof(long)));
    private static readonly byte[] Secret = XxHash3.CreateSecret(Seed); // Avoids deriving the secret on every hash of a key over 240 bytes.

    /// <summary>
    /// Gets the shared instance. Pass it to the constructor of a dictionary or set.
    /// </summary>
    public static IEqualityComparer<char[]> Default { get; } = new Utf16StringEqualityComparer();

    /// <summary>
    /// Determines whether two character arrays have the same content.
    /// </summary>
    /// <param name="x">The first array.</param>
    /// <param name="y">The second array.</param>
    /// <returns><see langword="true"/> if both are <see langword="null"/> or have the same content; otherwise, <see langword="false"/>.</returns>
    public bool Equals(char[]? x, char[]? y)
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
    /// Returns a hash code for the content of a character array.
    /// </summary>
    /// <param name="obj">The array.</param>
    /// <returns>A hash code, equal to that of <see cref="GetHashCode(ReadOnlySpan{char})"/> for the same characters.</returns>
    public int GetHashCode([DisallowNull] char[] obj)
        => unchecked((int)XxHash3.Hash64(MemoryMarshal.AsBytes(obj.AsSpan()), Seed, Secret));

    /// <summary>
    /// Copies a span into a new array. A dictionary calls it when a key is added through a span lookup.
    /// </summary>
    /// <param name="alternate">The characters to copy.</param>
    /// <returns>A new array that contains the characters.</returns>
    public char[] Create(ReadOnlySpan<char> alternate)
        => alternate.ToArray();

    /// <summary>
    /// Determines whether a span and a character array have the same content.
    /// </summary>
    /// <param name="alternate">The span.</param>
    /// <param name="other">The array.</param>
    /// <returns><see langword="true"/> if <paramref name="other"/> is not <see langword="null"/> and has the same content as <paramref name="alternate"/>; otherwise, <see langword="false"/>.</returns>
    public bool Equals(ReadOnlySpan<char> alternate, char[] other)
        => other is not null && other.AsSpan().SequenceEqual(alternate);

    /// <summary>
    /// Returns a hash code for the content of a span.
    /// </summary>
    /// <param name="alternate">The span.</param>
    /// <returns>A hash code, equal to that of <see cref="GetHashCode(char[])"/> for the same characters.</returns>
    public int GetHashCode(ReadOnlySpan<char> alternate)
        => unchecked((int)XxHash3.Hash64(MemoryMarshal.AsBytes(alternate), Seed, Secret));
}

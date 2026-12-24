// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;

namespace Arc.Crypto;

/// <summary>
/// Common interface of the hash classes, with one-shot (<c>GetHash</c>) and incremental (<c>HashInitialize</c>, <c>HashUpdate</c>, <c>HashFinal</c>) methods.<br/>
/// Use it when the algorithm is chosen at run time; otherwise, the static methods (such as <see cref="Sha2Helper"/> and <see cref="XxHash64"/>.<c>Hash64</c>) are simpler and avoid allocation.
/// </summary>
/// <remarks>
/// Implementations: <see cref="Sha1"/>, <see cref="Sha2_256"/>, <see cref="Sha2_384"/>, <see cref="Sha2_512"/>, <see cref="Sha3_256"/>, <see cref="Sha3_384"/>, <see cref="Sha3_512"/>,
/// <see cref="Crc32"/>, <see cref="Adler32"/>, <see cref="XxHash32"/> and <see cref="XxHash64"/>. The SHA-1 and SHA-2 classes must be disposed.<br/>
/// Byte order of the result: the SHA classes return the standard digest; the others return the value in native byte order (little-endian on common platforms).<br/>
/// <c>HashFinal</c> resets the state in the SHA classes and <see cref="Crc32"/>, but not in <see cref="Adler32"/>, <see cref="XxHash32"/> and <see cref="XxHash64"/>. Call <c>HashInitialize</c> before every calculation to be independent of this difference.<br/>
/// Instances are not thread-safe.
/// </remarks>
/// <example>
/// <code>
/// IHash hash = new Sha3_256();
/// hash.HashInitialize();
/// hash.HashUpdate(part1);
/// hash.HashUpdate(part2);
/// byte[] digest = hash.HashFinal(); // Same as hash.GetHash(part1 + part2).
/// </code>
/// </example>
public interface IHash
{
    /// <summary>
    /// Gets the algorithm name, such as "CRC-32", "SHA2-256" or "SHA3-256".
    /// </summary>
    string HashName { get; }

    /// <summary>
    /// Gets the hash size in bits, such as 32 or 256. Divide it by 8 to get the size in bytes.
    /// </summary>
    uint HashBits { get; }

    /// <summary>
    /// Gets a value indicating whether the algorithm is a cryptographic hash. It is <see langword="true"/> for the SHA classes, including SHA-1.
    /// </summary>
    bool IsCryptographic { get; }

    /// <summary>
    /// Computes the hash of the given data in one call.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>A new array that contains the hash.</returns>
    /// <remarks>
    /// The implementations in this library do not disturb an incremental calculation in progress.
    /// </remarks>
    byte[] GetHash(ReadOnlySpan<byte> input);

    /// <summary>
    /// Computes the hash of a part of an array in one call.
    /// </summary>
    /// <param name="input">The array that contains the data.</param>
    /// <param name="inputOffset">The offset of the first byte to hash.</param>
    /// <param name="inputCount">The number of bytes to hash.</param>
    /// <returns>A new array that contains the hash.</returns>
    /// <remarks>
    /// The implementations in this library do not disturb an incremental calculation in progress.
    /// </remarks>
    byte[] GetHash(byte[] input, int inputOffset, int inputCount);

    /// <summary>
    /// Starts a new incremental calculation and discards any data appended before.
    /// </summary>
    void HashInitialize();

    /// <summary>
    /// Appends data to the incremental calculation. It can be called any number of times.
    /// </summary>
    /// <param name="input">The data to append.</param>
    void HashUpdate(ReadOnlySpan<byte> input);

    /// <summary>
    /// Appends a part of an array to the incremental calculation. It can be called any number of times.
    /// </summary>
    /// <param name="input">The array that contains the data.</param>
    /// <param name="inputOffset">The offset of the first byte to append.</param>
    /// <param name="inputCount">The number of bytes to append.</param>
    void HashUpdate(byte[] input, int inputOffset, int inputCount);

    /// <summary>
    /// Returns the hash of all data appended since <see cref="HashInitialize"/>. Whether the state is then reset depends on the implementation;
    /// call <see cref="HashInitialize"/> before the next calculation.
    /// </summary>
    /// <returns>A new array that contains the hash.</returns>
    byte[] HashFinal();
}

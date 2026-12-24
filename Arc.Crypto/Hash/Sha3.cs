// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Runtime.CompilerServices;

#pragma warning disable SA1402 // File may only contain a single type
#pragma warning disable SA1649 // File name should match first type name

namespace Arc.Crypto;

/// <summary>
/// SHA3-256 (32-byte digest) as an <see cref="IHash"/>, implemented in managed code. For one-shot hashing, <see cref="Sha3Helper.Get256Span"/> avoids allocation.
/// </summary>
public class Sha3_256 : Sha3
{
    /// <summary>
    /// The digest size in bytes (32).
    /// </summary>
    public const int HashLength = 32;

    /// <summary>
    /// Computes the hash of the given data in one call, as four 64-bit words. It does not disturb an incremental calculation in progress.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <returns>The digest bytes read as four 64-bit words in native byte order.</returns>
    public (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3) GetHashUInt64(ReadOnlySpan<byte> input)
        => Sha3Helper.Get256UInt64(input);

    /// <summary>
    /// Computes the hash of a part of an array in one call, as four 64-bit words. It does not disturb an incremental calculation in progress.
    /// </summary>
    /// <param name="input">The array that contains the data.</param>
    /// <param name="inputOffset">The offset of the first byte to hash.</param>
    /// <param name="inputCount">The number of bytes to hash.</param>
    /// <returns>The digest bytes read as four 64-bit words in native byte order.</returns>
    public (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3) GetHashUInt64(byte[] input, int inputOffset, int inputCount)
        => Sha3Helper.Get256UInt64(input.AsSpan(inputOffset, inputCount));

    /// <summary>
    /// Completes the incremental calculation, returns the result as four 64-bit words, and resets the state.
    /// </summary>
    /// <returns>The digest bytes read as four 64-bit words in native byte order.</returns>
    public (ulong Hash0, ulong Hash1, ulong Hash2, ulong Hash3) HashFinalUInt64()
    {
        var state = this.Squeeze();
        var result = (state[0], state[1], state[2], state[3]);
        this.HashInitialize();
        return result;
    }

    /// <inheritdoc/>
    public override string HashName => "SHA3-256";

    /// <inheritdoc/>
    public override uint HashBits => 256;

    /// <inheritdoc/>
    public override bool IsCryptographic => true;
}

/// <summary>
/// SHA3-384 (48-byte digest) as an <see cref="IHash"/>, implemented in managed code. For one-shot hashing, <see cref="Sha3Helper.Get384Span"/> avoids allocation.
/// </summary>
public class Sha3_384 : Sha3
{
    /// <summary>
    /// The digest size in bytes (48).
    /// </summary>
    public const int HashLength = 48;

    /// <inheritdoc/>
    public override string HashName => "SHA3-384";

    /// <inheritdoc/>
    public override uint HashBits => 384;

    /// <inheritdoc/>
    public override bool IsCryptographic => true;
}

/// <summary>
/// SHA3-512 (64-byte digest) as an <see cref="IHash"/>, implemented in managed code. For one-shot hashing, <see cref="Sha3Helper.Get512Span"/> avoids allocation.
/// </summary>
public class Sha3_512 : Sha3
{
    /// <summary>
    /// The digest size in bytes (64).
    /// </summary>
    public const int HashLength = 64;

    /// <inheritdoc/>
    public override string HashName => "SHA3-512";

    /// <inheritdoc/>
    public override uint HashBits => 512;

    /// <inheritdoc/>
    public override bool IsCryptographic => true;
}

/// <summary>
/// Base class of <see cref="Sha3_256"/>, <see cref="Sha3_384"/> and <see cref="Sha3_512"/>.
/// </summary>
/// <remarks>
/// <c>GetHash</c> does not disturb an incremental calculation in progress, and <c>HashFinal</c> resets the state. Instances hold no native resources and are not thread-safe.
/// </remarks>
public abstract class Sha3 : IHash
{
    private readonly ulong[] state = new ulong[KeccakSpongeStruct.StateLength];
    private int statePosition;

    /// <inheritdoc/>
    public virtual string HashName => "SHA3 Wrapper";

    /// <inheritdoc/>
    public virtual uint HashBits => 0;

    /// <summary>
    /// Gets the digest size in bytes, such as 32 or 64.
    /// </summary>
    public virtual uint HashBytes => this.HashBits / 8;

    /// <inheritdoc/>
    public virtual bool IsCryptographic => false;

    /// <inheritdoc/>
    public byte[] GetHash(ReadOnlySpan<byte> input)
    {
        var output = new byte[this.HashBytes];
        this.GetHash(input, output);
        return output;
    }

    /// <inheritdoc/>
    public byte[] GetHash(byte[] input, int inputOffset, int inputCount)
        => this.GetHash(input.AsSpan(inputOffset, inputCount));

    /// <summary>
    /// Computes the hash of the given data in one call and writes it to <paramref name="output"/>, without allocation. It does not disturb an incremental calculation in progress.
    /// </summary>
    /// <param name="input">The data to hash.</param>
    /// <param name="output">A buffer of at least <see cref="HashBytes"/> bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="output"/> is too small.</exception>
    [SkipLocalsInit]
    public void GetHash(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<ulong> state = stackalloc ulong[KeccakSpongeStruct.StateLength];
        var sponge = new KeccakSpongeStruct((int)this.HashBits, state);
        sponge.Absorb(input);
        sponge.SqueezeTo(output);
    }

    /// <inheritdoc/>
    public byte[] HashFinal()
    {
        var output = new byte[this.HashBytes];
        this.HashFinal(output);
        return output;
    }

    /// <summary>
    /// Completes the incremental calculation, writes the result to <paramref name="output"/>, and resets the state.
    /// </summary>
    /// <param name="output">A buffer of at least <see cref="HashBytes"/> bytes. Trailing bytes are unchanged.</param>
    /// <exception cref="ArgumentException"><paramref name="output"/> is too small; the state is left unchanged.</exception>
    public void HashFinal(Span<byte> output)
    {
        var sponge = new KeccakSpongeStruct((int)this.HashBits, this.state, this.statePosition);
        sponge.SqueezeTo(output);
        this.HashInitialize();
    }

    /// <inheritdoc/>
    public void HashInitialize()
    {
        Array.Clear(this.state);
        this.statePosition = 0;
    }

    /// <inheritdoc/>
    public void HashUpdate(ReadOnlySpan<byte> input)
    {
        var sponge = new KeccakSpongeStruct((int)this.HashBits, this.state, this.statePosition);
        sponge.Absorb(input);
        this.statePosition = sponge.StatePosition;
    }

    /// <inheritdoc/>
    public void HashUpdate(byte[] input, int inputOffset, int inputCount)
        => this.HashUpdate(input.AsSpan(inputOffset, inputCount));

    /// <summary>
    /// Pads and permutes the incremental state; the caller reads the hash words and then reinitializes.
    /// </summary>
    /// <returns>The sponge state, whose leading words hold the hash.</returns>
    private protected ReadOnlySpan<ulong> Squeeze()
    {
        var sponge = new KeccakSpongeStruct((int)this.HashBits, this.state, this.statePosition);
        sponge.Squeeze();
        return this.state;
    }
}

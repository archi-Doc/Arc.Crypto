// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Arc.Crypto;

/// <summary>
/// A thread-safe random number pool. It serializes calls to a generator with a lock and buffers the output, so small requests are fast.<br/>
/// <see cref="Default"/> is the normal choice for random numbers: cryptographically secure and usable from any thread.
/// </summary>
/// <remarks>
/// Shared instances: <see cref="Default"/> (same as <see cref="Aegis"/>), <see cref="SystemRng"/> and <see cref="Libsodium"/> are cryptographically secure; <see cref="Xoshiro"/> is not. Each is created on first use.<br/>
/// All methods of <see cref="RandomUInt64Base"/> are available, such as <see cref="RandomUInt64Base.NextInt32(int, int)"/> and <see cref="RandomUInt64Base.NextDouble"/>.<br/>
/// Do not use a generator directly after it has been wrapped in a vault.<br/>
/// Bytes that have been returned stay in the internal buffer until it is refilled. For long-lived secret keys that must not leave such a copy, use
/// <see cref="CryptoRandom.NextBytes(Span{byte})"/> or <see cref="RandomNumberGenerator.Fill(Span{byte})"/>.
/// </remarks>
/// <example>
/// <code>
/// var nonce = new byte[Aegis256.NonceSize];
/// RandomVault.Default.NextBytes(nonce);
/// int index = RandomVault.Default.NextInt32(0, 100); // 0 to 99.
///
/// // Make any generator thread-safe.
/// var vault = new RandomVault(new MersenneTwister(42).NextBytes);
/// ulong value = vault.NextUInt64();
/// </code>
/// </example>
public class RandomVault : RandomUInt64Base
{
    private const int DefaultBufferSize = 4096;
    private const int DefaultSkipVaultThreshold = 256;

    /// <summary>
    /// Gets the default shared pool, which is cryptographically secure. It is the same instance as <see cref="Aegis"/>.
    /// </summary>
    public static RandomVault Default => Aegis;

    /// <summary>
    /// Gets the shared pool based on <see cref="AegisRandom"/>, which is cryptographically secure.
    /// </summary>
    public static RandomVault Aegis => AegisHolder.Instance;

    /// <summary>
    /// Gets the shared pool based on a randomly seeded <see cref="Xoshiro256StarStar"/>. It is fast but NOT cryptographically secure: never use it for keys, nonces, tokens or other secrets.
    /// </summary>
    public static RandomVault Xoshiro => XoshiroHolder.Instance;

    /// <summary>
    /// Gets the shared pool based on the operating-system generator (<see cref="RandomNumberGenerator.Fill(Span{byte})"/>), which is cryptographically secure.
    /// </summary>
    public static RandomVault SystemRng => SystemRngHolder.Instance;

    /// <summary>
    /// Gets the shared pool based on Libsodium (<see cref="CryptoRandom.NextBytes(Span{byte})"/>), which is cryptographically secure.
    /// </summary>
    public static RandomVault Libsodium => LibsodiumHolder.Instance;

    /// <summary>
    /// Initializes a new instance of the <see cref="RandomVault"/> class that draws from the specified generator. The pool is as secure as the generator.
    /// </summary>
    /// <param name="nextBytes">A method that fills the entire span with random bytes, such as <c>generator.NextBytes</c>. It does not have to be thread-safe.</param>
    /// <param name="skipVaultThreshold">Requests that still need more than this many bytes after the buffered bytes are used are filled directly by <paramref name="nextBytes"/>.
    /// The default is 256, and larger values than <see cref="BufferSize"/> have the same effect as <see cref="BufferSize"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="nextBytes"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="skipVaultThreshold"/> is negative.</exception>
    public RandomVault(Action<Span<byte>> nextBytes, int skipVaultThreshold = DefaultSkipVaultThreshold)
    {
        ArgumentNullException.ThrowIfNull(nextBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(skipVaultThreshold);
        this.nextBytesFunc = nextBytes;
        this.BufferSize = DefaultBufferSize;
        this.buffer = new byte[this.BufferSize];
        this.skipVaultThreshold = Math.Min(skipVaultThreshold, this.BufferSize);
    }

    /// <summary>
    /// Returns a random integer in [0, 2^64-1]. Thread-safe.
    /// </summary>
    /// <returns>A 64-bit unsigned integer; every value is possible.</returns>
    public override ulong NextUInt64()
    {
        using (this.lockObject.EnterScope())
        {
            if (this.remaining >= sizeof(ulong))
            {
                var value = MemoryMarshal.Read<ulong>(this.buffer.AsSpan(this.position));
                this.remaining -= sizeof(ulong);
                return value;
            }
            else
            {
                Span<byte> tmp = stackalloc byte[sizeof(ulong)];
                var a = this.remaining;
                var b = sizeof(ulong) - this.remaining;
                this.buffer.AsSpan(this.position, a).CopyTo(tmp);

                this.PrepareBuffer();
                this.buffer.AsSpan(this.position, b).CopyTo(tmp.Slice(a));
                this.remaining -= b;

                return MemoryMarshal.Read<ulong>(tmp);
            }
        }
    }

    /// <summary>
    /// Fills the span with random bytes. Thread-safe.
    /// </summary>
    /// <param name="destination">The span to fill. It may be empty.</param>
    public override void NextBytes(Span<byte> destination)
    {
        if (destination.IsEmpty)
        {
            return;
        }

        using (this.lockObject.EnterScope())
        {
            // First, attempt to consume the prepared buffer.
            var n = Math.Min(destination.Length, this.remaining);
            if (n > 0)
            {
                this.buffer.AsSpan(this.position, n).CopyTo(destination);
                this.remaining -= n;
                destination = destination.Slice(n);
            }

            if (destination.Length == 0)
            {
                return;
            }

            if (destination.Length > this.skipVaultThreshold)
            {// If it is above the threshold, use the underlying function.
                this.nextBytesFunc(destination);
                // this.PrepareBuffer();
            }
            else
            {// For other cases, prepare the buffer first and then copy (it is ensured that destination.Length is less than or equal to skipVaultThreshold/BufferSize).
                this.PrepareBuffer();
                this.buffer.AsSpan(0, destination.Length).CopyTo(destination);
                this.remaining -= destination.Length;
            }
        }
    }

    /// <summary>
    /// Prepares the buffer by filling it with random bytes.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void PrepareBuffer()
    {
        this.nextBytesFunc(this.buffer);
        this.remaining = this.BufferSize;
    }

    /// <summary>
    /// Gets the size of the internal buffer in bytes (4096).
    /// </summary>
    public int BufferSize { get; }

    private readonly Action<Span<byte>> nextBytesFunc;
    private readonly int skipVaultThreshold;
    private readonly Lock lockObject = new();
    private readonly byte[] buffer;
    private int remaining;

    private int position => this.BufferSize - this.remaining;

    // Each shared vault is created on first use; the type initializer of its holder runs exactly once.
    private static class AegisHolder
    {
        internal static readonly RandomVault Instance = new(new AegisRandom().NextBytes, 16);
    }

    private static class XoshiroHolder
    {
        internal static readonly RandomVault Instance = new(new Xoshiro256StarStar().NextBytes, 16);
    }

    private static class SystemRngHolder
    {
        internal static readonly RandomVault Instance = new(RandomNumberGenerator.Fill);
    }

    private static class LibsodiumHolder
    {
        internal static readonly RandomVault Instance = new(CryptoRandom.NextBytes);
    }
}

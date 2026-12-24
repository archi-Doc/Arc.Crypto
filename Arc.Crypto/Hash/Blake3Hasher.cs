// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Unicode;

namespace Arc.Crypto;

/// <summary>
/// Incremental BLAKE3 with support for keyed hashing (MAC), key derivation and output of any length.
/// </summary>
/// <remarks>
/// Create an instance with <see cref="New"/>, <see cref="NewKeyed"/> or <see cref="NewDeriveKey(string)"/>, call <see cref="Update(ReadOnlySpan{byte})"/> any number of times, then call <see cref="FinalizeHash()"/>.<br/>
/// The instance owns native memory: dispose it exactly once. It is a struct, so do not copy an initialized instance (for example, by passing it by value); copies share the same native state.
/// A <c>default(Blake3Hasher)</c> or disposed instance throws <see cref="NullReferenceException"/>.<br/>
/// Finalizing does not change the state; call <see cref="Reset"/> before hashing other data. Not thread-safe.<br/>
/// To hash data that is in memory as a whole, <see cref="Blake3"/> is simpler.
/// </remarks>
/// <example>
/// <code>
/// using var hasher = Blake3Hasher.New();
/// hasher.Update(part1);
/// hasher.Update(part2);
/// var digest = new byte[Blake3.HashLength];
/// hasher.FinalizeHash(digest);
///
/// // Derive a 64-byte key from high-entropy key material (not from a password).
/// using var kdf = Blake3Hasher.NewDeriveKey("MyApp 2026-01-01 session key");
/// kdf.Update(keyMaterial);
/// var sessionKey = new byte[64];
/// kdf.FinalizeHash(sessionKey);
/// </code>
/// </example>
public unsafe struct Blake3Hasher : IDisposable
{
    private const int ContextStackSize = 256;

    /// <summary>
    /// Encodes derivation contexts; it throws instead of replacing unpaired surrogates, so distinct contexts never collapse into one.
    /// </summary>
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Creates a hasher for regular hashing. The results are the same as those of <see cref="Blake3"/>.
    /// </summary>
    /// <returns>A new hasher. Dispose it after use.</returns>
    public static Blake3Hasher New()
    {
        return new Blake3Hasher(Blake3Interops.blake3_new());
    }

    /// <summary>
    /// Creates a hasher for keyed hashing, which can be used as a message authentication code (MAC).
    /// </summary>
    /// <param name="key">The secret key (exactly 32 bytes).</param>
    /// <returns>A new hasher. Dispose it after use.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The size of <paramref name="key"/> is not 32 bytes.</exception>
    public static Blake3Hasher NewKeyed(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentOutOfRangeException(nameof(key), "Expecting the key to be 32 bytes");
        }

        fixed (void* ptr = key)
        {
            return new Blake3Hasher(Blake3Interops.blake3_new_keyed(ptr));
        }
    }

    /// <summary>
    /// Creates a hasher for key derivation. Append the secret key material with <see cref="Update(ReadOnlySpan{byte})"/>, then get the derived key with <see cref="FinalizeHash(Span{byte})"/>.
    /// </summary>
    /// <param name="context">A public, hard-coded string that is unique to the application and purpose, such as "MyApp 2026-01-01 session key". Do not put secrets or variable data in it.</param>
    /// <returns>A new hasher. Dispose it after use.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="context"/> contains an unpaired surrogate.</exception>
    /// <remarks>
    /// The key material must already have high entropy. To derive a key from a password, use <see cref="CryptoPasswordHash"/>.
    /// </remarks>
    public static Blake3Hasher NewDeriveKey(string context)
    {
        ArgumentNullException.ThrowIfNull(context);
        int length;
        try
        {
            length = StrictUtf8.GetByteCount(context);
        }
        catch (EncoderFallbackException ex)
        {
            throw new ArgumentException("The context must not contain unpaired surrogates.", nameof(context), ex);
        }

        byte[]? rented = null;
        Span<byte> buffer = length <= ContextStackSize ? stackalloc byte[ContextStackSize] : (rented = ArrayPool<byte>.Shared.Rent(length));
        try
        {
            var written = StrictUtf8.GetBytes(context, buffer);
            return NewDeriveKeyCore(buffer[..written]);
        }
        finally
        {
            if (rented is not null)
            {// The context is public, so the buffer is not cleared.
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>
    /// Creates a hasher for key derivation with a UTF-8 context. It is equivalent to <see cref="NewDeriveKey(string)"/> with the same text.
    /// </summary>
    /// <param name="utf8Context">The context as UTF-8 bytes: public, hard-coded, and unique to the application and purpose. Do not put secrets or variable data in it.</param>
    /// <returns>A new hasher. Dispose it after use.</returns>
    /// <exception cref="ArgumentException"><paramref name="utf8Context"/> is not valid UTF-8.</exception>
    /// <remarks>
    /// The key material must already have high entropy. To derive a key from a password, use <see cref="CryptoPasswordHash"/>.
    /// </remarks>
    public static Blake3Hasher NewDeriveKey(ReadOnlySpan<byte> utf8Context)
    {
        if (!Utf8.IsValid(utf8Context))
        {// The native side would replace invalid sequences with U+FFFD, merging distinct contexts.
            throw new ArgumentException("The context must be valid UTF-8.", nameof(utf8Context));
        }

        return NewDeriveKeyCore(utf8Context);
    }

    #region FieldAndProperty

    private void* hasher;

    #endregion

    /// <summary>
    /// Initializes a new instance of the <see cref="Blake3Hasher"/> struct.<br/>
    /// This constructor is not supported; use <see cref="New()"/> instead.
    /// </summary>
    [Obsolete("Use New() to create a new instance of Blake3Hasher", true)]
    public Blake3Hasher()
    {
    }

    private Blake3Hasher(void* hasher)
    {
        this.hasher = hasher;
    }

    /// <summary>
    /// Releases the native state. Calling it again on the same instance has no effect, but disposing a copy releases the same memory twice.
    /// </summary>
    public void Dispose()
    {
        if (this.hasher != null)
        {
            Blake3Interops.blake3_delete(this.hasher);
        }

        this.hasher = null;
    }

    /// <summary>
    /// Discards the appended data, so that the instance can hash other data. The key or derivation context is kept.
    /// </summary>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    public void Reset()
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        Blake3Interops.blake3_reset(this.hasher);
    }

    /// <summary>
    /// Appends data to the hash. It can be called any number of times.
    /// </summary>
    /// <param name="data">The data to append. It may be empty.</param>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// Runs on the calling thread. For best speed, append at least 16 KiB per call. For very large data, see <see cref="UpdateParallel(ReadOnlySpan{byte})"/>.
    /// </remarks>
    public void Update(scoped ReadOnlySpan<byte> data)
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        fixed (void* ptr = data)
        {
            FastUpdate(this.hasher, ptr, (nuint)data.Length);
        }
    }

    /// <summary>
    /// Appends the raw memory of <paramref name="data"/> to the hash. It can be called any number of times.
    /// </summary>
    /// <typeparam name="T">The unmanaged element type.</typeparam>
    /// <param name="data">The elements to append.</param>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// The hash depends on the native byte order and on any padding bytes in <typeparamref name="T"/>, so it may differ between platforms.
    /// </remarks>
    public void Update<T>(scoped ReadOnlySpan<T> data)
        where T : unmanaged
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        fixed (void* ptr = data)
        {
            FastUpdate(this.hasher, ptr, checked((nuint)data.Length * (nuint)sizeof(T)));
        }
    }

    /// <summary>
    /// Appends data to the hash like <see cref="Update(ReadOnlySpan{byte})"/>, but may use multiple threads. The result is the same.
    /// </summary>
    /// <param name="data">The data to append. It may be empty.</param>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// Only large inputs benefit; on x86-64, there is usually no gain below 128 KiB per call.
    /// </remarks>
    public void UpdateParallel(scoped ReadOnlySpan<byte> data)
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        if (data.IsEmpty)
        {
            return;
        }

        fixed (void* ptr = data)
        {
            Blake3Interops.blake3_update_rayon(this.hasher, ptr, (void*)data.Length);
        }
    }

    /// <summary>
    /// Appends the raw memory of <paramref name="data"/> to the hash like <see cref="Update{T}(ReadOnlySpan{T})"/>, but may use multiple threads. The result is the same.
    /// </summary>
    /// <typeparam name="T">The unmanaged element type.</typeparam>
    /// <param name="data">The elements to append.</param>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// Only large inputs benefit; on x86-64, there is usually no gain below 128 KiB per call.
    /// </remarks>
    public void UpdateParallel<T>(scoped ReadOnlySpan<T> data)
        where T : unmanaged
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        if (data.IsEmpty)
        {
            return;
        }

        fixed (void* ptr = data)
        {
            void* size = (void*)checked((nuint)data.Length * (nuint)sizeof(T));
            Blake3Interops.blake3_update_rayon(this.hasher, ptr, size);
        }
    }

    /// <summary>
    /// Returns the 32-byte hash of the data appended so far.
    /// </summary>
    /// <returns>A <see cref="Struct256"/> (from Arc.Collections, namespace <c>Arc</c>) that contains the digest bytes.</returns>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// The state is not changed: more data can be appended afterward, and calling it again gives the same result.
    /// </remarks>
    [SkipLocalsInit]
    public Struct256 FinalizeHash()
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        Struct256 hash;
        Blake3Interops.blake3_finalize(this.hasher, &hash);
        return hash;
    }

    /// <summary>
    /// Writes the hash of the data appended so far to <paramref name="output"/>. Any output length is supported (extendable output).
    /// </summary>
    /// <param name="output">The buffer to fill completely. Use 32 bytes for a regular digest. Longer output starts with the same 32 bytes. An empty span is ignored.</param>
    /// <exception cref="NullReferenceException">The hasher is uninitialized or disposed.</exception>
    /// <remarks>
    /// The state is not changed: more data can be appended afterward, and calling it again gives the same result.
    /// </remarks>
    public void FinalizeHash(scoped Span<byte> output)
    {
        if (this.hasher == null)
        {
            ThrowNullReferenceException();
        }

        if (output.IsEmpty)
        {
            return;
        }

        fixed (void* ptr = output)
        {
            var size = output.Length;
            if (size == Blake3.HashLength)
            {
                Blake3Interops.blake3_finalize(this.hasher, ptr);
            }
            else if (size <= Blake3.LimitPreemptive)
            {
                Blake3Interops.blake3_finalize_xof(this.hasher, ptr, (void*)(nint)output.Length);
            }
            else
            {
                Blake3Interops.blake3_finalize_xof_preemptive(this.hasher, ptr, (void*)output.Length);
            }
        }
    }

    private static Blake3Hasher NewDeriveKeyCore(ReadOnlySpan<byte> utf8Context)
    {
        // Rust slices require a non-null pointer even for an empty input.
        byte empty = 0;
        fixed (void* ptr = utf8Context)
        {
            return new Blake3Hasher(Blake3Interops.blake3_new_derive_key(utf8Context.IsEmpty ? &empty : ptr, (void*)utf8Context.Length));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FastUpdate(void* hasher, void* ptr, nuint size)
    {
        if (size == 0)
        {
            return;
        }

        if (size <= Blake3.LimitPreemptive)
        {
            Blake3Interops.blake3_update(hasher, ptr, (void*)size);
        }
        else
        {
            Blake3Interops.blake3_update_preemptive(hasher, ptr, (void*)size);
        }
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNullReferenceException()
    {
        throw new NullReferenceException("The Hasher is not initialized or already destroyed.");
    }
}

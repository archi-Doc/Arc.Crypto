// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using Arc.Crypto;
using Xunit;

namespace Test;

public class AegisValidationTest
{
    private delegate void EncryptFunc(Span<byte> ciphertext, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> key, ReadOnlySpan<byte> associatedData, int tagSize);

    private delegate bool DecryptFunc(Span<byte> plaintext, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> key, ReadOnlySpan<byte> associatedData, int tagSize);

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public void TagEqualsDetectsEveryBit(int length)
    {
        var expected = new byte[length];
        new Xoshiro256StarStar((ulong)length).NextBytes(expected);
        var tag = (byte[])expected.Clone();
        AES.TagEquals(tag, expected).IsTrue();
        for (var bit = 0; bit < length * 8; bit++)
        {
            tag[bit / 8] ^= (byte)(1 << (bit % 8));
            AES.TagEquals(tag, expected).IsFalse();
            AES.TagEquals(expected, tag).IsFalse();
            tag[bit / 8] ^= (byte)(1 << (bit % 8));
        }

        // The same difference in every 64-bit word must not cancel out.
        for (var i = 0; i < length; i += sizeof(ulong))
        {
            tag[i] ^= 1;
        }

        AES.TagEquals(tag, expected).IsFalse();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EveryFlippedBitIsRejected(bool small)
    {
        // Flips every bit of the ciphertext, the tag, the associated data, the nonce and the key, on the dispatched and the portable path.
        var random = new Xoshiro256StarStar(small ? 128UL : 256UL);
        var key = new byte[small ? 16 : 32];
        var nonce = new byte[key.Length];
        var ad = new byte[37]; // Whole blocks and a partial block, for the associated data and for the message.
        var message = new byte[77];
        random.NextBytes(key);
        random.NextBytes(nonce);
        random.NextBytes(ad);
        random.NextBytes(message);
        var output = new byte[message.Length];

        foreach (var (encrypt, decrypt) in Backends(small))
        {
            foreach (var tagSize in new[] { 16, 32, })
            {
                var cipher = new byte[message.Length + tagSize];
                encrypt(cipher, message, nonce, key, ad, tagSize);
                foreach (var target in new[] { cipher, ad, nonce, key, })
                {
                    for (var bit = 0; bit < target.Length * 8; bit++)
                    {
                        target[bit / 8] ^= (byte)(1 << (bit % 8));
                        output.AsSpan().Fill(0xA5);
                        decrypt(output, cipher, nonce, key, ad, tagSize).IsFalse();
                        output.AsSpan().ContainsAnyExcept((byte)0).IsFalse(); // The unauthenticated plaintext is erased.
                        target[bit / 8] ^= (byte)(1 << (bit % 8));
                    }
                }

                decrypt(output, cipher, nonce, key, ad, tagSize).IsTrue();
                Assert.Equal(message, output);
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InPlaceMatchesSeparateBuffers(bool small)
    {
        // The source span is the destination span; the lengths cover several blocks and every partial block.
        var random = new Xoshiro256StarStar(small ? 1281UL : 2561UL);
        var key = new byte[small ? 16 : 32];
        var nonce = new byte[key.Length];
        var ad = new byte[20];
        random.NextBytes(key);
        random.NextBytes(nonce);
        random.NextBytes(ad);

        for (var length = 0; length <= 200; length++)
        {
            var message = new byte[length];
            random.NextBytes(message);
            byte[]? expected = null;
            foreach (var (encrypt, decrypt) in Backends(small))
            {
                var cipher = new byte[length + 16];
                encrypt(cipher, message, nonce, key, ad, 16);
                expected ??= cipher;
                Assert.Equal(expected, cipher); // The two backends agree.

                var buffer = new byte[length + 16];
                message.CopyTo(buffer, 0);
                encrypt(buffer, buffer.AsSpan(0, length), nonce, key, ad, 16);
                Assert.Equal(cipher, buffer);
                decrypt(buffer.AsSpan(0, length), buffer, nonce, key, ad, 16).IsTrue();
                Assert.Equal(message, buffer.AsSpan(0, length).ToArray());
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PublicValidationAndPortableAuthentication(bool small)
    {
        Action<Span<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, int> encrypt = small ? Aegis128L.Encrypt : Aegis256.Encrypt;
        Func<Span<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, int, bool> decrypt = small ? Aegis128L.TryDecrypt : Aegis256.TryDecrypt;
        Action<Span<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, int> softEncrypt = small ? Aegis128LSoft.Encrypt : Aegis256Soft.Encrypt;
        Func<Span<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, int, bool> softDecrypt = small ? Aegis128LSoft.Decrypt : Aegis256Soft.Decrypt;
        var key = new byte[small ? 16 : 32];
        var nonce = new byte[key.Length];
        var message = new byte[33];
        var ad = "associated data"u8.ToArray();
        var cipher = new byte[49];
        var nonceName = small ? "nonce16" : "nonce32";
        var keyName = small ? "key16" : "key32";
        foreach (var tag in new[] { -1, 1, 15, 17, 31, 33, })
        {// The buffers fit the tag size, so only the tagSize check can reject it.
            Assert.Throws<ArgumentOutOfRangeException>("tagSize", () => encrypt(new byte[message.Length + tag], message, nonce, key, ad, tag));
            Assert.Throws<ArgumentOutOfRangeException>("tagSize", () => decrypt(message, new byte[message.Length + tag], nonce, key, ad, tag));
        }

        foreach (var tag in new[] { int.MinValue, int.MaxValue, })
        {
            Assert.Throws<ArgumentOutOfRangeException>("tagSize", () => encrypt(cipher, message, nonce, key, ad, tag));
            Assert.Throws<ArgumentOutOfRangeException>("tagSize", () => decrypt(message, cipher, nonce, key, ad, tag));
        }

        // A rejected tag size must not write anything, in particular past the end of the ciphertext span.
        var canary = new byte[message.Length + 17 + 32];
        canary.AsSpan().Fill(0xCC);
        Assert.Throws<ArgumentOutOfRangeException>("tagSize", () => encrypt(canary.AsSpan(0, message.Length + 17), message, nonce, key, ad, 17));
        Assert.All(canary, value => Assert.Equal(0xCC, value));

        Assert.Throws<ArgumentOutOfRangeException>("ciphertext", () => encrypt(new byte[48], message, nonce, key, ad, 16));
        Assert.Throws<ArgumentOutOfRangeException>("ciphertext", () => decrypt(message, new byte[15], nonce, key, ad, 16));
        Assert.Throws<ArgumentOutOfRangeException>("plaintext", () => decrypt(new byte[32], cipher, nonce, key, ad, 16));

        // The nonce and key must have the exact size: shorter or longer inputs (such as an AEGIS-256 key passed to AEGIS-128L) are rejected, not truncated.
        foreach (var length in new[] { 0, key.Length - 1, key.Length + 1, key.Length * 2, })
        {
            Assert.Throws<ArgumentOutOfRangeException>(nonceName, () => encrypt(cipher, message, new byte[length], key, ad, 16));
            Assert.Throws<ArgumentOutOfRangeException>(keyName, () => encrypt(cipher, message, nonce, new byte[length], ad, 16));
            Assert.Throws<ArgumentOutOfRangeException>(nonceName, () => decrypt(message, cipher, new byte[length], key, ad, 16));
            Assert.Throws<ArgumentOutOfRangeException>(keyName, () => decrypt(message, cipher, nonce, new byte[length], ad, 16));
        }

        var random = new Random(42);
        random.NextBytes(key);
        random.NextBytes(nonce);
        foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, })
        {
            message = new byte[length];
            random.NextBytes(message);
            foreach (var tag in new[] { 0, 16, 32, })
            {
                cipher = new byte[length + tag];
                var portable = new byte[cipher.Length];
                var output = new byte[length];
                encrypt(cipher, message, nonce, key, ad, tag);
                softEncrypt(portable, message, nonce, key, ad, tag);
                Assert.Equal(cipher, portable);
                Assert.True(softDecrypt(output, cipher, nonce, key, ad, tag));
                Assert.Equal(message, output);
                var inPlace = new byte[cipher.Length];
                message.CopyTo(inPlace, 0);
                encrypt(inPlace, inPlace.AsSpan(0, length), nonce, key, ad, tag);
                Assert.Equal(cipher, inPlace);
                Assert.True(decrypt(inPlace.AsSpan(0, length), inPlace, nonce, key, ad, tag));
                Assert.Equal(message, inPlace[..length]);
                if (tag != 0)
                {
                    cipher[^1] ^= 1;
                    output.AsSpan().Fill(0xA5);
                    Assert.False(softDecrypt(output, cipher, nonce, key, ad, tag));
                    Assert.All(output, value => Assert.Equal(0, value));
                    output.AsSpan().Fill(0xA5);
                    Assert.False(decrypt(output, cipher, nonce, key, ad, tag));
                    Assert.All(output, value => Assert.Equal(0, value));
                    cipher[^1] ^= 1;
                    ad[0] ^= 1;
                    output.AsSpan().Fill(0xA5);
                    Assert.False(decrypt(output, cipher, nonce, key, ad, tag));
                    Assert.All(output, value => Assert.Equal(0, value));
                    ad[0] ^= 1;
                }
            }
        }
    }

    /// <summary>
    /// The path selected for this machine and the portable path.
    /// </summary>
    private static (EncryptFunc Encrypt, DecryptFunc Decrypt)[] Backends(bool small)
    {
        if (small)
        {
            return [(Aegis128L.Encrypt, Aegis128L.TryDecrypt), (Aegis128LSoft.Encrypt, Aegis128LSoft.Decrypt)];
        }
        else
        {
            return [(Aegis256.Encrypt, Aegis256.TryDecrypt), (Aegis256Soft.Encrypt, Aegis256Soft.Decrypt)];
        }
    }
}

// Copyright (c) All contributors. All rights reserved. Licensed under the MIT license.

using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace Arc.Crypto;

internal class Base32SortTable : IBase32Converter
{
    private const int VectorBytes = 10; // The number of bytes that sixteen characters hold.
    private const int DecodeRowStart = 0x30; // Every valid character is in one of the five 16-character rows 0x30-0x7F.
    private const int DecodeRowCount = 5;

    public Base32SortTable(char[] utf16EncodeTable, byte[] utf8EncodeTable, byte[] decodeTable)
    {
        this.utf16EncodeTable = utf16EncodeTable;
        this.utf8EncodeTable = utf8EncodeTable;
        this.decodeTable = decodeTable;
        this.decodeRows = new byte[DecodeRowCount * Vector128<byte>.Count];
        for (var i = 0; i < this.decodeRows.Length; i++)
        {
            this.decodeRows[i] = (byte)~decodeTable[DecodeRowStart + i];
        }
    }

    private readonly char[] utf16EncodeTable;
    private readonly byte[] utf8EncodeTable;
    private readonly byte[] decodeTable;
    private readonly byte[] decodeRows; // The complement of the decode table for the valid rows, so that 0 means invalid.

    public unsafe bool FromBytesToSpan(ReadOnlySpan<byte> source, Span<byte> destination, out int written)
    {
        var encodedLength = Base32Sort.GetEncodedLength(source.Length);
        if (destination.Length < encodedLength)
        {
            written = 0;
            return false;
        }

        fixed (byte* data = &MemoryMarshal.GetReference(source))
        {
            fixed (byte* b = &MemoryMarshal.GetReference(destination))
            {
                this.EncodeUtf8Core(data, b, source.Length);
            }
        }

        written = encodedLength;
        return true;
    }

    public unsafe bool FromBytesToSpan(ReadOnlySpan<byte> source, Span<char> destination, out int written)
    {
        var encodedLength = Base32Sort.GetEncodedLength(source.Length);
        if (destination.Length < encodedLength)
        {
            written = 0;
            return false;
        }

        fixed (byte* data = &MemoryMarshal.GetReference(source))
        {
            fixed (char* b = &MemoryMarshal.GetReference(destination))
            {
                this.EncodeUtf16Core(data, b, source.Length);
            }
        }

        written = encodedLength;
        return true;
    }

    public unsafe string FromBytesToString(ReadOnlySpan<byte> source)
    {
        var length = Base32Sort.GetEncodedLength(source.Length);
        fixed (byte* data = source)
        {
            return string.Create(length, (Source: (nint)data, Length: source.Length, Converter: this), static (destination, state) =>
            {
                fixed (char* output = destination)
                {
                    state.Converter.EncodeUtf16Core((byte*)state.Source, output, state.Length);
                }
            });
        }
    }

    public unsafe byte[] FromBytesToUtf8(ReadOnlySpan<byte> source)
    {
        var length = Base32Sort.GetEncodedLength(source.Length);
        var utf8 = length == 0 ? Array.Empty<byte>() : GC.AllocateUninitializedArray<byte>(length);
        var span = utf8.AsSpan();

        fixed (byte* data = &MemoryMarshal.GetReference(source))
        {
            fixed (byte* b = &MemoryMarshal.GetReference(span))
            {
                this.EncodeUtf8Core(data, b, source.Length);
            }
        }

        return utf8;
    }

    public unsafe bool FromUtf8ToSpan(ReadOnlySpan<byte> base32, Span<byte> destination, out int written)
    {
        var decodedLength = Base32Sort.GetDecodedLength(base32.Length);
        if (destination.Length < decodedLength)
        {
            written = 0;
            return false;
        }

        fixed (byte* inChars = &MemoryMarshal.GetReference(base32))
        {
            fixed (byte* outData = &MemoryMarshal.GetReference(destination))
            {
                if (!this.DecodeUtf8Core(inChars, outData, base32.Length))
                {
                    written = 0;
                    return false;
                }
            }
        }

        written = decodedLength;
        return true;
    }

    public unsafe bool FromStringToSpan(ReadOnlySpan<char> base32, Span<byte> destination, out int written)
    {
        var decodedLength = Base32Sort.GetDecodedLength(base32.Length);
        if (destination.Length < decodedLength)
        {
            written = 0;
            return false;
        }

        fixed (char* inChars = &MemoryMarshal.GetReference(base32))
        {
            fixed (byte* outData = &MemoryMarshal.GetReference(destination))
            {
                if (!this.DecodeUtf16Core(inChars, outData, base32.Length))
                {
                    written = 0;
                    return false;
                }
            }
        }

        written = decodedLength;
        return true;
    }

    public unsafe byte[] FromStringToByteArray(ReadOnlySpan<char> base32)
    {
        var length = Base32Sort.GetDecodedLength(base32.Length);
        var bytes = length == 0 ? Array.Empty<byte>() : GC.AllocateUninitializedArray<byte>(length);

        fixed (char* inChars = &MemoryMarshal.GetReference(base32))
        {
            fixed (byte* outData = &MemoryMarshal.GetReference(bytes.AsSpan()))
            {
                if (!this.DecodeUtf16Core(inChars, outData, base32.Length))
                {
                    return Array.Empty<byte>();
                }
            }
        }

        return bytes;
    }

    public unsafe byte[] FromUtf8ToByteArray(ReadOnlySpan<byte> base32)
    {
        var length = Base32Sort.GetDecodedLength(base32.Length);
        var bytes = length == 0 ? Array.Empty<byte>() : GC.AllocateUninitializedArray<byte>(length);

        fixed (byte* inChars = &MemoryMarshal.GetReference(base32))
        {
            fixed (byte* outData = &MemoryMarshal.GetReference(bytes.AsSpan()))
            {
                if (!this.DecodeUtf8Core(inChars, outData, base32.Length))
                {
                    return Array.Empty<byte>();
                }
            }
        }

        return bytes;
    }

    private unsafe void EncodeUtf16Core(byte* bytes, char* chars, int length)
    {
        var mod5 = length % 5;
        var n = length - mod5;
        var i = 0;
        var j = 0;
        if (IsVectorized && length >= Vector128<byte>.Count)
        {
            ref var ascii = ref MemoryMarshal.GetArrayDataReference(this.utf8EncodeTable);
            var low = Vector128.LoadUnsafe(ref ascii);
            var high = Vector128.LoadUnsafe(ref ascii, (nuint)Vector128<byte>.Count);
            for (; length - i >= Vector128<byte>.Count; i += VectorBytes)
            {
                var v = EncodeVector(Vector128.Load(bytes + i), low, high);
                Vector128.WidenLower(v).Store((ushort*)chars + j);
                Vector128.WidenUpper(v).Store((ushort*)chars + j + Vector128<ushort>.Count);
                j += Vector128<byte>.Count;
            }
        }

        fixed (char* table = &this.utf16EncodeTable[0])
        {
            for (; i < n; i += 5)
            {
                // Read the five bytes once as a big-endian 40-bit value and emit its 5-bit groups, most significant first.
                var v = ((ulong)BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(bytes + i, 4)) << 8) | bytes[i + 4];
                chars[j] = table[(int)(v >> 35)];
                chars[j + 1] = table[(int)(v >> 30) & 0b11111];
                chars[j + 2] = table[(int)(v >> 25) & 0b11111];
                chars[j + 3] = table[(int)(v >> 20) & 0b11111];
                chars[j + 4] = table[(int)(v >> 15) & 0b11111];
                chars[j + 5] = table[(int)(v >> 10) & 0b11111];
                chars[j + 6] = table[(int)(v >> 5) & 0b11111];
                chars[j + 7] = table[(int)v & 0b11111];
                j += 8;
            }

            if (mod5 == 4)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[((bytes[i + 1] & 0b00000001) << 4) | ((bytes[i + 2] & 0b11110000) >> 4)];
                chars[j + 4] = table[((bytes[i + 2] & 0b00001111) << 1) | ((bytes[i + 3] & 0b10000000) >> 7)];
                chars[j + 5] = table[(bytes[i + 3] & 0b01111100) >> 2];
                chars[j + 6] = table[(bytes[i + 3] & 0b00000011) << 3];
            }
            else if (mod5 == 3)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[((bytes[i + 1] & 0b00000001) << 4) | ((bytes[i + 2] & 0b11110000) >> 4)];
                chars[j + 4] = table[(bytes[i + 2] & 0b00001111) << 1];
            }
            else if (mod5 == 2)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[(bytes[i + 1] & 0b00000001) << 4];
            }
            else if (mod5 == 1)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[(bytes[i] & 0b00000111) << 2];
            }
        }
    }

    private unsafe void EncodeUtf8Core(byte* bytes, byte* chars, int length)
    {
        var mod5 = length % 5;
        var n = length - mod5;
        var i = 0;
        var j = 0;
        fixed (byte* table = &this.utf8EncodeTable[0])
        {
            if (IsVectorized && length >= Vector128<byte>.Count)
            {
                var low = Vector128.Load(table);
                var high = Vector128.Load(table + Vector128<byte>.Count);
                for (; length - i >= Vector128<byte>.Count; i += VectorBytes)
                {
                    EncodeVector(Vector128.Load(bytes + i), low, high).Store(chars + j);
                    j += Vector128<byte>.Count;
                }
            }

            for (; i < n; i += 5)
            {
                // Read the five bytes once as a big-endian 40-bit value and emit its 5-bit groups, most significant first.
                var v = ((ulong)BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(bytes + i, 4)) << 8) | bytes[i + 4];
                chars[j] = table[(int)(v >> 35)];
                chars[j + 1] = table[(int)(v >> 30) & 0b11111];
                chars[j + 2] = table[(int)(v >> 25) & 0b11111];
                chars[j + 3] = table[(int)(v >> 20) & 0b11111];
                chars[j + 4] = table[(int)(v >> 15) & 0b11111];
                chars[j + 5] = table[(int)(v >> 10) & 0b11111];
                chars[j + 6] = table[(int)(v >> 5) & 0b11111];
                chars[j + 7] = table[(int)v & 0b11111];
                j += 8;
            }

            if (mod5 == 4)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[((bytes[i + 1] & 0b00000001) << 4) | ((bytes[i + 2] & 0b11110000) >> 4)];
                chars[j + 4] = table[((bytes[i + 2] & 0b00001111) << 1) | ((bytes[i + 3] & 0b10000000) >> 7)];
                chars[j + 5] = table[(bytes[i + 3] & 0b01111100) >> 2];
                chars[j + 6] = table[(bytes[i + 3] & 0b00000011) << 3];
            }
            else if (mod5 == 3)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[((bytes[i + 1] & 0b00000001) << 4) | ((bytes[i + 2] & 0b11110000) >> 4)];
                chars[j + 4] = table[(bytes[i + 2] & 0b00001111) << 1];
            }
            else if (mod5 == 2)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[((bytes[i] & 0b00000111) << 2) | ((bytes[i + 1] & 0b11000000) >> 6)];
                chars[j + 2] = table[(bytes[i + 1] & 0b00111110) >> 1];
                chars[j + 3] = table[(bytes[i + 1] & 0b00000001) << 4];
            }
            else if (mod5 == 1)
            {
                chars[j] = table[(bytes[i] & 0b11111000) >> 3];
                chars[j + 1] = table[(bytes[i] & 0b00000111) << 2];
            }
        }
    }

    private unsafe bool DecodeUtf16Core(char* inChars, byte* outData, int length)
    {
        var n = length & ~7;
        var i = 0;
        var j = 0;
        if (IsVectorized)
        {
            for (; length - i >= Vector128<byte>.Count; i += Vector128<byte>.Count)
            {
                // Characters above U+00FF saturate to 0xFF, which is invalid.
                var v = Vector128.NarrowWithSaturation(Vector128.Load((ushort*)inChars + i), Vector128.Load((ushort*)inChars + i + Vector128<ushort>.Count));
                if (!this.TryDecodeVector(v, outData + j))
                {
                    return false;
                }

                j += VectorBytes;
            }
        }

        fixed (byte* table = &this.decodeTable[0])
        {
            for (; i < n; i += 8)
            {
                // Reject characters above U+00FF in one test (the high byte of every 16-bit lane), then index the table directly.
                if (((Unsafe.ReadUnaligned<ulong>(inChars + i) | Unsafe.ReadUnaligned<ulong>(inChars + i + 4)) & 0xFF00_FF00_FF00_FF00UL) != 0)
                {
                    return false;
                }

                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                var i4 = table[inChars[i + 4]];
                var i5 = table[inChars[i + 5]];
                var i6 = table[inChars[i + 6]];
                var i7 = table[inChars[i + 7]];
                if (IsInvalid(i0, i1, i2, i3, i4, i5, i6, i7))
                {
                    return false;
                }

                // Pack the eight 5-bit values into a 40-bit value and store it big-endian.
                var v = ((ulong)i0 << 35) | ((ulong)i1 << 30) | ((ulong)i2 << 25) | ((ulong)i3 << 20) | ((ulong)i4 << 15) | ((ulong)i5 << 10) | ((ulong)i6 << 5) | i7;
                BinaryPrimitives.WriteUInt32BigEndian(new Span<byte>(outData + j, 4), (uint)(v >> 8));
                outData[j + 4] = (byte)v;

                j += 5;
            }

            var remaining = length - i;
            if (remaining == 7)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                var i2 = Lookup(table, inChars[i + 2]);
                var i3 = Lookup(table, inChars[i + 3]);
                var i4 = Lookup(table, inChars[i + 4]);
                var i5 = Lookup(table, inChars[i + 5]);
                var i6 = Lookup(table, inChars[i + 6]);
                if (IsInvalid(i0, i1, i2, i3, i4, i5, i6))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
                outData[j + 3] = (byte)(((i4 & 0b00000001) << 7) | (i5 << 2) | ((i6 & 0b00011000) >> 3));
            }
            else if (remaining == 6)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                var i2 = Lookup(table, inChars[i + 2]);
                var i3 = Lookup(table, inChars[i + 3]);
                var i4 = Lookup(table, inChars[i + 4]);
                var i5 = Lookup(table, inChars[i + 5]);
                if (IsInvalid(i0, i1, i2, i3, i4, i5))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
            }
            else if (remaining == 5)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                var i2 = Lookup(table, inChars[i + 2]);
                var i3 = Lookup(table, inChars[i + 3]);
                var i4 = Lookup(table, inChars[i + 4]);
                if (IsInvalid(i0, i1, i2, i3, i4))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
            }
            else if (remaining == 4)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                var i2 = Lookup(table, inChars[i + 2]);
                var i3 = Lookup(table, inChars[i + 3]);
                if (IsInvalid(i0, i1, i2, i3))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
            }
            else if (remaining == 3)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                var i2 = Lookup(table, inChars[i + 2]);
                if (IsInvalid(i0, i1, i2))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
            }
            else if (remaining == 2)
            {
                var i0 = Lookup(table, inChars[i]);
                var i1 = Lookup(table, inChars[i + 1]);
                if (IsInvalid(i0, i1))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
            }
            else if (remaining == 1)
            {// A lone trailing character carries no complete byte, but must still be valid.
                if (IsInvalid(Lookup(table, inChars[i])))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private unsafe bool DecodeUtf8Core(byte* inChars, byte* outData, int length)
    {
        var n = length & ~7;
        var i = 0;
        var j = 0;
        if (IsVectorized)
        {
            for (; length - i >= Vector128<byte>.Count; i += Vector128<byte>.Count)
            {
                if (!this.TryDecodeVector(Vector128.Load(inChars + i), outData + j))
                {
                    return false;
                }

                j += VectorBytes;
            }
        }

        fixed (byte* table = &this.decodeTable[0])
        {
            for (; i < n; i += 8)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                var i4 = table[inChars[i + 4]];
                var i5 = table[inChars[i + 5]];
                var i6 = table[inChars[i + 6]];
                var i7 = table[inChars[i + 7]];
                if (IsInvalid(i0, i1, i2, i3, i4, i5, i6, i7))
                {
                    return false;
                }

                // Pack the eight 5-bit values into a 40-bit value and store it big-endian.
                var v = ((ulong)i0 << 35) | ((ulong)i1 << 30) | ((ulong)i2 << 25) | ((ulong)i3 << 20) | ((ulong)i4 << 15) | ((ulong)i5 << 10) | ((ulong)i6 << 5) | i7;
                BinaryPrimitives.WriteUInt32BigEndian(new Span<byte>(outData + j, 4), (uint)(v >> 8));
                outData[j + 4] = (byte)v;

                j += 5;
            }

            var remaining = length - i;
            if (remaining == 7)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                var i4 = table[inChars[i + 4]];
                var i5 = table[inChars[i + 5]];
                var i6 = table[inChars[i + 6]];
                if (IsInvalid(i0, i1, i2, i3, i4, i5, i6))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
                outData[j + 3] = (byte)(((i4 & 0b00000001) << 7) | (i5 << 2) | ((i6 & 0b00011000) >> 3));
            }
            else if (remaining == 6)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                var i4 = table[inChars[i + 4]];
                var i5 = table[inChars[i + 5]];
                if (IsInvalid(i0, i1, i2, i3, i4, i5))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
            }
            else if (remaining == 5)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                var i4 = table[inChars[i + 4]];
                if (IsInvalid(i0, i1, i2, i3, i4))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
                outData[j + 2] = (byte)(((i3 & 0b00001111) << 4) | ((i4 & 0b00011110) >> 1));
            }
            else if (remaining == 4)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                var i3 = table[inChars[i + 3]];
                if (IsInvalid(i0, i1, i2, i3))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
                outData[j + 1] = (byte)(((i1 & 0b00000011) << 6) | (i2 << 1) | ((i3 & 0b00010000) >> 4));
            }
            else if (remaining == 3)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                var i2 = table[inChars[i + 2]];
                if (IsInvalid(i0, i1, i2))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
            }
            else if (remaining == 2)
            {
                var i0 = table[inChars[i]];
                var i1 = table[inChars[i + 1]];
                if (IsInvalid(i0, i1))
                {
                    return false;
                }

                outData[j] = (byte)((i0 << 3) | ((i1 & 0b00011100) >> 2));
            }
            else if (remaining == 1)
            {// A lone trailing character carries no complete byte, but must still be valid.
                if (IsInvalid(table[inChars[i]]))
                {
                    return false;
                }
            }
        }

        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private unsafe bool TryDecodeVector(Vector128<byte> chars, byte* destination)
    {// Sixteen characters -> ten bytes
        // At most one row matches a character; no match and an invalid character both give 0, so the complement equals the decode table.
        ref var rows = ref MemoryMarshal.GetArrayDataReference(this.decodeRows);
        var v = Lookup(Vector128.LoadUnsafe(ref rows), chars ^ Vector128.Create((byte)0x30));
        v |= Lookup(Vector128.LoadUnsafe(ref rows, 16), chars ^ Vector128.Create((byte)0x40));
        v |= Lookup(Vector128.LoadUnsafe(ref rows, 32), chars ^ Vector128.Create((byte)0x50));
        v |= Lookup(Vector128.LoadUnsafe(ref rows, 48), chars ^ Vector128.Create((byte)0x60));
        v |= Lookup(Vector128.LoadUnsafe(ref rows, 64), chars ^ Vector128.Create((byte)0x70));
        v = ~v;
        if (v.ExtractMostSignificantBits() != 0)
        {
            return false;
        }

        // Join neighbors, the first one being the most significant: 5 -> 10 -> 20 -> 40 bits.
        var v16 = v.AsUInt16();
        var v32 = (((v16 << 5) & Vector128.Create((ushort)0x03E0)) | (v16 >>> 8)).AsUInt32();
        var v64 = (((v32 << 10) & Vector128.Create(0x000FFC00u)) | (v32 >>> 16)).AsUInt64();
        v64 = (v64 << 20) | (v64 >>> 32); // The bits above 40 are not used.

        // Store both 40-bit values big-endian.
        v = Vector128.Shuffle(v64.AsByte(), Vector128.Create((byte)4, 3, 2, 1, 0, 12, 11, 10, 9, 8, 255, 255, 255, 255, 255, 255));
        Unsafe.WriteUnaligned(destination, v.AsUInt64().ToScalar());
        Unsafe.WriteUnaligned(destination + sizeof(ulong), v.AsUInt16().GetElement(4));
        return true;
    }

#pragma warning disable CS0675
#pragma warning disable SA1204
    /// <summary>
    /// Gets a value indicating whether sixteen characters are converted at once with byte shuffles.
    /// </summary>
    private static bool IsVectorized => Ssse3.IsSupported || AdvSimd.IsSupported;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> EncodeVector(Vector128<byte> source, Vector128<byte> low, Vector128<byte> high)
    {// The first ten bytes -> sixteen characters
        // A 16-bit lane holds the big-endian pair of bytes around a 5-bit group; a multiplication per lane moves the group to the bits 8-12.
        var even = Vector128.Shuffle(source, Vector128.Create((byte)0, 0, 1, 0, 3, 2, 4, 3, 5, 5, 6, 5, 8, 7, 9, 8)).AsUInt16() * Vector128.Create((ushort)32, 128, 2, 8, 32, 128, 2, 8);
        var odd = Vector128.Shuffle(source, Vector128.Create((byte)1, 0, 2, 1, 3, 2, 4, 3, 6, 5, 7, 6, 8, 7, 9, 8)).AsUInt16() * Vector128.Create((ushort)4, 16, 64, 256, 4, 16, 64, 256);
        var v = (((even >>> 8) & Vector128.Create((ushort)0x001F)) | (odd & Vector128.Create((ushort)0x1F00))).AsByte();
        return Lookup(low, v) | Lookup(high, v ^ Vector128.Create((byte)16));
    }

    /// <summary>
    /// Maps every index through a 16-entry table; indexes above 15 give 0.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> Lookup(Vector128<byte> table, Vector128<byte> index)
    {
        if (Ssse3.IsSupported)
        {// PSHUFB uses the low four bits, or gives 0 if the highest bit is set.
            return Ssse3.Shuffle(table, Sse2.AddSaturate(index, Vector128.Create((byte)0x70)));
        }
        else
        {
            return Vector128.Shuffle(table, index);
        }
    }

    /// <summary>
    /// Maps a UTF-16 character through the 256-entry decode table; characters above U+00FF are invalid.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe byte Lookup(byte* table, char c)
        => table[Math.Min(c, (uint)byte.MaxValue)]; // table[0xFF] is invalid.

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0)
        => (i0 & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1)
        => ((i0 | i1) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2)
        => ((i0 | i1 | i2) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2, byte i3)
        => ((i0 | i1 | i2 | i3) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2, byte i3, byte i4)
        => ((i0 | i1 | i2 | i3 | i4) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2, byte i3, byte i4, byte i5)
        => ((i0 | i1 | i2 | i3 | i4 | i5) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2, byte i3, byte i4, byte i5, byte i6)
        => ((i0 | i1 | i2 | i3 | i4 | i5 | i6) & 0b10000000) == 0b10000000;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsInvalid(byte i0, byte i1, byte i2, byte i3, byte i4, byte i5, byte i6, byte i7)
        => ((i0 | i1 | i2 | i3 | i4 | i5 | i6 | i7) & 0b10000000) == 0b10000000;

#pragma warning restore SA1204
#pragma warning restore CS0675
}

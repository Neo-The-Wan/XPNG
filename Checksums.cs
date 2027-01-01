using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using System.Threading;

namespace XPNG;

/// <summary>
/// IEEE 802.3 (PNG) CRC-32 using reflected polynomial <c>0xEDB88320</c>.
/// Dispatches to VPCLMULQDQ/PCLMULQDQ (&gt;= 64 B), slicing-by-16 (&gt;= 16 B), or single-table lookup;
/// lookup tables are initialized lazily without locking.
/// </summary>
internal static class PngCrc32
{
  private const uint Initial = 0xFFFF_FFFFu;
  private const int SliceCount = 16;
  private static uint[] s_singleTable;
  private static uint[] s_sliceTables;

  [MethodImpl(MethodImplOptions.AggressiveInlining)]
  private static uint[] GetSingleTable()
  {
    return Volatile.Read(ref s_singleTable) ?? InitTable(ref s_singleTable, 1);
  }

  [MethodImpl(MethodImplOptions.AggressiveInlining)]
  private static uint[] GetSliceTables()
  {
    return Volatile.Read(ref s_sliceTables) ?? InitTable(ref s_sliceTables, SliceCount);
  }

  [MethodImpl(MethodImplOptions.NoInlining)]
  private static uint[] InitTable(ref uint[] field, int sliceCount)
  {
    var created = BuildTables(sliceCount);
    return Interlocked.CompareExchange(ref field, created, null) ?? created;
  }

  private static uint[] BuildTables(int sliceCount)
  {
    var tables = new uint[sliceCount * 256];
    for (uint i = 0; i < 256; i++)
    {
      var c = i;
      for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB8_8320u ^ (c >> 1) : c >> 1;
      tables[i] = c;
    }

    for (var t = 1; t < sliceCount; t++)
    {
      var prevOffset = (t - 1) * 256;
      var currOffset = t * 256;
      for (var i = 0; i < 256; i++)
      {
        var prev = tables[prevOffset + i];
        tables[currOffset + i] = (prev >> 8) ^ tables[prev & 0xFF];
      }
    }

    return tables;
  }

  public static uint Start()
  {
    return Initial;
  }

  public static uint Update(uint crc, ReadOnlySpan<byte> data)
  {
    if (Pclmulqdq.IsSupported && Sse2.IsSupported && (data.Length >= 64))
      return Pclmulqdq.V256.IsSupported && Avx2.IsSupported
        ? UpdateVpclmul256(crc, data)
        : UpdatePclmul(crc, data);

    return data.Length >= 16
      ? UpdateSlicing16(crc, data)
      : UpdateSingleTable(crc, data);
  }

  // Intel's reflected CRC-32 folding constants (512-bit/128-bit) and Barrett reduction polynomial.
  private static uint UpdateVpclmul256(uint crc, ReadOnlySpan<byte> data)
  {
    var k1k2 = Vector256.Create(
      0x0000000154442bd4UL, 0x00000001c6e41596UL,
      0x0000000154442bd4UL, 0x00000001c6e41596UL);

    ref var ptr = ref MemoryMarshal.GetReference(data);
    var len = data.Length;

    var y01 = Vector256.LoadUnsafe(ref ptr).AsUInt64();
    var y23 = Vector256.LoadUnsafe(ref Unsafe.Add(ref ptr, 32)).AsUInt64();
    y01 ^= Vector256.CreateScalar(crc).AsUInt64();
    ptr = ref Unsafe.Add(ref ptr, 64);
    len -= 64;

    while (len >= 64)
    {
      var t01 = Pclmulqdq.V256.CarrylessMultiply(y01, k1k2, 0x11);
      var t23 = Pclmulqdq.V256.CarrylessMultiply(y23, k1k2, 0x11);

      y01 = Pclmulqdq.V256.CarrylessMultiply(y01, k1k2, 0x00);
      y23 = Pclmulqdq.V256.CarrylessMultiply(y23, k1k2, 0x00);

      y01 = y01 ^ t01 ^ Vector256.LoadUnsafe(ref ptr).AsUInt64();
      y23 = y23 ^ t23 ^ Vector256.LoadUnsafe(ref Unsafe.Add(ref ptr, 32)).AsUInt64();

      ptr = ref Unsafe.Add(ref ptr, 64);
      len -= 64;
    }

    return FinalizePclmul(y01.GetLower(), y01.GetUpper(), y23.GetLower(), y23.GetUpper(), ref ptr, len);
  }

  private static uint UpdatePclmul(uint crc, ReadOnlySpan<byte> data)
  {
    var k1k2 = Vector128.Create(0x0000000154442bd4UL, 0x00000001c6e41596UL);

    ref var ptr = ref MemoryMarshal.GetReference(data);
    var len = data.Length;

    var x0 = Vector128.LoadUnsafe(ref ptr).AsUInt64();
    var x1 = Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 16)).AsUInt64();
    var x2 = Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 32)).AsUInt64();
    var x3 = Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 48)).AsUInt64();
    x0 ^= Vector128.CreateScalar(crc).AsUInt64();
    ptr = ref Unsafe.Add(ref ptr, 64);
    len -= 64;

    while (len >= 64)
    {
      var t0 = Pclmulqdq.CarrylessMultiply(x0, k1k2, 0x11);
      var t1 = Pclmulqdq.CarrylessMultiply(x1, k1k2, 0x11);
      var t2 = Pclmulqdq.CarrylessMultiply(x2, k1k2, 0x11);
      var t3 = Pclmulqdq.CarrylessMultiply(x3, k1k2, 0x11);

      x0 = Pclmulqdq.CarrylessMultiply(x0, k1k2, 0x00);
      x1 = Pclmulqdq.CarrylessMultiply(x1, k1k2, 0x00);
      x2 = Pclmulqdq.CarrylessMultiply(x2, k1k2, 0x00);
      x3 = Pclmulqdq.CarrylessMultiply(x3, k1k2, 0x00);

      x0 = x0 ^ t0 ^ Vector128.LoadUnsafe(ref ptr).AsUInt64();
      x1 = x1 ^ t1 ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 16)).AsUInt64();
      x2 = x2 ^ t2 ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 32)).AsUInt64();
      x3 = x3 ^ t3 ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref ptr, 48)).AsUInt64();

      ptr = ref Unsafe.Add(ref ptr, 64);
      len -= 64;
    }

    return FinalizePclmul(x0, x1, x2, x3, ref ptr, len);
  }

  [MethodImpl(MethodImplOptions.AggressiveInlining)]
  private static uint FinalizePclmul(
    Vector128<ulong> x0,
    Vector128<ulong> x1,
    Vector128<ulong> x2,
    Vector128<ulong> x3,
    ref byte ptr,
    int len)
  {
    var k3k4 = Vector128.Create(0x00000001751997d0UL, 0x00000000ccaa009eUL);
    var k5k0 = Vector128.Create(0x0000000163cd6124UL, 0UL);
    var muPoly = Vector128.Create(0x00000001f7011641UL, 0x00000001db710641UL);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    static Vector128<ulong> Fold128(Vector128<ulong> src, Vector128<ulong> dst, Vector128<ulong> k)
    {
      return dst ^ Pclmulqdq.CarrylessMultiply(src, k, 0x11) ^ Pclmulqdq.CarrylessMultiply(src, k, 0x00);
    }

    x1 = Fold128(x0, x1, k3k4);
    x2 = Fold128(x1, x2, k3k4);
    x3 = Fold128(x2, x3, k3k4);

    while (len >= 16)
    {
      x3 = Fold128(x3, Vector128.LoadUnsafe(ref ptr).AsUInt64(), k3k4);
      ptr = ref Unsafe.Add(ref ptr, 16);
      len -= 16;
    }

    var mask32 = Vector128.Create(0xFFFFFFFFUL, 0UL);
    var tmp = Pclmulqdq.CarrylessMultiply(x3, k3k4, 0x10);
    x3 = Sse2.ShiftRightLogical128BitLane(x3.AsByte(), 8).AsUInt64() ^ tmp;
    var r = Sse2.ShiftRightLogical128BitLane(x3.AsByte(), 4).AsUInt64();
    x3 = Pclmulqdq.CarrylessMultiply(x3 & mask32, k5k0, 0x00) ^ r;

    var t = Pclmulqdq.CarrylessMultiply(x3 & mask32, muPoly, 0x00);
    t = Pclmulqdq.CarrylessMultiply(t & mask32, muPoly, 0x10);
    var result = (uint)((x3 ^ t).GetElement(0) >> 32);

    return len > 0
      ? UpdateSingleTable(result, MemoryMarshal.CreateReadOnlySpan(ref ptr, len))
      : result;
  }

  private static uint UpdateSingleTable(uint crc, ReadOnlySpan<byte> data)
  {
    var value = crc;
    ref var tBase = ref MemoryMarshal.GetArrayDataReference(GetSingleTable());
    foreach (var b in data) value = Unsafe.Add(ref tBase, (int)((value ^ b) & 0xFF)) ^ (value >> 8);
    return value;
  }

  private static uint UpdateSlicing16(uint crc, ReadOnlySpan<byte> data)
  {
    var value = crc;
    var offset = 0;
    ref var tBase = ref MemoryMarshal.GetArrayDataReference(GetSliceTables());

    if (BitConverter.IsLittleEndian)
    {
      ref var dBase = ref MemoryMarshal.GetReference(data);
      while ((offset + 16) <= data.Length)
      {
        var d0 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dBase, offset));
        var d1 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dBase, offset + 4));
        var d2 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dBase, offset + 8));
        var d3 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dBase, offset + 12));
        value ^= d0;

        value =
          Unsafe.Add(ref tBase, (15 * 256) + (int)(value & 0xFF)) ^
          Unsafe.Add(ref tBase, (14 * 256) + (int)((value >> 8) & 0xFF)) ^
          Unsafe.Add(ref tBase, (13 * 256) + (int)((value >> 16) & 0xFF)) ^
          Unsafe.Add(ref tBase, (12 * 256) + (int)(value >> 24)) ^
          Unsafe.Add(ref tBase, (11 * 256) + (int)(d1 & 0xFF)) ^
          Unsafe.Add(ref tBase, (10 * 256) + (int)((d1 >> 8) & 0xFF)) ^
          Unsafe.Add(ref tBase, (9 * 256) + (int)((d1 >> 16) & 0xFF)) ^
          Unsafe.Add(ref tBase, (8 * 256) + (int)(d1 >> 24)) ^
          Unsafe.Add(ref tBase, (7 * 256) + (int)(d2 & 0xFF)) ^
          Unsafe.Add(ref tBase, (6 * 256) + (int)((d2 >> 8) & 0xFF)) ^
          Unsafe.Add(ref tBase, (5 * 256) + (int)((d2 >> 16) & 0xFF)) ^
          Unsafe.Add(ref tBase, (4 * 256) + (int)(d2 >> 24)) ^
          Unsafe.Add(ref tBase, (3 * 256) + (int)(d3 & 0xFF)) ^
          Unsafe.Add(ref tBase, (2 * 256) + (int)((d3 >> 8) & 0xFF)) ^
          Unsafe.Add(ref tBase, (1 * 256) + (int)((d3 >> 16) & 0xFF)) ^
          Unsafe.Add(ref tBase, (int)(d3 >> 24));
        offset += 16;
      }
    }

    while (offset < data.Length) value = Unsafe.Add(ref tBase, (int)((value ^ data[offset++]) & 0xFF)) ^ (value >> 8);

    return value;
  }

  public static uint Finish(uint crc)
  {
    return crc ^ Initial;
  }

  public static uint Compute(ReadOnlySpan<byte> data)
  {
    return Finish(Update(Start(), data));
  }

  public static uint Compute(ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
  {
    var crc = Start();
    crc = Update(crc, type);
    crc = Update(crc, data);
    return Finish(crc);
  }
}

/// <summary>
/// Fixed 4-byte sliding buffer tracking the trailing bytes of a stream
/// (used to verify the outer zlib Adler-32 trailer without buffering the entire payload).
/// </summary>
internal struct TrailerBuffer
{
  private byte _b0;
  private byte _b1;
  private byte _b2;
  private byte _b3;
  private int _count;

  [MethodImpl(MethodImplOptions.AggressiveInlining)]
  public void RecordByte(byte value)
  {
    _b0 = _b1;
    _b1 = _b2;
    _b2 = _b3;
    _b3 = value;
    if (_count < 4) _count++;
  }

  public void Record(ReadOnlySpan<byte> data)
  {
    var len = data.Length;
    if (len == 0) return;

    if (len >= 4)
    {
      _b0 = data[len - 4];
      _b1 = data[len - 3];
      _b2 = data[len - 2];
      _b3 = data[len - 1];
      _count = 4;
      return;
    }

    for (var i = 0; i < len; i++)
    {
      _b0 = _b1;
      _b1 = _b2;
      _b2 = _b3;
      _b3 = data[i];
    }

    _count = Math.Min(4, _count + len);
  }

  public readonly bool TryReadUInt32BigEndian(out uint value)
  {
    if (_count < 4)
    {
      value = 0;
      return false;
    }

    value = ((uint)_b0 << 24) | ((uint)_b1 << 16) | ((uint)_b2 << 8) | _b3;
    return true;
  }
}

/// <summary>
/// Incremental RFC 1950 Adler-32 checksum (mod <c>65521</c>),
/// using AVX2 batching for inputs &gt;= 32 B and <c>Nmax = 5552</c> deferred modulo reduction otherwise.
/// </summary>
internal struct Adler32
{
  private const uint Modulo = 65521u;
  private const int Nmax = 5552;
  private const int Avx2BlockSize = 32;
  // Capping at 120 * 32-byte blocks keeps blockPs * 32 (~1.86e9) and the full s2 update within uint range.
  private const int Avx2MaxBlocks = 120;

  private static Vector256<sbyte> Avx2Weights => Vector256.Create(
    (sbyte)32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17,
    16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1);

  private uint _s1;
  private uint _s2;

  public Adler32()
  {
    _s1 = 1u;
    _s2 = 0u;
  }

  public void UpdateByte(byte value)
  {
    var s1 = _s1 + value;
    if (s1 >= Modulo) s1 -= Modulo;
    var s2 = _s2 + s1;
    if (s2 >= Modulo) s2 -= Modulo;
    _s1 = s1;
    _s2 = s2;
  }

  public void Update(ReadOnlySpan<byte> data)
  {
    var s1 = _s1;
    var s2 = _s2;
    var offset = 0;

    if (Avx2.IsSupported && (data.Length >= Avx2BlockSize))
    {
      var weights = Avx2Weights;
      var ones = Vector256<short>.One;
      ref var dataRef = ref MemoryMarshal.GetReference(data);

      while ((data.Length - offset) >= Avx2BlockSize)
      {
        var blocks = Math.Min(Avx2MaxBlocks, (data.Length - offset) / Avx2BlockSize);
        var vPs = Vector256<uint>.Zero;
        var vS1 = Vector256<uint>.Zero;
        var vS2 = Vector256<int>.Zero;

        for (var k = 0; k < blocks; k++)
        {
          var v = Vector256.LoadUnsafe(ref Unsafe.Add(ref dataRef, offset));
          vPs = Avx2.Add(vPs, vS1);
          var sad = Avx2.SumAbsoluteDifferences(v, Vector256<byte>.Zero);
          vS1 = Avx2.Add(vS1, sad.AsUInt32());
          var mad = Avx2.MultiplyAddAdjacent(v, weights);
          vS2 = Avx2.Add(vS2, Avx2.MultiplyAddAdjacent(mad, ones));
          offset += Avx2BlockSize;
        }

        var blockS1 = Vector256.Sum(vS1);
        var blockPs = Vector256.Sum(vPs);
        var blockS2 = (uint)Vector256.Sum(vS2);
        s2 = (s2 + ((uint)blocks * Avx2BlockSize * s1) + (blockPs * Avx2BlockSize) + blockS2) % Modulo;
        s1 = (s1 + blockS1) % Modulo;
      }
    }

    while (offset < data.Length)
    {
      var chunkLen = Math.Min(Nmax, data.Length - offset);
      var chunk = data.Slice(offset, chunkLen);
      foreach (var b in chunk)
      {
        s1 += b;
        s2 += s1;
      }

      s1 %= Modulo;
      s2 %= Modulo;
      offset += chunkLen;
    }

    _s1 = s1;
    _s2 = s2;
  }

  public readonly uint Value => (_s2 << 16) | _s1;
}
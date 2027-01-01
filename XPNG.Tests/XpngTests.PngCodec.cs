using Microsoft.Win32;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace XPNG.Tests;
public partial class XpngTests
{
  [Fact]
  public void Main_RejectsCorruptedPayloadAndFileNameLengths()
  {
    var key = CreateDeterministicKey(11);
    var nameBytes = Encoding.Unicode.GetBytes("ok.txt");

    var badPayloadPath = Path.Combine(_tempDir, "bad_payload.x.png");
    File.WriteAllBytes(badPayloadPath, BuildXpng(key, 9999, (ushort)(nameBytes.Length / 2), nameBytes, [1, 2, 3, 4]));

    var badNamePath = Path.Combine(_tempDir, "bad_name.x.png");
    File.WriteAllBytes(badNamePath, BuildXpng(key, 0, 5000, nameBytes, []));

    Assert.Equal(5, XPNG.Main(["-b", badPayloadPath]));
    Assert.Equal(5, XPNG.Main(["-b", badNamePath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Theory]
  [InlineData(8, 16)]
  [InlineData(9, 2)]
  [InlineData(10, 1)]
  [InlineData(11, 1)]
  [InlineData(12, 1)]
  public void Main_RejectsUnsupportedPngIhdrFields(int ihdrOffset, byte value)
  {
    var src = Path.Combine(_tempDir, $"ihdr_{ihdrOffset}.bin");
    var pngPath = Path.Combine(_tempDir, $"ihdr_{ihdrOffset}.x.png");
    File.WriteAllBytes(src, [1, 2, 3, 4]);
    Assert.Equal(0, XPNG.Main(["-b", src]));
    var png = File.ReadAllBytes(pngPath);
    File.Delete(src);

    png[16 + ihdrOffset] = value;
    var crc = ComputeCrc32(IhdrChunkType, png.AsSpan(16, 13));
    BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(29, 4), crc);

    File.WriteAllBytes(pngPath, png);
    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void Main_RejectsUnsupportedPngFilterByte()
  {
    var key = CreateDeterministicKey(19);
    var nameBytes = Encoding.Unicode.GetBytes("bad_filter.txt");
    var pngPath = Path.Combine(_tempDir, "bad_filter.x.png");
    File.WriteAllBytes(pngPath, BuildXpng(key, 4, (ushort)(nameBytes.Length / 2), nameBytes, [1, 2, 3, 4], 1));

    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void Main_RejectsFileSmallerThanMinimumPngHeader()
  {
    var tinyPath = Path.Combine(_tempDir, "tiny.x.png");
    File.WriteAllBytes(tinyPath, new byte[10]);

    Assert.Equal(5, XPNG.Main(["-b", tinyPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void Main_CompressibleFile_IsStoredUncompressedAndRoundTrips()
  {
    var textPath = Path.Combine(_tempDir, "logs.json");
    var pngPath = Path.Combine(_tempDir, "logs.x.png");
    var content = string.Concat(Enumerable.Repeat("{\"level\":\"INFO\",\"message\":\"hello xpng raw storage\"}\n", 6000));
    var originalBytes = Encoding.UTF8.GetBytes(content);
    File.WriteAllBytes(textPath, originalBytes);

    Assert.Equal(0, XPNG.Main(["-b", textPath]));
    var pngBytes = File.ReadAllBytes(pngPath);
    var idatCount = AssertValidPngAndCountIdatChunks(pngBytes);
    Assert.True(idatCount > 1, "Expected uncompressed payload > 256 KiB to span multiple IDAT chunks.");
    Assert.Equal((ulong)originalBytes.Length, ReadRawEncodedPayloadLength(pngBytes));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    Assert.Equal(5, XPNG.Main(["-b", textPath]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "logs (1).x.png")));

    File.Delete(textPath);
    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(originalBytes, File.ReadAllBytes(textPath));
  }

  [Fact]
  public void Main_RejectsPayloadLengthWithHighBitSet()
  {
    var key = CreateDeterministicKey(41);
    var nameBytes = Encoding.Unicode.GetBytes("highbit.txt");
    byte[] payload = [1, 2, 3, 4, 5, 6, 7, 8];
    var highBitHeader = (ulong)(uint)payload.Length | (1UL << 63);
    var path = Path.Combine(_tempDir, "highbit.x.png");
    File.WriteAllBytes(path, BuildXpng(key, highBitHeader, (ushort)(nameBytes.Length / 2), nameBytes, payload));

    Assert.Equal(5, XPNG.Main(["-b", path]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Theory]
  [InlineData(65000)]
  [InlineData(65535)]
  [InlineData(65536)]
  [InlineData(131070)]
  [InlineData(220000)]
  public void Main_StoredDeflateBlockBoundaries_RoundTrip(int size)
  {
    var originalBytes = new byte[size];
    new Random(909 + size).NextBytes(originalBytes);

    var sourcePath = Path.Combine(_tempDir, $"block_{size}.bin");
    var pngPath = Path.Combine(_tempDir, $"block_{size}.x.png");
    File.WriteAllBytes(sourcePath, originalBytes);

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));
    var pngBytes = File.ReadAllBytes(pngPath);
    AssertValidPngAndCountIdatChunks(pngBytes);
    Assert.Equal((ulong)originalBytes.Length, ReadRawEncodedPayloadLength(pngBytes));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    File.Delete(sourcePath);
    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(originalBytes, File.ReadAllBytes(sourcePath));
  }

  [Fact]
  public void Main_RejectsInvalidAndTruncatedPngs_AndStopsOnFirstError()
  {
    var batchDir = Path.Combine(_tempDir, "batch");
    Directory.CreateDirectory(batchDir);

    var validSource = Path.Combine(batchDir, "sample.bin");
    var validPngPath = Path.Combine(batchDir, "sample.x.png");
    File.WriteAllBytes(validSource, Encoding.UTF8.GetBytes("valid payload data"));
    Assert.Equal(0, XPNG.Main(["-b", validSource]));
    var validPng = File.ReadAllBytes(validPngPath);
    File.Delete(validSource);
    File.Delete(validPngPath);

    var truncPath = Path.Combine(batchDir, "01_trunc.x.png");
    File.WriteAllBytes(truncPath, validPng[..(validPng.Length / 2)]);

    var badSig = (byte[])validPng.Clone();
    badSig[0] = 0x00;
    var badSigPath = Path.Combine(batchDir, "02_sig.x.png");
    File.WriteAllBytes(badSigPath, badSig);

    var badIhdrCrc = (byte[])validPng.Clone();
    badIhdrCrc[32] ^= 0xFF;
    var badIhdrPath = Path.Combine(batchDir, "03_ihdr_crc.x.png");
    File.WriteAllBytes(badIhdrPath, badIhdrCrc);

    var badIendCrc = (byte[])validPng.Clone();
    badIendCrc[^1] ^= 0xFF;
    var badIendPath = Path.Combine(batchDir, "04_iend_crc.x.png");
    File.WriteAllBytes(badIendPath, badIendCrc);

    var noIendPath = Path.Combine(batchDir, "05_no_iend.x.png");
    File.WriteAllBytes(noIendPath, validPng[..^12]);

    var badIdat = (byte[])validPng.Clone();
    badIdat[45] ^= 0xFF;
    var badIdatPath = Path.Combine(batchDir, "06_idat_crc.x.png");
    File.WriteAllBytes(badIdatPath, badIdat);

    foreach (var badFile in new[] { truncPath, badSigPath, badIhdrPath, badIendPath, noIendPath, badIdatPath }) Assert.Equal(5, XPNG.Main(["-b", badFile]));

    var goodFile = Path.Combine(batchDir, "99_good.txt");
    File.WriteAllText(goodFile, "not reached");

    Assert.Equal(5, XPNG.Main(["-b", batchDir]));
    Assert.False(File.Exists(Path.Combine(batchDir, "99_good.x.png")));
    Assert.Empty(Directory.GetFiles(batchDir, "*.tmp"));
  }

  [Fact]
  public void Main_RejectsOuterPngTruncatedTrailerExtraIdatAndTrailingBytesAfterIend()
  {
    var src = Path.Combine(_tempDir, "outer.bin");
    var validPngPath = Path.Combine(_tempDir, "outer.x.png");
    File.WriteAllBytes(src, Encoding.UTF8.GetBytes("outer zlib integrity payload"));
    Assert.Equal(0, XPNG.Main(["-b", src]));
    var validPng = File.ReadAllBytes(validPngPath);
    File.Delete(src);
    File.Delete(validPngPath);

    var ihdrChunk = validPng[8..33];
    var idatData = ExtractIdatData(validPng, out var idatCount);
    Assert.Equal(1, idatCount);

    var truncTrailerPath = Path.Combine(_tempDir, "outer_trunc_trailer.x.png");
    using (var ms = new MemoryStream())
    {
      ms.Write(PngSignature);
      ms.Write(ihdrChunk);
      WriteChunk(ms, IdatChunkType, idatData[..^4]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(truncTrailerPath, ms.ToArray());
    }

    var extraIdatPath = Path.Combine(_tempDir, "outer_extra_idat.x.png");
    using (var ms = new MemoryStream())
    {
      ms.Write(PngSignature);
      ms.Write(ihdrChunk);
      WriteChunk(ms, IdatChunkType, idatData);
      WriteChunk(ms, IdatChunkType, [0xDE, 0xAD, 0xBE, 0xEF]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(extraIdatPath, ms.ToArray());
    }

    var afterIendPath = Path.Combine(_tempDir, "outer_after_iend.x.png");
    File.WriteAllBytes(afterIendPath, [.. validPng, 0x01]);

    Assert.Equal(5, XPNG.Main(["-b", truncTrailerPath]));
    Assert.Equal(5, XPNG.Main(["-b", extraIdatPath]));
    Assert.Equal(5, XPNG.Main(["-b", afterIendPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void Main_OuterPngTrailerSplitAcrossIdatChunks_RoundTrips()
  {
    var src = Path.Combine(_tempDir, "split_trailer.bin");
    var pngPath = Path.Combine(_tempDir, "split_trailer.x.png");
    var expected = Encoding.UTF8.GetBytes("trailer split across two IDAT chunks");
    File.WriteAllBytes(src, expected);
    Assert.Equal(0, XPNG.Main(["-b", src]));
    var validPng = File.ReadAllBytes(pngPath);
    File.Delete(src);

    var ihdrChunk = validPng[8..33];
    var idatData = ExtractIdatData(validPng, out var idatCount);
    Assert.Equal(1, idatCount);
    var split = idatData.Length - 2;

    using (var ms = new MemoryStream())
    {
      ms.Write(PngSignature);
      ms.Write(ihdrChunk);
      WriteChunk(ms, IdatChunkType, idatData[..split]);
      WriteChunk(ms, IdatChunkType, idatData[split..]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(expected, File.ReadAllBytes(src));
  }

  [Fact]
  public void PngCrc32_MatchesReferenceAcrossLengths()
  {
    var rng = new Random(1337);

    foreach (var len in Enumerable.Range(0, 66).Concat([255, 1024, 65536, 70001, PngCodec.IdatChunkSize, PngCodec.IdatChunkSize + 1, PngCodec.IdatChunkSize + 15, PngCodec.IdatChunkSize + 31]))
    {
      var data = new byte[len];
      rng.NextBytes(data);
      var expected = ComputeCrc32([], data);
      Assert.Equal(expected, PngCrc32.Compute(data));
    }

    var combined = new byte[2048];
    rng.NextBytes(combined);
    var expectedCombined = ComputeCrc32([], combined);
    int[][] splitPatterns = [[65, 65], [100, 200], [17, 129, 33], [64, 64, 64], [512, 13, 499], [1, 15, 16, 31, 63, 64, 65, 128]];
    foreach (var pattern in splitPatterns)
    {
      var crc = PngCrc32.Start();
      var pos = 0;
      var idx = 0;
      while (pos < combined.Length)
      {
        var take = Math.Min(pattern[idx++ % pattern.Length], combined.Length - pos);
        crc = PngCrc32.Update(crc, combined.AsSpan(pos, take));
        pos += take;
      }

      Assert.Equal(expectedCombined, PngCrc32.Finish(crc));
    }

    var small = new byte[11];
    var medium = new byte[47];
    rng.NextBytes(small);
    rng.NextBytes(medium);
    var expectedSmall = ComputeCrc32([], small);
    var expectedMedium = ComputeCrc32([], medium);
    Parallel.For(0, 16, i =>
    {
      if ((i & 1) == 0)
        Assert.Equal(expectedSmall, PngCrc32.Compute(small));
      else
        Assert.Equal(expectedMedium, PngCrc32.Compute(medium));
    });
  }

  [Fact]
  public void Adler32_MatchesReferenceIncludingOverflowStress()
  {
    var allFf = new byte[10000];
    Array.Fill(allFf, (byte)0xFF);
    var rng = new Random(2027);

    foreach (var len in new[] { 0, 1, 15, 31, 32, 33, 63, 64, 65, 3839, 3840, 3841, 5551, 5552, 5553, 10000, 65535 })
    {
      var data = new byte[len];
      rng.NextBytes(data);
      var adler = new Adler32();
      adler.Update(data);
      Assert.Equal(ComputeReferenceAdler32(data), adler.Value);

      if (len <= allFf.Length)
      {
        var ffSlice = allFf[..len];
        var ffAdler = new Adler32();
        ffAdler.Update(ffSlice);
        Assert.Equal(ComputeReferenceAdler32(ffSlice), ffAdler.Value);
      }
    }

    var mixed = new byte[4000];
    rng.NextBytes(mixed);
    var interleaved = new Adler32();
    interleaved.UpdateByte(mixed[0]);
    interleaved.Update(mixed.AsSpan(1, 3900));
    Assert.Equal(ComputeReferenceAdler32(mixed[..3901]), interleaved.Value);
  }

  [Fact]
  public void TrailerBuffer_MatchesNaiveTracking()
  {
    byte[][] sequences =
    [
      [],
      [0x01],
      [0x01, 0x02, 0x03],
      [0x01, 0x02, 0x03, 0x04],
      [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
      [0xAA, 0xBB, 0xCC, 0xDD, 0xEE]
    ];

    byte[][] chunkSizes = [[1, 1, 1, 1, 1, 1, 1], [2, 3, 2], [5, 2], [4], [0, 3, 0, 1, 2]];
    foreach (var seq in sequences)
    foreach (var pattern in chunkSizes)
    {
      var tb = new TrailerBuffer();
      var pos = 0;
      var pIdx = 0;
      while (pos < seq.Length)
      {
        var take = Math.Min(pattern[pIdx++ % pattern.Length], seq.Length - pos);
        tb.Record(seq.AsSpan(pos, take));
        pos += take;
      }

      var ok = tb.TryReadUInt32BigEndian(out var value);
      if (seq.Length < 4)
      {
        Assert.False(ok);
      }
      else
      {
        Assert.True(ok);
        Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(seq.AsSpan(seq.Length - 4, 4)), value);
      }

      var tbByte = new TrailerBuffer();
      foreach (var b in seq) tbByte.RecordByte(b);
      var byteOk = tbByte.TryReadUInt32BigEndian(out var byteValue);
      Assert.Equal(ok, byteOk);
      if (ok) Assert.Equal(value, byteValue);
    }
  }

  [Fact]
  public void PngIdatReadStream_HandlesEmptyIdatAndRejectsMalformedChunks()
  {
    var key = CreateDeterministicKey(61);
    var nameBytes = Encoding.Unicode.GetBytes("empty_idat.txt");
    var payload = Encoding.UTF8.GetBytes("zero-length idat chunk");
    var (width, height, compressed) = BuildEncodedScanlines(
      key, (ulong)payload.Length, (ushort)(nameBytes.Length / 2), nameBytes, payload, 0);

    var emptyIdatPath = Path.Combine(_tempDir, "empty_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, []);
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, IdatChunkType, []);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(emptyIdatPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", emptyIdatPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "empty_idat.txt")));

    var noIdatPath = Path.Combine(_tempDir, "no_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(noIdatPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", noIdatPath]));

    var badIendLenPath = Path.Combine(_tempDir, "bad_iend_len.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, IendChunkType, [0x01]);
      File.WriteAllBytes(badIendLenPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", badIendLenPath]));

    var truncHeaderPath = Path.Combine(_tempDir, "trunc_chunk_hdr.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      ms.Write([0x00, 0x00, 0x00]);
      File.WriteAllBytes(truncHeaderPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", truncHeaderPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void PngPixelReadStream_DrainAndVerify_RejectsExtraDecompressedBytes()
  {
    byte[] scanline = [0, 1, 2, 3, 4, 0xFF];
    using MemoryStream raw = new(scanline);
    using PngCodec.PngPixelReadStream pixelStream = new(raw, 1, 1);

    Assert.Throws<InvalidDataException>(() => pixelStream.DrainAndVerify());
  }

  [Fact]
  public void Main_RejectsForgedTrailingBytesEndingWithValidAdler32()
  {
    var src = Path.Combine(_tempDir, "forged_tail.bin");
    var validPngPath = Path.Combine(_tempDir, "forged_tail.x.png");
    File.WriteAllBytes(src, Encoding.UTF8.GetBytes("strict stored zlib stream test"));
    Assert.Equal(0, XPNG.Main(["-b", src]));
    var validPng = File.ReadAllBytes(validPngPath);
    File.Delete(src);
    File.Delete(validPngPath);

    var ihdrChunk = validPng[8..33];
    var idatData = ExtractIdatData(validPng, out _);
    var adler = idatData[^4..];

    var sameChunkPath = Path.Combine(_tempDir, "forged_same_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      ms.Write(ihdrChunk);
      WriteChunk(ms, IdatChunkType, [.. idatData, 0xAA, 0xBB, 0xCC, 0xDD, .. adler]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(sameChunkPath, ms.ToArray());
    }

    var extraChunkPath = Path.Combine(_tempDir, "forged_extra_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      ms.Write(ihdrChunk);
      WriteChunk(ms, IdatChunkType, idatData);
      WriteChunk(ms, IdatChunkType, adler);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(extraChunkPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", sameChunkPath]));
    Assert.Equal(5, XPNG.Main(["-b", extraChunkPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void Main_RejectsExcessivePaddingDecompressionBomb()
  {
    const uint width = 1024;
    const uint height = 512;
    var key = CreateDeterministicKey(73);
    var nameBytes = Encoding.Unicode.GetBytes("bomb.txt");
    byte[] payload = [1, 2, 3, 4];
    var smallPixels = BuildEncodedPixelData(key, 74, nameBytes, payload, out _, out _, out _);

    var rowBytes = (int)width * 4;
    var firstRow = new byte[rowBytes];
    smallPixels.CopyTo(firstRow, 0);
    var zeroRow = new byte[rowBytes];

    using MemoryStream compressed = new();
    using (ZLibStream zlib = new(compressed, CompressionLevel.Fastest, true))
    {
      zlib.WriteByte(0);
      zlib.Write(firstRow);
      for (var r = 1; r < height; r++)
      {
        zlib.WriteByte(0);
        zlib.Write(zeroRow);
      }
    }

    var bombPath = Path.Combine(_tempDir, "bomb.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed.ToArray());
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(bombPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", bombPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void StoredZlibIdatWriter_StoredBlock65534Boundary_RoundTripsWithoutDuplicateFilterByte()
  {
    // 264 * 4 + 1 = 1057 B/row; 62 rows total 65,534 B, leaving 1 B in the 65,535-byte stored block before row 63.
    const uint width = 264;
    const uint height = 197;
    var expectedPixels = new byte[(int)width * (int)height * 4];
    new Random(207248).NextBytes(expectedPixels);

    using MemoryStream png = new();
    png.Write(PngSignature);
    PngCodec.WriteIhdrChunk(png, width, height);
    PngCodec.StoredZlibIdatWriter writer = new(png, width);
    writer.WritePixels(expectedPixels);
    writer.Finish();
    PngCodec.WriteChunk(png, PngCodec.IendChunkType, []);

    png.Position = 0;
    var (readW, readH) = PngCodec.ReadAndValidateHeader(png);
    Assert.Equal(width, readW);
    Assert.Equal(height, readH);
    using PngCodec.PngIdatReadStream idat = new(png);
    using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat);
    Assert.NotNull(stored);
    using PngCodec.PngPixelReadStream pixels = new(stored, readW, readH);
    var actualPixels = new byte[expectedPixels.Length];
    PngCodec.ReadExactlyOrThrow(pixels, actualPixels, "Unexpected EOF.");
    pixels.DrainAndVerify();
    stored.VerifyEndAndTrailer(pixels.ComputedAdler32);
    Assert.Equal(expectedPixels, actualPixels);
  }

  [Fact]
  public void PngIdatReadStream_RejectsNonAsciiChunkType()
  {
    byte[] badType = [0xE1, (byte)'E', (byte)'X', (byte)'t'];
    using MemoryStream ms = new();
    WriteChunk(ms, badType, []);
    WriteChunk(ms, IdatChunkType, [0x78, 0x01]);
    WriteChunk(ms, IendChunkType, []);
    ms.Position = 0;

    using PngCodec.PngIdatReadStream idat = new(ms);
    Assert.Throws<InvalidDataException>(() => idat.Read(new byte[4]));
  }

  [Fact]
  public void StoredZlibReadStream_RejectsInvalidHeaderReservedBlockTypesAndBadNlen()
  {
    using (var badHeaderPng = BuildMinimalPngFromZlib([0x78, 0x02, 0x01, 0x00, 0x00, 0xFF, 0xFF]))
    {
      using PngCodec.PngIdatReadStream idat = new(badHeaderPng);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var shortHeaderPng = BuildMinimalPngFromZlib([0x78, 0x01]))
    {
      using PngCodec.PngIdatReadStream idat = new(shortHeaderPng);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var dictPng = BuildMinimalPngFromZlib([0x78, 0x20, 0x01, 0x00, 0x00, 0xFF, 0xFF]))
    {
      using PngCodec.PngIdatReadStream idat = new(dictPng);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var reservedFirst = BuildMinimalPngFromZlib([0x78, 0x01, 0x06, 0x00, 0x00, 0xFF, 0xFF]))
    {
      using PngCodec.PngIdatReadStream idat = new(reservedFirst);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var reservedSecond = BuildMinimalPngFromZlib([
             0x78, 0x01,
             0x00, 0x01, 0x00, 0xFE, 0xFF, 0xAA,
             0x07, 0x00, 0x00, 0xFF, 0xFF
           ]))
    {
      using PngCodec.PngIdatReadStream idat = new(reservedSecond);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      var buf = new byte[16];
      Assert.Equal(1, stored.Read(buf));
      Assert.Throws<InvalidDataException>(() => stored.Read(buf));
    }

    using (var badNlen = BuildMinimalPngFromZlib([0x78, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB]))
    {
      using PngCodec.PngIdatReadStream idat = new(badNlen);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      Assert.Throws<InvalidDataException>(() => stored.Read(new byte[8]));
    }

    static MemoryStream BuildMinimalPngFromZlib(byte[] zlibData)
    {
      MemoryStream ms = new();
      WriteChunk(ms, IdatChunkType, zlibData);
      WriteChunk(ms, IendChunkType, []);
      ms.Position = 0;
      return ms;
    }
  }

  [Fact]
  public void Main_MixedStream_RejectsForgedTrailingBytesEndingWithValidAdler32()
  {
    var key = CreateDeterministicKey(97);
    var nameBytes = Encoding.Unicode.GetBytes("mixed_forged.txt");
    var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("mixed forged tail ", 200)));
    var pixelData = BuildEncodedPixelData(key, 96, nameBytes, payload, out var width, out var height, out var rowBytes);
    var scanlines = BuildUncompressedScanlines(pixelData, rowBytes, (int)height);

    var firstLen = rowBytes + 1;
    byte[] huffmanBlock;
    using (MemoryStream rawDeflate = new())
    {
      using (DeflateStream deflate = new(rawDeflate, CompressionLevel.Optimal, true))
      {
        deflate.Write(scanlines, firstLen, scanlines.Length - firstLen);
      }

      huffmanBlock = rawDeflate.ToArray();
    }

    Span<byte> adlerBuf = stackalloc byte[4];
    BinaryPrimitives.WriteUInt32BigEndian(adlerBuf, ComputeReferenceAdler32(scanlines));
    using MemoryStream zlibBytes = new();
    zlibBytes.Write([0x78, 0x01]);
    zlibBytes.WriteByte(0x00);
    Span<byte> lenHeader = stackalloc byte[4];
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[..2], (ushort)firstLen);
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[2..4], (ushort)~firstLen);
    zlibBytes.Write(lenHeader);
    zlibBytes.Write(scanlines, 0, firstLen);
    zlibBytes.Write(huffmanBlock);
    zlibBytes.Write(adlerBuf);
    byte[] forged = [.. zlibBytes.ToArray(), 0xAA, 0xBB, 0xCC, 0xDD, .. adlerBuf.ToArray()];

    var pngPath = Path.Combine(_tempDir, "mixed_forged.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, forged);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void XpngProcessor_Utf16LeCodeUnits_PreserveUnpairedSurrogates()
  {
    Assert.Empty(XpngProcessor.EncodeUtf16LeCodeUnits(string.Empty));
    Assert.Equal(string.Empty, XpngProcessor.DecodeUtf16LeCodeUnits([]));
    Assert.Equal("A", XpngProcessor.DecodeUtf16LeCodeUnits([0x41, 0x00, 0x99]));

    const string nameWithSurrogates = "bad\uD800\uDCFF😀name.txt";
    var encoded = XpngProcessor.EncodeUtf16LeCodeUnits(nameWithSurrogates);
    var decoded = XpngProcessor.DecodeUtf16LeCodeUnits(encoded);

    Assert.Equal(nameWithSurrogates.Length * 2, encoded.Length);
    Assert.Equal(nameWithSurrogates, decoded);
  }

  [Fact]
  public void PngIdatReadStream_HandlesPostIdatAncillaryAndRejectsOversizedOrNonConsecutiveIdat()
  {
    var key = CreateDeterministicKey(109);
    var nameBytes = Encoding.Unicode.GetBytes("post_anc.txt");
    var payload = Encoding.UTF8.GetBytes("ancillary chunk after IDAT");
    var (width, height, compressed) = BuildEncodedScanlines(
      key, (ulong)payload.Length, (ushort)(nameBytes.Length / 2), nameBytes, payload, 0);

    var postAncPath = Path.Combine(_tempDir, "post_anc.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, Encoding.ASCII.GetBytes("tEXt"), Encoding.ASCII.GetBytes("Author\0XPNG"));
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(postAncPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", postAncPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "post_anc.txt")));

    var badAncBytes = File.ReadAllBytes(postAncPath);
    badAncBytes[^13] ^= 0xFF;
    var badPostAncPath = Path.Combine(_tempDir, "post_anc_bad.x.png");
    File.WriteAllBytes(badPostAncPath, badAncBytes);
    Assert.Equal(5, XPNG.Main(["-b", badPostAncPath]));

    using (MemoryStream ms = new())
    {
      Span<byte> header = stackalloc byte[8];
      BinaryPrimitives.WriteUInt32BigEndian(header[..4], 0x8000_0000u);
      IdatChunkType.CopyTo(header[4..]);
      ms.Write(header);
      ms.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(ms);
      Assert.Throws<InvalidDataException>(() => idat.Read(new byte[16]));
    }

    var gapAfterEmptyPath = Path.Combine(_tempDir, "gap_after_empty_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, []);
      WriteChunk(ms, Encoding.ASCII.GetBytes("tEXt"), Encoding.ASCII.GetBytes("Gap\0Bad"));
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(gapAfterEmptyPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", gapAfterEmptyPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void SkipAndVerifyChunkData_RejectsTruncationAndBadCrc()
  {
    byte[] data = [1, 2, 3, 4];
    var crcInit = PngCrc32.Update(PngCrc32.Start(), Encoding.ASCII.GetBytes("tEXt"));

    using (MemoryStream truncated = new(data[..2]))
    {
      Assert.Throws<InvalidDataException>(() => PngCodec.SkipAndVerifyChunkData(truncated, (uint)data.Length, crcInit, "tEXt"));
    }

    using (MemoryStream badCrc = new())
    {
      badCrc.Write(data);
      badCrc.Write([0xDE, 0xAD, 0xBE, 0xEF]);
      badCrc.Position = 0;
      Assert.Throws<InvalidDataException>(() => PngCodec.SkipAndVerifyChunkData(badCrc, (uint)data.Length, crcInit, "tEXt"));
    }
  }

  [Fact]
  public void StoredZlibReadStream_RejectsBadCmfTrailerMismatchAndTrailingStoredBytes()
  {
    using (var badCm = BuildChunkStream([0x70, 0x1A, 0x01, 0x00, 0x00, 0xFF, 0xFF]))
    {
      using PngCodec.PngIdatReadStream idat = new(badCm);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var badCinfo = BuildChunkStream([0x88, 0x10, 0x01, 0x00, 0x00, 0xFF, 0xFF]))
    {
      using PngCodec.PngIdatReadStream idat = new(badCinfo);
      Assert.Throws<InvalidDataException>(() => PngCodec.StoredZlibReadStream.TryCreate(idat));
    }

    using (var badTrailer = BuildChunkStream([0x78, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]))
    {
      using PngCodec.PngIdatReadStream idat = new(badTrailer);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      Assert.Equal(0, stored.Read(new byte[8]));
      Assert.Throws<InvalidDataException>(() => stored.VerifyEndAndTrailer(1u));
    }

    using (var trailingBlock = BuildChunkStream([
             0x78, 0x01,
             0x00, 0x01, 0x00, 0xFE, 0xFF, 0xAA,
             0x01, 0x01, 0x00, 0xFE, 0xFF, 0xBB,
             0x00, 0x00, 0x00, 0x01
           ]))
    {
      using PngCodec.PngIdatReadStream idat = new(trailingBlock);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      var one = new byte[1];
      Assert.Equal(1, stored.Read(one));
      Assert.Throws<InvalidDataException>(() => stored.VerifyEndAndTrailer(1u));
    }

    static MemoryStream BuildChunkStream(byte[] zlibData)
    {
      MemoryStream ms = new();
      WriteChunk(ms, IdatChunkType, zlibData);
      WriteChunk(ms, IendChunkType, []);
      ms.Position = 0;
      return ms;
    }
  }

  [Fact]
  public void PngCodec_HandlesSingleByteReadsAndRejectsTruncatedCrc()
  {
    var srcData = Encoding.UTF8.GetBytes("single byte stream test");
    var srcPath = Path.Combine(_tempDir, "single_byte.bin");
    var pngPath = Path.Combine(_tempDir, "single_byte.x.png");
    File.WriteAllBytes(srcPath, srcData);
    Assert.Equal(0, XPNG.Main(["-b", srcPath]));
    var pngBytes = File.ReadAllBytes(pngPath);

    using (SingleByteReadStream singleByte = new(pngBytes))
    {
      var (width, height) = PngCodec.ReadAndValidateHeader(singleByte);
      Assert.True((width > 0) && (height > 0));
      using PngCodec.PngIdatReadStream idat = new(singleByte);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      using PngCodec.PngPixelReadStream pixels = new(stored, width, height);
      pixels.DrainAndVerify();
      stored.VerifyEndAndTrailer(pixels.ComputedAdler32);
    }

    using (MemoryStream truncatedCrc = new(pngBytes[..^2]))
    {
      var (width, height) = PngCodec.ReadAndValidateHeader(truncatedCrc);
      using PngCodec.PngIdatReadStream idat = new(truncatedCrc);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      using PngCodec.PngPixelReadStream pixels = new(stored, width, height);
      pixels.DrainAndVerify();
      Assert.Throws<InvalidDataException>(() => stored.VerifyEndAndTrailer(pixels.ComputedAdler32));
    }
  }

  [Fact]
  public void PngCodec_EmptyBufferReadsAndTruncatedStoredBlocksAndScanlines()
  {
    using (MemoryStream ms = new())
    {
      WriteChunk(ms, IdatChunkType, [0x78, 0x01, 0x01, 0x02]);
      WriteChunk(ms, IendChunkType, []);
      ms.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(ms);
      Assert.Equal(0, idat.Read(Span<byte>.Empty));
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      Assert.Equal(0, stored.Read(Span<byte>.Empty));
      Assert.Throws<InvalidDataException>(() => stored.Read(new byte[4]));
    }

    using (MemoryStream ms = new())
    {
      WriteChunk(ms, IdatChunkType, [0x78, 0x01, 0x01, 0x04, 0x00, 0xFB, 0xFF, 0xAA]);
      WriteChunk(ms, IendChunkType, []);
      ms.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(ms);
      using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
      Assert.Equal(1, stored.Read(new byte[4]));
      Assert.Throws<InvalidDataException>(() => stored.Read(new byte[4]));
    }

    using (MemoryStream empty = new([]))
    using (PngCodec.PngPixelReadStream pixels = new(empty, 1, 1))
    {
      Assert.Equal(0, pixels.Read(Span<byte>.Empty));
      Assert.Throws<InvalidDataException>(() => pixels.Read(new byte[4]));
    }

    using (MemoryStream shortRow = new([0x00, 0x01, 0x02]))
    using (PngCodec.PngPixelReadStream pixels = new(shortRow, 1, 1))
    {
      var buf = new byte[4];
      Assert.Equal(2, pixels.Read(buf));
      Assert.Throws<InvalidDataException>(() => pixels.Read(buf));
    }
  }

  [Theory]
  [InlineData(9u)]
  [InlineData(11u)]
  [InlineData(10u + (ushort.MaxValue * 2u) + 2u)]
  public void Main_RejectsInvalidMetadataPlaintextLengths(uint badMetaLen)
  {
    var preamble = new byte[XpngCrypto.EmbeddedPreambleSize];
    XpngCrypto.WriteMaskedHeader(preamble, XpngCrypto.ModeEmbeddedKey);
    var pixels = new byte[128];
    preamble.CopyTo(pixels, 0);
    BinaryPrimitives.WriteUInt32LittleEndian(pixels.AsSpan(XpngCrypto.EmbeddedPreambleSize, 4), badMetaLen);

    var pngPath = Path.Combine(_tempDir, $"bad_metalen_{badMetaLen}.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(8, 4));
      WriteChunk(ms, IdatChunkType, CompressScanlines(pixels, 32, 4, 0));
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  [Fact]
  public void StoredZlibIdatWriter_ZeroWidth_ThrowsArgumentOutOfRangeException()
  {
    using MemoryStream png = new();
    Assert.Throws<ArgumentOutOfRangeException>(() => new PngCodec.StoredZlibIdatWriter(png, 0));
  }

  [Fact]
  public void StoredZlibIdatWriter_FinishWithoutPixels_EmitsEmptyFinalBlockAndValidTrailer()
  {
    using MemoryStream png = new();
    png.Write(PngSignature);
    WriteChunk(png, IhdrChunkType, BuildIhdrData(1, 1));
    PngCodec.StoredZlibIdatWriter writer = new(png, 1);
    writer.Finish();
    PngCodec.WriteChunk(png, PngCodec.IendChunkType, []);

    png.Position = 0;
    PngCodec.ReadAndValidateHeader(png);
    using (PngCodec.PngIdatReadStream idat = new(png))
    using (var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!)
    {
      Assert.Equal(-1, stored.ReadByte());
      stored.VerifyEndAndTrailer(1u);
    }

    png.Position = 0;
    PngCodec.ReadAndValidateHeader(png);
    using (PngCodec.PngIdatReadStream idat = new(png))
    using (ZLibStream zlib = new(idat, CompressionMode.Decompress))
    using (MemoryStream decompressed = new())
    {
      zlib.CopyTo(decompressed);
      Assert.Empty(decompressed.ToArray());
    }
  }

  [Fact]
  public void StoredZlibIdatWriter_NarrowImageSpanningMultiple256KiBIdatChunks_RoundTripsAndReadByteReachesEof()
  {
    const uint width = 1;
    const uint height = 120_000;
    var expectedPixels = new byte[width * height * PngCodec.BytesPerPixel];
    new Random(909).NextBytes(expectedPixels);

    using MemoryStream png = new();
    png.Write(PngSignature);
    PngCodec.WriteIhdrChunk(png, width, height);
    PngCodec.StoredZlibIdatWriter writer = new(png, width);
    writer.WritePixels(expectedPixels.AsSpan(0, 262_137));
    writer.WritePixels(expectedPixels.AsSpan(262_137));
    writer.Finish();
    PngCodec.WriteChunk(png, PngCodec.IendChunkType, []);

    var pngBytes = png.ToArray();
    Assert.True(AssertValidPngAndCountIdatChunks(pngBytes) >= 3);

    png.Position = 0;
    var (readWidth, readHeight) = PngCodec.ReadAndValidateHeader(png);
    Assert.Equal(width, readWidth);
    Assert.Equal(height, readHeight);
    using PngCodec.PngIdatReadStream idat = new(png);
    using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
    using PngCodec.PngPixelReadStream pixels = new(stored, readWidth, readHeight);

    var restored = new byte[expectedPixels.Length];
    PngCodec.ReadExactlyOrThrow(pixels, restored, "Truncated multi-IDAT narrow image pixels.");
    pixels.DrainAndVerify();
    stored.VerifyEndAndTrailer(pixels.ComputedAdler32);
    Assert.Equal(expectedPixels, restored);
    Assert.Equal(-1, stored.ReadByte());
    Assert.Equal(-1, idat.ReadByte());
  }

  [Fact]
  public void StoredZlibIdatWriter_RowStartAtLastByteOfIdatChunk_RoundTripsWithoutDuplicateFilterByte()
  {
    // Row 1 fills 262,143 B of the first 262,144-byte IDAT chunk (zlib/block headers + 4 stored blocks), leaving 1 B for row 2's start.
    const uint width = 65_530;
    const uint height = 2;
    var expectedPixels = new byte[width * height * PngCodec.BytesPerPixel];
    new Random(2718).NextBytes(expectedPixels);

    using MemoryStream png = new();
    png.Write(PngSignature);
    WriteChunk(png, IhdrChunkType, BuildIhdrData(width, height));
    PngCodec.StoredZlibIdatWriter writer = new(png, width);
    writer.WritePixels(expectedPixels);
    writer.Finish();
    PngCodec.WriteChunk(png, PngCodec.IendChunkType, []);

    Assert.Equal(3, AssertValidPngAndCountIdatChunks(png.ToArray()));

    png.Position = 0;
    PngCodec.ReadAndValidateHeader(png);
    using PngCodec.PngIdatReadStream idat = new(png);
    using var stored = PngCodec.StoredZlibReadStream.TryCreate(idat)!;
    using PngCodec.PngPixelReadStream pixels = new(stored, width, height);
    var restored = new byte[expectedPixels.Length];
    PngCodec.ReadExactlyOrThrow(pixels, restored, "Truncated IDAT-boundary pixels.");
    pixels.DrainAndVerify();
    stored.VerifyEndAndTrailer(pixels.ComputedAdler32);
    Assert.Equal(expectedPixels, restored);
  }
}

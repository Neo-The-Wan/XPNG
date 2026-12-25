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
using Xunit;

namespace XPNG.Tests;
/// <summary>
/// Focused unit and integration tests for <see cref="XPNG"/> using an isolated temporary directory per test.
/// Methods run sequentially within this single class, which keeps cwd-mutating tests isolated.
/// </summary>
public partial class XpngTests : IDisposable
{
  private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  private static readonly byte[] IhdrChunkType = [(byte)'I', (byte)'H', (byte)'D', (byte)'R'];
  private static readonly byte[] IdatChunkType = [(byte)'I', (byte)'D', (byte)'A', (byte)'T'];
  private static readonly byte[] IendChunkType = [(byte)'I', (byte)'E', (byte)'N', (byte)'D'];
  private static readonly uint[] CrcTable = BuildCrcTable();

  private readonly string _tempDir;

  /// <summary>Creates a fresh isolated temporary directory for the test instance.</summary>
  public XpngTests()
  {
    _tempDir = Path.Combine(Path.GetTempPath(), $"xpng_tests_{Guid.NewGuid():N}");
    Directory.CreateDirectory(_tempDir);
  }

  /// <summary>Removes the temporary directory after clearing any <see cref="FileAttributes.ReadOnly"/> flags.</summary>
  public void Dispose()
  {
    if (!Directory.Exists(_tempDir)) return;

    // Clear ReadOnly attributes set by metadata tests before deleting the temp tree.
    foreach (var file in Directory.EnumerateFiles(_tempDir, "*", SearchOption.AllDirectories))
      try
      {
        File.SetAttributes(file, FileAttributes.Normal);
      }
      catch
      {
        // Best-effort cleanup.
      }

    try
    {
      Directory.Delete(_tempDir, true);
    }
    catch
    {
      // Best-effort cleanup.
    }
  }

  private sealed class CancellingAfterBytesStream(byte[] data, int cancelAfterBytes, CancellationTokenSource cts) : PngCodec.ReadOnlyStream
  {
    private int _pos;

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || (_pos >= data.Length)) return 0;
      var toCopy = Math.Min(buffer.Length, data.Length - _pos);
      data.AsSpan(_pos, toCopy).CopyTo(buffer);
      _pos += toCopy;
      if (_pos >= cancelAfterBytes) cts.Cancel();
      return toCopy;
    }
  }

  private sealed class DeleteOnEndProgressReporter(string pathToDelete) : IProgressReporter
  {
    public List<ProgressStage> Stages { get; } = [];
    public List<bool> Results { get; } = [];

    public void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage)
    {
      Stages.Add(stage);
    }

    public void Report(ulong processedBytes, ulong totalBytes)
    {
    }

    public void EndFile(bool succeeded = true)
    {
      Results.Add(succeeded);
      if (Results.Count == 1) File.Delete(pathToDelete);
    }

    public void Dispose()
    {
    }
  }

  private sealed class SingleByteReadStream(byte[] data) : PngCodec.ReadOnlyStream
  {
    private int _pos;

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || (_pos >= data.Length)) return 0;
      buffer[0] = data[_pos++];
      return 1;
    }
  }

  [DllImport("user32.dll", EntryPoint = "PostMessageW", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

  private sealed class LateCancellingProgressReporter(CancellationTokenSource cts) : IProgressReporter
  {
    public void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage)
    {
    }

    public void Report(ulong processedBytes, ulong totalBytes)
    {
    }

    public void EndFile(bool succeeded = true)
    {
      cts.Cancel();
    }

    public void Dispose()
    {
    }
  }

  private sealed class CancellingProgressReporter(CancellationTokenSource cts, int targetFileIndex, ulong minProcessedBytes) : IProgressReporter
  {
    private int _currentFileIndex = -1;

    public void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage)
    {
      _currentFileIndex = fileIndex;
    }

    public void Report(ulong processedBytes, ulong totalBytes)
    {
      if ((_currentFileIndex == targetFileIndex) && (processedBytes >= minProcessedBytes)) cts.Cancel();
    }

    public void EndFile(bool succeeded = true)
    {
    }

    public void Dispose()
    {
    }
  }

  private sealed class RecordingProgressReporter : IProgressReporter
  {
    public List<(int Index, int Count, string FileName, ProgressStage Stage)> Begun { get; } = [];
    public List<(ulong Processed, ulong Total)> Reports { get; } = [];
    public int EndCount { get; private set; }
    public List<bool> EndResults { get; } = [];
    public bool Disposed { get; private set; }

    public void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage)
    {
      Begun.Add((fileIndex, fileCount, fileName, stage));
    }

    public void Report(ulong processedBytes, ulong totalBytes)
    {
      Reports.Add((processedBytes, totalBytes));
    }

    public void EndFile(bool succeeded = true)
    {
      EndCount++;
      EndResults.Add(succeeded);
    }

    public void Dispose()
    {
      Disposed = true;
    }
  }

  private static int AssertValidPngAndCountIdatChunks(byte[] bytes)
  {
    Assert.True(bytes.Length >= (8 + 25 + 12));
    Assert.Equal(PngSignature, bytes[..8]);

    var pos = 8;
    var ihdrLen = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(pos, 4));
    Assert.Equal(13u, ihdrLen);
    Assert.Equal(IhdrChunkType, bytes[(pos + 4)..(pos + 8)]);
    var ihdrData = bytes[(pos + 8)..(pos + 21)];
    var ihdrCrc = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(pos + 21, 4));
    Assert.Equal(ComputeCrc32(IhdrChunkType, ihdrData), ihdrCrc);

    var width = BinaryPrimitives.ReadUInt32BigEndian(ihdrData.AsSpan(0, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(ihdrData.AsSpan(4, 4));
    Assert.True((width > 0) && (height > 0));
    Assert.Equal(8, ihdrData[8]);
    Assert.Equal(6, ihdrData[9]);
    Assert.Equal(0, ihdrData[10]);
    Assert.Equal(0, ihdrData[11]);
    Assert.Equal(0, ihdrData[12]);

    pos += 25;
    var idatCount = 0;
    using var compressed = new MemoryStream();
    var seenIend = false;

    while (pos < bytes.Length)
    {
      var length = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(pos, 4));
      var type = bytes[(pos + 4)..(pos + 8)];
      var data = bytes[(pos + 8)..(pos + 8 + (int)length)];
      var crc = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(pos + 8 + (int)length, 4));
      Assert.Equal(ComputeCrc32(type, data), crc);
      pos += 12 + (int)length;

      if (type.SequenceEqual(IdatChunkType))
      {
        idatCount++;
        compressed.Write(data);
      }
      else if (type.SequenceEqual(IendChunkType))
      {
        Assert.Equal(0u, length);
        Assert.Equal(0xAE426082u, crc);
        seenIend = true;
        break;
      }
    }

    Assert.True(idatCount > 0);
    Assert.True(seenIend);
    Assert.Equal(bytes.Length, pos);

    compressed.Position = 0;
    using var raw = new MemoryStream();
    using (var zlib = new ZLibStream(compressed, CompressionMode.Decompress))
    {
      zlib.CopyTo(raw);
    }

    var scanlines = raw.ToArray();
    var stride = 1 + ((int)width * 4);
    Assert.Equal(stride * (int)height, scanlines.Length);
    for (var row = 0; row < height; row++) Assert.Equal(0, scanlines[row * stride]);

    return idatCount;
  }

  // Builds raw 4:3 RGBA pixel data with an XPNG v2 embedded-key AES-256-GCM header, metadata chunk, and payload chunks.
  // Optional payloadLength/fileNameLength overrides let tests forge mismatched header fields.
  private static byte[] BuildEncodedPixelData(
    byte[] key,
    int anchorSeed,
    byte[] nameBytes,
    byte[] payload,
    out uint width,
    out uint height,
    out int rowBytes,
    ulong? payloadLength = null,
    ushort? fileNameLength = null)
  {
    var preamble = new byte[XpngCrypto.EmbeddedPreambleSize];
    var anchor = new byte[XpngCrypto.AnchorSize];
    var rng = new Random(anchorSeed);
    rng.NextBytes(anchor);
    XpngCrypto.WriteMaskedHeaderWithAnchor(preamble, anchor, XpngCrypto.ModeEmbeddedKey);
    key.CopyTo(preamble, XpngCrypto.MaskedHeaderPrefixSize);
    var baseNonce = preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.KeySize, XpngCrypto.NonceSize);
    rng.NextBytes(baseNonce);

    var metaPlaintextLen = 10 + nameBytes.Length;
    var metaPlaintext = new byte[metaPlaintextLen];
    BinaryPrimitives.WriteUInt64LittleEndian(metaPlaintext.AsSpan(0, 8), payloadLength ?? (ulong)payload.Length);
    BinaryPrimitives.WriteUInt16LittleEndian(metaPlaintext.AsSpan(8, 2), fileNameLength ?? (ushort)(nameBytes.Length / 2));
    nameBytes.CopyTo(metaPlaintext, 10);

    var metaCiphertext = new byte[metaPlaintextLen];
    var metaTag = new byte[XpngCrypto.TagSize];
    var metaNonce = new byte[XpngCrypto.NonceSize];
    XpngCrypto.DeriveChunkNonce(baseNonce, 0, metaNonce);
    var metaAad = XpngCrypto.BuildMetadataAad(preamble, false, metaPlaintextLen);

    using var aesGcm = new AesGcm(key, XpngCrypto.TagSize);
    aesGcm.Encrypt(metaNonce, metaPlaintext, metaCiphertext, metaTag, metaAad);

    using var stream = new MemoryStream();
    stream.Write(preamble);
    Span<byte> metaLenBuf = stackalloc byte[4];
    BinaryPrimitives.WriteUInt32LittleEndian(metaLenBuf, (uint)metaPlaintextLen);
    stream.Write(metaLenBuf);
    stream.Write(metaCiphertext);
    stream.Write(metaTag);

    var remaining = payload.Length;
    var offset = 0;
    var chunkIndex = 1UL;
    Span<byte> chunkNonce = stackalloc byte[XpngCrypto.NonceSize];
    var chunkTag = new byte[XpngCrypto.TagSize];
    Span<byte> chunkAad = stackalloc byte[XpngCrypto.NonceSize + 13];
    while (remaining > 0)
    {
      var chunkLen = Math.Min(remaining, XpngCrypto.ChunkSize);
      remaining -= chunkLen;
      var isFinal = remaining == 0;
      var chunkCipher = new byte[chunkLen];
      XpngCrypto.DeriveChunkNonce(baseNonce, chunkIndex, chunkNonce);
      XpngCrypto.BuildPayloadAad(baseNonce, chunkIndex, isFinal, chunkLen, chunkAad);
      aesGcm.Encrypt(chunkNonce, payload.AsSpan(offset, chunkLen), chunkCipher, chunkTag, chunkAad);
      stream.Write(chunkCipher);
      stream.Write(chunkTag);
      offset += chunkLen;
      chunkIndex++;
    }

    var body = stream.ToArray();
    var actualImageSize = (ulong)body.Length;
    var pixels = ((actualImageSize - 1) / 4) + 1;
    height = (uint)Math.Max(1.0, Math.Sqrt(pixels - (pixels / 4)));
    width = (uint)(((pixels - 1) / height) + 1);
    rowBytes = (int)width * 4;

    var pixelData = new byte[rowBytes * (int)height];
    body.CopyTo(pixelData, 0);
    return pixelData;
  }

  // Prepends a 0x00 filter byte to each RGBA row to match PNG scanline layout.
  private static byte[] BuildUncompressedScanlines(byte[] pixelData, int rowBytes, int height)
  {
    var scanlines = new byte[(rowBytes + 1) * height];
    for (var row = 0; row < height; row++) Buffer.BlockCopy(pixelData, row * rowBytes, scanlines, (row * (rowBytes + 1)) + 1, rowBytes);
    return scanlines;
  }

  private static byte[] BuildXpng(
    byte[] key,
    ulong payloadLength,
    ushort fileNameLength,
    byte[] nameBytes,
    byte[] payload,
    byte filterByte = 0,
    (string Type, byte[] Data)? extraChunkBeforeIdat = null)
  {
    var (width, height, compressed) = BuildEncodedScanlines(key, payloadLength, fileNameLength, nameBytes, payload, filterByte);

    using var output = new MemoryStream();
    output.Write(PngSignature);
    WriteChunk(output, IhdrChunkType, BuildIhdrData(width, height));
    if (extraChunkBeforeIdat.HasValue) WriteChunk(output, Encoding.ASCII.GetBytes(extraChunkBeforeIdat.Value.Type), extraChunkBeforeIdat.Value.Data);
    WriteChunk(output, IdatChunkType, compressed);
    WriteChunk(output, IendChunkType, []);
    return output.ToArray();
  }

  private static byte[] BuildXpngWithSplitIdatAndGap(byte[] key, byte[] nameBytes, byte[] payload)
  {
    var (width, height, compressed) = BuildEncodedScanlines(
      key, (ulong)payload.Length, (ushort)(nameBytes.Length / 2), nameBytes, payload, 0);
    var split = compressed.Length / 2;

    using var output = new MemoryStream();
    output.Write(PngSignature);
    WriteChunk(output, IhdrChunkType, BuildIhdrData(width, height));
    WriteChunk(output, IdatChunkType, compressed[..split]);
    WriteChunk(output, Encoding.ASCII.GetBytes("tEXt"), Encoding.ASCII.GetBytes("Gap\0Invalid"));
    WriteChunk(output, IdatChunkType, compressed[split..]);
    WriteChunk(output, IendChunkType, []);
    return output.ToArray();
  }

  private static byte[] CompressScanlines(byte[] pixelData, int rowBytes, int height, byte filterByte)
  {
    using var compressed = new MemoryStream();
    using (var zlib = new ZLibStream(compressed, CompressionLevel.NoCompression, true))
    {
      for (var row = 0; row < height; row++)
      {
        zlib.WriteByte(filterByte);
        zlib.Write(pixelData, row * rowBytes, rowBytes);
      }
    }

    return compressed.ToArray();
  }

  private static byte[] BuildIhdrData(uint width, uint height)
  {
    var ihdr = new byte[13];
    BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), width);
    BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4, 4), height);
    ihdr[8] = 8;
    ihdr[9] = 6;
    return ihdr;
  }

  private static void WriteChunk(Stream output, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
  {
    Span<byte> header = stackalloc byte[8];
    BinaryPrimitives.WriteUInt32BigEndian(header[..4], (uint)data.Length);
    type.CopyTo(header[4..]);
    output.Write(header);
    if (!data.IsEmpty) output.Write(data);

    Span<byte> crc = stackalloc byte[4];
    BinaryPrimitives.WriteUInt32BigEndian(crc, ComputeCrc32(type, data));
    output.Write(crc);
  }

  private static uint ComputeCrc32(ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
  {
    var crc = 0xFFFF_FFFFu;
    foreach (var b in type) crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
    foreach (var b in data) crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFF_FFFFu;
  }

  private static byte[] ExtractIdatData(byte[] pngBytes, out int idatCount)
  {
    var pos = 33; // After 8-byte signature and 25-byte IHDR chunk.
    idatCount = 0;
    using var idatStream = new MemoryStream();
    while (pos < pngBytes.Length)
    {
      var length = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(pos, 4));
      var type = pngBytes[(pos + 4)..(pos + 8)];
      var data = pngBytes[(pos + 8)..(pos + 8 + (int)length)];
      pos += 12 + (int)length;
      if (type.SequenceEqual(IdatChunkType))
      {
        idatCount++;
        idatStream.Write(data);
      }

      if (type.SequenceEqual(IendChunkType)) break;
    }

    return idatStream.ToArray();
  }

  // Decompresses IDAT chunks and strips each scanline's leading filter byte; assumes a valid 8-bit RGBA PNG layout.
  private static byte[] ReadRawPngPixels(byte[] pngBytes)
  {
    var pos = 8;
    var ihdr = pngBytes[(pos + 8)..(pos + 21)];
    var width = BinaryPrimitives.ReadUInt32BigEndian(ihdr.AsSpan(0, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(ihdr.AsSpan(4, 4));
    pos += 25;

    using var compressed = new MemoryStream();
    while (pos < pngBytes.Length)
    {
      var length = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(pos, 4));
      var type = pngBytes[(pos + 4)..(pos + 8)];
      var data = pngBytes[(pos + 8)..(pos + 8 + (int)length)];
      pos += 12 + (int)length;
      if (type.SequenceEqual(IdatChunkType)) compressed.Write(data);
      if (type.SequenceEqual(IendChunkType)) break;
    }

    compressed.Position = 0;
    using var raw = new MemoryStream();
    using (var zlib = new ZLibStream(compressed, CompressionMode.Decompress))
    {
      zlib.CopyTo(raw);
    }

    var scanlines = raw.ToArray();
    var rowBytes = (int)width * 4;
    var pixels = new byte[rowBytes * (int)height];
    for (var row = 0; row < height; row++) Buffer.BlockCopy(scanlines, (row * (rowBytes + 1)) + 1, pixels, row * rowBytes, rowBytes);
    return pixels;
  }

  private static ulong ReadRawEncodedPayloadLength(byte[] pngBytes)
  {
    var pixels = ReadRawPngPixels(pngBytes);
    ReadOnlySpan<byte> preamble = pixels.AsSpan(0, XpngCrypto.EmbeddedPreambleSize);
    Assert.True(XpngCrypto.TryReadMaskedHeader(preamble, out var mode));
    Assert.Equal(XpngCrypto.ModeEmbeddedKey, mode);

    var key = preamble.Slice(XpngCrypto.MaskedHeaderPrefixSize, XpngCrypto.KeySize);
    var baseNonce = preamble.Slice(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.KeySize, XpngCrypto.NonceSize);
    var metaPlaintextLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(pixels.AsSpan(XpngCrypto.EmbeddedPreambleSize, 4));
    var metaOffset = XpngCrypto.EmbeddedPreambleSize + 4;
    var metaCipher = pixels.AsSpan(metaOffset, metaPlaintextLen);
    var metaTag = pixels.AsSpan(metaOffset + metaPlaintextLen, XpngCrypto.TagSize);
    var metaPlain = new byte[metaPlaintextLen];
    Span<byte> metaNonce = stackalloc byte[XpngCrypto.NonceSize];
    XpngCrypto.DeriveChunkNonce(baseNonce, 0, metaNonce);
    var metaAad = XpngCrypto.BuildMetadataAad(preamble, false, metaPlaintextLen);

    using var aesGcm = new AesGcm(key, XpngCrypto.TagSize);
    aesGcm.Decrypt(metaNonce, metaCipher, metaTag, metaPlain, metaAad);
    return BinaryPrimitives.ReadUInt64LittleEndian(metaPlain.AsSpan(0, 8));
  }

  private static byte[] CreateDeterministicKey(int rngSeed)
  {
    var key = new byte[XpngCrypto.KeySize];
    new Random(rngSeed).NextBytes(key);
    if (key.All(b => b == 0)) key[0] = 1;
    return key;
  }

  private static uint ComputeReferenceAdler32(ReadOnlySpan<byte> data)
  {
    const uint modulo = 65521u;
    var s1 = 1u;
    var s2 = 0u;
    foreach (var b in data)
    {
      s1 = (s1 + b) % modulo;
      s2 = (s2 + s1) % modulo;
    }

    return (s2 << 16) | s1;
  }
}

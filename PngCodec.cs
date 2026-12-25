using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;

namespace XPNG;

/// <summary>Low-level PNG chunk reading/writing and streaming scanline codecs for 8-bit RGBA PNG files.</summary>
internal static class PngCodec
{
  public static readonly byte[] Signature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  public static readonly byte[] IhdrChunkType = [(byte)'I', (byte)'H', (byte)'D', (byte)'R'];
  public static readonly byte[] IdatChunkType = [(byte)'I', (byte)'D', (byte)'A', (byte)'T'];
  public static readonly byte[] IendChunkType = [(byte)'I', (byte)'E', (byte)'N', (byte)'D'];

  public const int ChunkHeaderSize = 8;
  public const int CrcSize = 4;
  public const int IhdrDataLength = 13;
  public const int IdatChunkSize = 65536;
  public const int DeflateStoredBlockMaxSize = 65535;
  public const int DeflateStoredBlockHeaderSize = 5;
  public const byte BitDepth = 8;
  public const byte ColorTypeRgba = 6;
  public const byte CompressionDeflate = 0;
  public const byte FilterAdaptive = 0;
  public const byte FilterNone = 0;
  public const byte InterlaceNone = 0;
  public const ushort BytesPerPixel = 4;

  /// <summary>
  /// Validates the PNG signature and leading 13-byte <c>IHDR</c> chunk (CRC-32, non-zero dimensions within <see cref="int.MaxValue"/>,
  /// and 8-bit non-interlaced RGBA with standard compression/filter methods).
  /// </summary>
  public static (uint Width, uint Height) ReadAndValidateHeader(Stream source)
  {
    Span<byte> signature = stackalloc byte[Signature.Length];
    ReadExactlyOrThrow(source, signature, "Invalid PNG file signature.");
    if (!signature.SequenceEqual(Signature)) throw new InvalidDataException("Invalid PNG file signature.");

    Span<byte> chunkHeader = stackalloc byte[ChunkHeaderSize];
    if (!TryReadChunkHeader(source, chunkHeader, out var ihdrLength, out var crcInit)) throw new InvalidDataException("Missing PNG IHDR chunk.");

    if (!chunkHeader.Slice(4, 4).SequenceEqual(IhdrChunkType) || (ihdrLength != IhdrDataLength)) throw new InvalidDataException("Invalid PNG IHDR chunk header.");

    Span<byte> ihdr = stackalloc byte[IhdrDataLength];
    ReadExactlyOrThrow(source, ihdr, "Truncated PNG IHDR chunk.");
    var crc = PngCrc32.Update(crcInit, ihdr);
    VerifyChunkCrc(source, crc, "IHDR");

    var width = BinaryPrimitives.ReadUInt32BigEndian(ihdr[..4]);
    var height = BinaryPrimitives.ReadUInt32BigEndian(ihdr[4..8]);
    var bitDepth = ihdr[8];
    var colorType = ihdr[9];
    var compression = ihdr[10];
    var filter = ihdr[11];
    var interlace = ihdr[12];

    if ((width == 0) || (height == 0) || (width > int.MaxValue) || (height > int.MaxValue)) throw new InvalidDataException("Invalid PNG image dimensions.");

    if ((bitDepth != BitDepth) ||
        (colorType != ColorTypeRgba) ||
        (compression != CompressionDeflate) ||
        (filter != FilterAdaptive) ||
        (interlace != InterlaceNone))
      throw new InvalidDataException("Unsupported PNG format metadata.");

    return (width, height);
  }

  public static void WriteIhdrChunk(Stream output, uint width, uint height)
  {
    Span<byte> ihdr = stackalloc byte[IhdrDataLength];
    BinaryPrimitives.WriteUInt32BigEndian(ihdr[..4], width);
    BinaryPrimitives.WriteUInt32BigEndian(ihdr[4..8], height);
    ihdr[8] = BitDepth;
    ihdr[9] = ColorTypeRgba;
    ihdr[10] = CompressionDeflate;
    ihdr[11] = FilterAdaptive;
    ihdr[12] = InterlaceNone;
    WriteChunk(output, IhdrChunkType, ihdr);
  }

  public static void WriteChunk(Stream output, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
  {
    Span<byte> header = stackalloc byte[ChunkHeaderSize];
    BinaryPrimitives.WriteUInt32BigEndian(header[..4], (uint)data.Length);
    type.CopyTo(header[4..]);
    output.Write(header);

    if (!data.IsEmpty) output.Write(data);

    Span<byte> crcBuf = stackalloc byte[CrcSize];
    BinaryPrimitives.WriteUInt32BigEndian(crcBuf, PngCrc32.Compute(type, data));
    output.Write(crcBuf);
  }

  /// <summary>
  /// Reads an 8-byte PNG chunk header and seeds CRC-32 with its 4-byte type.
  /// Returns <c>false</c> only on clean EOF at byte 0; throws <see cref="InvalidDataException"/> on a truncated header.
  /// </summary>
  public static bool TryReadChunkHeader(Stream source, Span<byte> chunkHeader, out uint length, out uint crcInit)
  {
    var totalRead = 0;
    while (totalRead < chunkHeader.Length)
    {
      var read = source.Read(chunkHeader[totalRead..]);
      if (read == 0)
      {
        if (totalRead == 0)
        {
          length = 0;
          crcInit = 0;
          return false;
        }

        throw new InvalidDataException("Truncated PNG chunk header.");
      }

      totalRead += read;
    }

    length = BinaryPrimitives.ReadUInt32BigEndian(chunkHeader[..4]);
    crcInit = PngCrc32.Update(PngCrc32.Start(), chunkHeader.Slice(4, 4));
    return true;
  }

  public static void VerifyChunkCrc(Stream source, uint runningCrc, string chunkName)
  {
    Span<byte> crcBuf = stackalloc byte[CrcSize];
    ReadExactlyOrThrow(source, crcBuf, $"Truncated CRC-32 for PNG {chunkName} chunk.");
    var expectedCrc = BinaryPrimitives.ReadUInt32BigEndian(crcBuf);
    var actualCrc = PngCrc32.Finish(runningCrc);
    if (actualCrc != expectedCrc) throw new InvalidDataException($"Invalid CRC-32 for PNG {chunkName} chunk.");
  }

  /// <summary>
  /// Streams and discards a chunk payload using an 8 KiB pooled buffer while verifying its running CRC-32 and trailing checksum.
  /// Checks <paramref name="cancellationToken"/> between reads and throws <see cref="InvalidDataException"/> on truncation or CRC mismatch.
  /// </summary>
  public static void SkipAndVerifyChunkData(Stream source, uint length, uint crcInit, string chunkName, CancellationToken cancellationToken = default)
  {
    var crc = crcInit;
    if (length > 0)
    {
      var buffer = ArrayPool<byte>.Shared.Rent((int)Math.Min(length, 8192u));
      try
      {
        var remaining = length;
        while (remaining > 0)
        {
          cancellationToken.ThrowIfCancellationRequested();
          var read = source.Read(buffer, 0, (int)Math.Min(remaining, (uint)buffer.Length));
          if (read == 0) throw new InvalidDataException($"Truncated PNG {chunkName} chunk.");
          crc = PngCrc32.Update(crc, buffer.AsSpan(0, read));
          remaining -= (uint)read;
        }
      }
      finally
      {
        ArrayPool<byte>.Shared.Return(buffer);
      }
    }

    VerifyChunkCrc(source, crc, chunkName);
  }

  public static void ReadExactlyOrThrow(Stream source, Span<byte> destination, string errorMessage)
  {
    var totalRead = 0;
    while (totalRead < destination.Length)
    {
      var read = source.Read(destination[totalRead..]);
      if (read == 0) throw new InvalidDataException(errorMessage);

      totalRead += read;
    }
  }

  /// <summary>
  /// Writes raw PNG scanline bytes wrapped in a valid RFC 1950 zlib stream of uncompressed DEFLATE stored blocks
  /// and emits contiguous <c>IDAT</c> chunks (length + type + payload + CRC-32) with a single write per chunk.
  /// </summary>
  public sealed class StoredZlibIdatWriter
  {
    private readonly Stream _output;
    private readonly byte[] _idatChunk = new byte[ChunkHeaderSize + IdatChunkSize + CrcSize];
    private readonly byte[] _block = new byte[DeflateStoredBlockHeaderSize + DeflateStoredBlockMaxSize];
    private readonly ulong _rowBytes;
    private Adler32 _adler = new();
    private int _idatBuffered;
    private int _blockBuffered;
    private ulong _rowPos;

    public StoredZlibIdatWriter(Stream output, uint width)
    {
      _output = output;
      _rowBytes = (ulong)width * BytesPerPixel;
      IdatChunkType.CopyTo(_idatChunk.AsSpan(4, 4));
      // RFC 1950 zlib header: CMF=0x78 (deflate, 32 KiB window), FLG=0x01 (FCHECK makes 0x7801 % 31 == 0).
      Span<byte> zlibHeader = [0x78, 0x01];
      WriteIdatBytes(zlibHeader);
    }

    public void WritePixels(ReadOnlySpan<byte> data)
    {
      while (!data.IsEmpty)
      {
        if (_rowPos == 0)
        {
          // Flush when <= 1 byte remains so FilterNone and at least 1 pixel byte fit together; otherwise _rowPos stays 0 and emits a duplicate filter byte.
          if (_blockBuffered >= (DeflateStoredBlockMaxSize - 1)) FlushBlock(false);
          _block[DeflateStoredBlockHeaderSize + _blockBuffered++] = FilterNone;
        }

        var rowRemaining = (int)Math.Min((ulong)data.Length, _rowBytes - _rowPos);
        var blockSpace = DeflateStoredBlockMaxSize - _blockBuffered;
        var toCopy = Math.Min(rowRemaining, blockSpace);
        data[..toCopy].CopyTo(_block.AsSpan(DeflateStoredBlockHeaderSize + _blockBuffered));
        _blockBuffered += toCopy;
        _rowPos += (ulong)toCopy;
        data = data[toCopy..];

        if (_rowPos == _rowBytes) _rowPos = 0;
        if (_blockBuffered == DeflateStoredBlockMaxSize) FlushBlock(false);
      }
    }

    public void Finish()
    {
      FlushBlock(true);

      Span<byte> trailer = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(trailer, _adler.Value);
      WriteIdatBytes(trailer);
      FlushIdatChunk();
    }

    private void FlushBlock(bool isFinal)
    {
      var len = _blockBuffered;
      if (len > 0) _adler.Update(_block.AsSpan(DeflateStoredBlockHeaderSize, len));

      _block[0] = isFinal ? (byte)0x01 : (byte)0x00;
      BinaryPrimitives.WriteUInt16LittleEndian(_block.AsSpan(1, 2), (ushort)len);
      BinaryPrimitives.WriteUInt16LittleEndian(_block.AsSpan(3, 2), (ushort)~len);
      WriteIdatBytes(_block.AsSpan(0, DeflateStoredBlockHeaderSize + len));
      _blockBuffered = 0;
    }

    private void WriteIdatBytes(ReadOnlySpan<byte> data)
    {
      while (!data.IsEmpty)
      {
        var available = IdatChunkSize - _idatBuffered;
        var toCopy = Math.Min(available, data.Length);
        data[..toCopy].CopyTo(_idatChunk.AsSpan(ChunkHeaderSize + _idatBuffered));
        _idatBuffered += toCopy;
        data = data[toCopy..];

        if (_idatBuffered == IdatChunkSize) FlushIdatChunk();
      }
    }

    private void FlushIdatChunk()
    {
      if (_idatBuffered == 0) return;

      BinaryPrimitives.WriteUInt32BigEndian(_idatChunk.AsSpan(0, 4), (uint)_idatBuffered);
      var crc = PngCrc32.Compute(_idatChunk.AsSpan(4, 4 + _idatBuffered));
      BinaryPrimitives.WriteUInt32BigEndian(_idatChunk.AsSpan(ChunkHeaderSize + _idatBuffered, CrcSize), crc);
      _output.Write(_idatChunk, 0, ChunkHeaderSize + _idatBuffered + CrcSize);
      _idatBuffered = 0;
    }
  }

  /// <summary>Shared base for non-seekable, non-writable streams that implement <see cref="Stream.Read(Span{byte})"/>.</summary>
  internal abstract class ReadOnlyStream : Stream
  {
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
      get => throw new NotSupportedException();
      set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
      throw new NotSupportedException();
    }

    public override void SetLength(long value)
    {
      throw new NotSupportedException();
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
      throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
      ArgumentNullException.ThrowIfNull(buffer);
      return Read(buffer.AsSpan(offset, count));
    }
  }

  /// <summary>
  /// Read-only stream over sequential PNG <c>IDAT</c> chunks starting immediately after <c>IHDR</c>.
  /// Validates chunk CRC-32 checksums, rejects unexpected critical chunks, forwards the optional <see cref="CancellationToken"/> when skipping ancillary chunks,
  /// and verifies <c>IEND</c> followed by EOF in <see cref="VerifyEndOfStream()"/>.
  /// </summary>
  public sealed class PngIdatReadStream : ReadOnlyStream
  {
    private readonly Stream _source;
    private readonly CancellationToken _cancellationToken;
    private int _remainingInChunk;
    private uint _runningCrc;
    private bool _inIdat;
    private bool _seenIdat;
    private bool _afterIdat;
    private bool _seenIend;

    public PngIdatReadStream(Stream source, CancellationToken cancellationToken = default)
    {
      _source = source;
      _cancellationToken = cancellationToken;
    }

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || _seenIend) return 0;

      while (_remainingInChunk == 0)
        if (!AdvanceToNextIdatChunk())
          return 0;

      var toRead = Math.Min(buffer.Length, _remainingInChunk);
      var read = _source.Read(buffer[..toRead]);
      if (read == 0) throw new InvalidDataException("Unexpected end of PNG IDAT chunk.");

      ConsumeChunkBytes(buffer[..read]);
      return read;
    }

    public void VerifyEndOfStream()
    {
      while (!_seenIend)
        if (_inIdat || AdvanceToNextIdatChunk())
          throw new InvalidDataException("Unexpected extra PNG IDAT data.");

      if (_source.ReadByte() != -1) throw new InvalidDataException("Unexpected trailing bytes after PNG IEND chunk.");
    }

    private void ConsumeChunkBytes(ReadOnlySpan<byte> bytes)
    {
      _runningCrc = PngCrc32.Update(_runningCrc, bytes);
      _remainingInChunk -= bytes.Length;

      if (_remainingInChunk == 0)
      {
        VerifyChunkCrc(_source, _runningCrc, "IDAT");
        _inIdat = false;
      }
    }

    private bool AdvanceToNextIdatChunk()
    {
      Span<byte> chunkHeader = stackalloc byte[ChunkHeaderSize];
      while (true)
      {
        if (!TryReadChunkHeader(_source, chunkHeader, out var length, out var crcInit)) throw new InvalidDataException("Missing PNG IEND chunk.");

        ReadOnlySpan<byte> type = chunkHeader.Slice(4, 4);

        if (type.SequenceEqual(IdatChunkType))
        {
          if (_afterIdat) throw new InvalidDataException("Non-consecutive PNG IDAT chunk.");
          if (length > int.MaxValue) throw new InvalidDataException("PNG IDAT chunk length exceeds maximum allowed size.");

          _seenIdat = true;
          if (length == 0)
          {
            VerifyChunkCrc(_source, crcInit, "IDAT");
            continue;
          }

          _remainingInChunk = (int)length;
          _runningCrc = crcInit;
          _inIdat = true;
          return true;
        }

        if (type.SequenceEqual(IendChunkType))
        {
          if (!_seenIdat) throw new InvalidDataException("PNG file contains no IDAT chunk.");
          if (length != 0) throw new InvalidDataException("Invalid PNG IEND chunk length.");

          VerifyChunkCrc(_source, crcInit, "IEND");
          _seenIend = true;
          return false;
        }

        if (!IsValidChunkType(type)) throw new InvalidDataException("Invalid PNG chunk type.");

        var isAncillary = (type[0] & 0x20) != 0;
        if (!isAncillary) throw new InvalidDataException($"Unsupported critical PNG chunk '{Encoding.ASCII.GetString(type)}'.");

        if (_seenIdat) _afterIdat = true;
        SkipAndVerifyChunkData(_source, length, crcInit, Encoding.ASCII.GetString(type), _cancellationToken);
      }
    }

    private static bool IsValidChunkType(ReadOnlySpan<byte> type)
    {
      foreach (var b in type)
      {
        var isAsciiLetter = b is >= (byte)'A' and <= (byte)'Z' || b is >= (byte)'a' and <= (byte)'z';
        if (!isAsciiLetter) return false;
      }

      return true;
    }
  }

  /// <summary>Thrown when a zlib stream starting with stored blocks transitions to a Huffman-compressed block so decoding can fall back to <see cref="System.IO.Compression.ZLibStream"/>.</summary>
  public sealed class NonStoredDeflateBlockException : Exception
  {
    public NonStoredDeflateBlockException() : base("Encountered non-stored DEFLATE block in stored PNG zlib stream.")
    {
    }
  }

  /// <summary>
  /// Read-only stream for RFC 1950 zlib streams composed exclusively of uncompressed DEFLATE stored blocks (<c>BTYPE=00</c>).
  /// Exposes the exact end of the zlib stream and 4-byte Adler-32 trailer so trailing <c>IDAT</c> bytes cannot hide behind read-ahead buffering.
  /// Throws <see cref="NonStoredDeflateBlockException"/> if a subsequent block uses Huffman compression, and <see cref="InvalidDataException"/> for reserved <c>BTYPE=3</c>.
  /// </summary>
  public sealed class StoredZlibReadStream : ReadOnlyStream
  {
    private readonly PngIdatReadStream _idatStream;
    private readonly byte _firstBlockHeader;
    private bool _hasFirstBlockHeader;
    private int _blockRemaining;
    private bool _isFinalBlock;
    private bool _finished;
    private bool _hasTrailer;
    private uint _trailerAdler32;

    private StoredZlibReadStream(PngIdatReadStream idatStream, byte firstBlockHeader)
    {
      _idatStream = idatStream;
      _firstBlockHeader = firstBlockHeader;
      _hasFirstBlockHeader = true;
    }

    /// <summary>
    /// Peeks the 3-byte RFC 1950 + first DEFLATE block header from <paramref name="idatStream"/>.
    /// Returns a <see cref="StoredZlibReadStream"/> when the first block uses <c>BTYPE=00</c> (stored), or <c>null</c> for Huffman-compressed streams.
    /// </summary>
    public static StoredZlibReadStream TryCreate(PngIdatReadStream idatStream)
    {
      Span<byte> prefix = stackalloc byte[3];
      ReadExactlyOrThrow(idatStream, prefix, "Corrupted or truncated PNG zlib stream.");

      var cmf = prefix[0];
      var flg = prefix[1];
      if (((cmf & 0x0F) != 8) || ((cmf >> 4) > 7) || ((((cmf << 8) | flg) % 31) != 0) || ((flg & 0x20) != 0)) throw new InvalidDataException("Invalid PNG zlib header.");

      var btype = (prefix[2] >> 1) & 0x03;
      return btype switch
      {
        0 => new StoredZlibReadStream(idatStream, prefix[2]),
        1 or 2 => null,
        _ => throw new InvalidDataException("Invalid DEFLATE block type in PNG zlib stream.")
      };
    }

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || _finished) return 0;

      while (_blockRemaining == 0)
      {
        if (_isFinalBlock)
        {
          ReadTrailerAndFinish();
          return 0;
        }

        ReadNextBlockHeader();
      }

      var toRead = Math.Min(buffer.Length, _blockRemaining);
      var read = _idatStream.Read(buffer[..toRead]);
      if (read == 0) throw new InvalidDataException("Unexpected end of PNG zlib stream.");

      _blockRemaining -= read;
      return read;
    }

    /// <summary>Consumes any trailing empty stored block, reads the 4-byte trailer, verifies <c>IDAT</c> ends cleanly at <c>IEND</c>/EOF, and checks <paramref name="expectedAdler32"/>.</summary>
    public void VerifyEndAndTrailer(uint expectedAdler32)
    {
      while (!_finished)
      {
        if (_blockRemaining > 0) throw new InvalidDataException("Unexpected extra PNG image data.");
        if (_isFinalBlock)
          ReadTrailerAndFinish();
        else
          ReadNextBlockHeader();
      }

      _idatStream.VerifyEndOfStream();
      if (!_hasTrailer || (_trailerAdler32 != expectedAdler32)) throw new InvalidDataException("Corrupted or truncated PNG zlib stream.");
    }

    private void ReadNextBlockHeader()
    {
      byte bheader;
      if (_hasFirstBlockHeader)
      {
        bheader = _firstBlockHeader;
        _hasFirstBlockHeader = false;
      }
      else
      {
        Span<byte> first = stackalloc byte[1];
        ReadExactlyOrThrow(_idatStream, first, "Corrupted or truncated PNG zlib stream.");
        bheader = first[0];
      }

      var btype = (bheader >> 1) & 0x03;
      if (btype is 1 or 2) throw new NonStoredDeflateBlockException();
      if (btype != 0) throw new InvalidDataException("Invalid DEFLATE block type in stored PNG zlib stream.");

      Span<byte> lenBuf = stackalloc byte[4];
      ReadExactlyOrThrow(_idatStream, lenBuf, "Corrupted or truncated PNG zlib stream.");
      var len = BinaryPrimitives.ReadUInt16LittleEndian(lenBuf[..2]);
      var nlen = BinaryPrimitives.ReadUInt16LittleEndian(lenBuf[2..4]);
      if (nlen != (ushort)~len) throw new InvalidDataException("Corrupted DEFLATE stored block length in PNG zlib stream.");

      _isFinalBlock = (bheader & 0x01) != 0;
      _blockRemaining = len;
    }

    private void ReadTrailerAndFinish()
    {
      Span<byte> trailer = stackalloc byte[4];
      ReadExactlyOrThrow(_idatStream, trailer, "Corrupted or truncated PNG zlib stream.");
      _trailerAdler32 = BinaryPrimitives.ReadUInt32BigEndian(trailer);
      _hasTrailer = true;
      _finished = true;
    }
  }

  /// <summary>
  /// Buffers reads from <see cref="PngIdatReadStream"/> and yields one byte per read to <see cref="System.IO.Compression.ZLibStream"/>
  /// so decompression stops at the exact end of the zlib stream (including its Adler-32 trailer) without swallowing trailing <c>IDAT</c> bytes.
  /// </summary>
  public sealed class ExactZlibByteReadStream : ReadOnlyStream
  {
    private readonly PngIdatReadStream _idatStream;
    private byte[] _buffer;
    private int _pos;
    private int _len;
    private TrailerBuffer _trailer;

    public ExactZlibByteReadStream(PngIdatReadStream idatStream)
    {
      _idatStream = idatStream;
      _buffer = ArrayPool<byte>.Shared.Rent(IdatChunkSize);
    }

    public override int ReadByte()
    {
      if (!EnsureByte()) return -1;

      var value = _buffer[_pos++];
      _trailer.Record([value]);
      return value;
    }

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || !EnsureByte()) return 0;

      var value = _buffer[_pos++];
      buffer[0] = value;
      _trailer.Record(buffer[..1]);
      return 1;
    }

    /// <summary>Verifies no buffered trailing bytes remain, <c>IDAT</c> ends cleanly at <c>IEND</c>/EOF, and the consumed trailer matches <paramref name="expectedAdler32"/>.</summary>
    public void VerifyEndAndTrailer(uint expectedAdler32)
    {
      if (_pos < _len) throw new InvalidDataException("Unexpected extra PNG IDAT data.");

      _idatStream.VerifyEndOfStream();
      if (!_trailer.TryReadUInt32BigEndian(out var expectedOuterAdler) ||
          (expectedOuterAdler != expectedAdler32))
        throw new InvalidDataException("Corrupted or truncated PNG zlib stream.");
    }

    private bool EnsureByte()
    {
      if (_pos < _len) return true;

      _len = _idatStream.Read(_buffer, 0, _buffer.Length);
      _pos = 0;
      return _len > 0;
    }

    protected override void Dispose(bool disposing)
    {
      if (disposing && (_buffer != null))
      {
        ArrayPool<byte>.Shared.Return(_buffer);
        _buffer = null;
      }

      base.Dispose(disposing);
    }
  }

  /// <summary>
  /// Read-only stream that validates and strips the PNG filter byte (<c>0x00</c>) from each scanline
  /// while computing the RFC 1950 Adler-32 checksum over the decoded scanline stream.
  /// </summary>
  public sealed class PngPixelReadStream : ReadOnlyStream
  {
    private readonly Stream _inner;
    private readonly ulong _rowBytes;
    private readonly uint _height;
    private Adler32 _adler = new();
    private ulong _rowPos;
    private uint _rowsRead;

    public PngPixelReadStream(Stream inner, uint width, uint height)
    {
      _inner = inner;
      _rowBytes = (ulong)width * BytesPerPixel;
      _height = height;
    }

    public uint ComputedAdler32 => _adler.Value;

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || (_rowsRead >= _height)) return 0;

      var totalRead = 0;
      while (!buffer.IsEmpty && (_rowsRead < _height))
      {
        if (_rowPos == 0)
        {
          var filterByte = _inner.ReadByte();
          if (filterByte < 0) throw new InvalidDataException("Truncated PNG scanline.");
          if (filterByte != FilterNone) throw new InvalidDataException($"Unsupported PNG filter type {filterByte}.");
          _adler.UpdateByte(FilterNone);
        }

        var toRead = (int)Math.Min((ulong)buffer.Length, _rowBytes - _rowPos);
        var read = _inner.Read(buffer[..toRead]);
        if (read == 0) throw new InvalidDataException("Truncated PNG scanline data.");

        _adler.Update(buffer[..read]);
        _rowPos += (ulong)read;
        if (_rowPos == _rowBytes)
        {
          _rowPos = 0;
          _rowsRead++;
        }

        totalRead += read;
        buffer = buffer[read..];
        if (read < toRead) break;
      }

      return totalRead;
    }

    /// <summary>
    /// Drains any remaining scanlines (validating their filter bytes and updating <see cref="ComputedAdler32"/>) and rejects extra trailing decompressed bytes.
    /// Checks <paramref name="cancellationToken"/> between pooled reads and before the final EOF probe.
    /// </summary>
    public void DrainAndVerify(CancellationToken cancellationToken = default)
    {
      var discard = ArrayPool<byte>.Shared.Rent(IdatChunkSize);
      try
      {
        while (_rowsRead < _height)
        {
          cancellationToken.ThrowIfCancellationRequested();
          if (Read(discard) == 0)
            break;
        }
      }
      finally
      {
        ArrayPool<byte>.Shared.Return(discard);
      }

      cancellationToken.ThrowIfCancellationRequested();
      if (_inner.ReadByte() != -1) throw new InvalidDataException("Unexpected extra PNG image data.");
    }
  }
}
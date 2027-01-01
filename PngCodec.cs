using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;

namespace XPNG;

/// <summary>
/// Low-level codec for 8-bit non-interlaced RGBA PNG streams with filter type None,
/// enforcing strict chunk ordering, CRC-32, zlib framing, Adler-32, and end-of-stream invariants.
/// </summary>
internal static class PngCodec
{
  public static ReadOnlySpan<byte> Signature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
  public static ReadOnlySpan<byte> IhdrChunkType => "IHDR"u8;
  public static ReadOnlySpan<byte> IdatChunkType => "IDAT"u8;
  public static ReadOnlySpan<byte> IendChunkType => "IEND"u8;

  public const int ChunkHeaderSize = 8;
  public const int CrcSize = 4;
  public const int IhdrDataLength = 13;
  public const int IdatChunkSize = 262144;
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
  /// Validates the PNG signature, <c>IHDR</c> chunk CRC, dimensions (<c>1..int.MaxValue</c>),
  /// and fixed XPNG format (8-bit RGBA, DEFLATE, adaptive filter method 0, non-interlaced).
  /// </summary>
  /// <exception cref="InvalidDataException">Signature, header, CRC, dimensions, or format metadata are invalid or unsupported.</exception>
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
  /// Reads an 8-byte PNG chunk header, returning <c>false</c> only on clean EOF at a chunk boundary;
  /// initializes <paramref name="crcInit"/> with the 4-byte chunk type already updated.
  /// </summary>
  /// <exception cref="InvalidDataException">The stream ends mid-header.</exception>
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
  /// Discards <paramref name="length"/> bytes of an ancillary chunk while verifying its CRC-32.
  /// </summary>
  /// <exception cref="InvalidDataException">The chunk is truncated or its CRC-32 does not match.</exception>
  /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> is cancelled.</exception>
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
  /// Emits raw RGBA scanline pixels (prepending filter byte <c>0</c> per row) inside uncompressed
  /// DEFLATE stored blocks wrapped in 256 KiB <c>IDAT</c> chunks, tracking the zlib Adler-32 trailer.
  /// Call <see cref="Finish"/> to emit the final block and trailer.
  /// </summary>
  public sealed class StoredZlibIdatWriter
  {
    private readonly Stream _output;
    private readonly byte[] _idatChunk = new byte[ChunkHeaderSize + IdatChunkSize + CrcSize];
    private readonly ulong _rowBytes;
    private Adler32 _adler = new();
    private int _idatBuffered;
    private int _blockHeaderPos;
    private int _blockStart;
    private int _blockLen;
    private bool _blockOpen;
    private ulong _rowPos;

    public StoredZlibIdatWriter(Stream output, uint width)
    {
      ArgumentOutOfRangeException.ThrowIfZero(width);
      _output = output;
      _rowBytes = (ulong)width * BytesPerPixel;
      IdatChunkType.CopyTo(_idatChunk.AsSpan(4, 4));
      _idatChunk[ChunkHeaderSize] = 0x78;
      _idatChunk[ChunkHeaderSize + 1] = 0x01;
      _idatBuffered = 2;
    }

    public void WritePixels(ReadOnlySpan<byte> data)
    {
      while (!data.IsEmpty)
      {
        if (_rowPos == 0)
        {
          // Keep each row's filter byte paired with at least 1 pixel byte so no empty/duplicate filter byte is emitted across block or IDAT boundaries.
          if (_blockOpen && ((_blockLen >= (DeflateStoredBlockMaxSize - 1)) || ((IdatChunkSize - _idatBuffered) < 2)))
            CloseBlock(false);

          EnsureBlockOpen(true);
          _idatChunk[ChunkHeaderSize + _idatBuffered++] = FilterNone;
          _blockLen++;
        }
        else
        {
          EnsureBlockOpen(false);
        }

        var rowRemaining = (int)Math.Min((ulong)data.Length, _rowBytes - _rowPos);
        var blockSpace = DeflateStoredBlockMaxSize - _blockLen;
        var idatSpace = IdatChunkSize - _idatBuffered;
        var toCopy = Math.Min(rowRemaining, Math.Min(blockSpace, idatSpace));
        data[..toCopy].CopyTo(_idatChunk.AsSpan(ChunkHeaderSize + _idatBuffered));
        _idatBuffered += toCopy;
        _blockLen += toCopy;
        _rowPos += (ulong)toCopy;
        data = data[toCopy..];

        if (_rowPos == _rowBytes) _rowPos = 0;
        if (_blockLen == DeflateStoredBlockMaxSize) CloseBlock(false);
        if (_idatBuffered == IdatChunkSize)
        {
          if (_blockOpen) CloseBlock(false);
          FlushIdatChunk();
        }
      }
    }

    public void Finish()
    {
      if (_blockOpen)
      {
        CloseBlock(true);
      }
      else
      {
        if ((IdatChunkSize - _idatBuffered) < DeflateStoredBlockHeaderSize) FlushIdatChunk();
        _idatChunk[ChunkHeaderSize + _idatBuffered] = 0x01;
        BinaryPrimitives.WriteUInt16LittleEndian(_idatChunk.AsSpan(ChunkHeaderSize + _idatBuffered + 1, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(_idatChunk.AsSpan(ChunkHeaderSize + _idatBuffered + 3, 2), 0xFFFF);
        _idatBuffered += DeflateStoredBlockHeaderSize;
      }

      Span<byte> trailer = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(trailer, _adler.Value);
      WriteIdatBytes(trailer);
      FlushIdatChunk();
    }

    private void EnsureBlockOpen(bool forRowStart)
    {
      if (_blockOpen) return;

      var minRequired = DeflateStoredBlockHeaderSize + (forRowStart ? 2 : 1);
      if ((IdatChunkSize - _idatBuffered) < minRequired) FlushIdatChunk();

      _blockHeaderPos = _idatBuffered;
      _idatBuffered += DeflateStoredBlockHeaderSize;
      _blockStart = _idatBuffered;
      _blockLen = 0;
      _blockOpen = true;
    }

    private void CloseBlock(bool isFinal)
    {
      var len = _blockLen;
      if (len > 0) _adler.Update(_idatChunk.AsSpan(ChunkHeaderSize + _blockStart, len));

      var headerSpan = _idatChunk.AsSpan(ChunkHeaderSize + _blockHeaderPos, DeflateStoredBlockHeaderSize);
      headerSpan[0] = isFinal ? (byte)0x01 : (byte)0x00;
      BinaryPrimitives.WriteUInt16LittleEndian(headerSpan.Slice(1, 2), (ushort)len);
      BinaryPrimitives.WriteUInt16LittleEndian(headerSpan.Slice(3, 2), (ushort)~len);
      _blockOpen = false;
      _blockLen = 0;
    }

    private void WriteIdatBytes(ReadOnlySpan<byte> data)
    {
      while (!data.IsEmpty)
      {
        var available = IdatChunkSize - _idatBuffered;
        if (available == 0)
        {
          FlushIdatChunk();
          available = IdatChunkSize;
        }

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

    public override int ReadByte()
    {
      Span<byte> single = stackalloc byte[1];
      return Read(single) == 0 ? -1 : single[0];
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
      ArgumentNullException.ThrowIfNull(buffer);
      return Read(buffer.AsSpan(offset, count));
    }
  }

  /// <summary>
  /// Presents consecutive PNG <c>IDAT</c> payloads as a single read-only stream while verifying
  /// every chunk CRC, skipping valid ancillary chunks, and rejecting critical or non-consecutive <c>IDAT</c> chunks.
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

    /// <summary>
    /// Ensures no unread <c>IDAT</c> bytes remain, consumes trailing ancillary chunks through a zero-length <c>IEND</c>,
    /// and rejects any bytes after <c>IEND</c>.
    /// </summary>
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

  /// <summary>
  /// Signals that a zlib stream started with stored blocks but transitioned to a Huffman block,
  /// allowing callers to fall back to <see cref="System.IO.Compression.ZLibStream"/>.
  /// </summary>
  public sealed class NonStoredDeflateBlockException : Exception
  {
    public NonStoredDeflateBlockException() : base("Encountered non-stored DEFLATE block in stored PNG zlib stream.")
    {
    }
  }

  /// <summary>
  /// Fast-path reader for zlib streams composed exclusively of uncompressed DEFLATE stored blocks.
  /// <see cref="TryCreate"/> returns <c>null</c> when the first block is Huffman-compressed;
  /// subsequent non-stored blocks throw <see cref="NonStoredDeflateBlockException"/>.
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

    /// <summary>
    /// Ensures no unread image bytes remain, reads the 4-byte Adler-32 trailer, verifies end-of-<c>IDAT</c>/<c>IEND</c>,
    /// and matches <paramref name="expectedAdler32"/>.
    /// </summary>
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
  /// Single-byte-at-a-time <c>IDAT</c> wrapper for <see cref="System.IO.Compression.ZLibStream"/>
  /// so the decompressor cannot read past the zlib trailer, preserving extra bytes for strict verification.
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
      _trailer.RecordByte(value);
      return value;
    }

    public override int Read(Span<byte> buffer)
    {
      if (buffer.IsEmpty || !EnsureByte()) return 0;

      var value = _buffer[_pos++];
      buffer[0] = value;
      _trailer.RecordByte(value);
      return 1;
    }

    /// <summary>
    /// Ensures no buffered <c>IDAT</c> bytes remain, verifies end-of-<c>IDAT</c>/<c>IEND</c>,
    /// and checks that the last 4 bytes read match <paramref name="expectedAdler32"/>.
    /// </summary>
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
  /// Strips per-row filter bytes (requiring filter type <c>0</c>) from decompressed scanlines
  /// and accumulates the Adler-32 checksum over the raw filtered scanline stream.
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
    /// Consumes any remaining scanline bytes (e.g., padding) through end-of-image
    /// and rejects unexpected trailing bytes in the underlying stream.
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
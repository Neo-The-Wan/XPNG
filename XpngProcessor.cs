using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Threading;

namespace XPNG;

/// <summary>Handles encoding files to <c>.x.png</c>, decoding them back with AES-256-GCM, duplicate detection, path safety, and metadata preservation.</summary>
internal static class XpngProcessor
{
  public const string XpngExtension = ".x.png";
  public const string TempExtension = ".xpng.tmp";

  private const int FileBufferSize = 1024 * 1024;
  private const int CopyBufferSize = XpngCrypto.ChunkSize;
  private const int MaxMoveAttempts = 16;

  /// <summary>
  /// Encodes a file to <c>.x.png</c> or decodes a <c>.x.png</c> file, preserving metadata and removing temp files on failure.
  /// Treats metadata copy failures as errors, calling <c>progress.EndFile(succeeded)</c> before emitting completion or error lines
  /// so GUI progress does not jump to 100% on failure.
  /// When <paramref name="force"/> is <c>true</c>, overwrites existing target files (including <see cref="FileAttributes.ReadOnly"/>) and exact encoded duplicates in place (re-verifying the target before overwriting).
  /// When <paramref name="key"/> is non-null, encrypts encoded output with a PBKDF2-derived key (not stored in the file) and supplies it for decoding keyed files; empty or unpaired-surrogate keys fail instead of falling back to embedded-key mode.
  /// </summary>
  public static bool ProcessFile(
    string fileName,
    out string errorMessage,
    IProgressReporter progress = null,
    int fileIndex = 0,
    int fileCount = 1,
    TextWriter outputLog = null,
    TextWriter errorLog = null,
    CancellationToken cancellationToken = default,
    bool force = false,
    string key = null)
  {
    cancellationToken.ThrowIfCancellationRequested();
    var outLog = outputLog ?? TextWriter.Null;
    var errLog = errorLog ?? TextWriter.Null;

    if (!File.Exists(fileName))
    {
      var displayName = Path.GetFileName(fileName);
      errorMessage = $"{(string.IsNullOrEmpty(displayName) ? fileName : displayName)}: Invalid file.";
      errLog.WriteLine($"Error: Invalid file '{fileName}'.");
      return false;
    }

    var fullSourcePath = Path.GetFullPath(fileName);
    var targetDir = Path.GetDirectoryName(fullSourcePath) ?? Environment.CurrentDirectory;
    var tempFileName = Path.Combine(targetDir, $".{Guid.NewGuid():N}{TempExtension}");
    string targetFileName = null;
    var displayFileName = Path.GetFileName(fileName);
    var isDecode = fileName.EndsWith(XpngExtension, StringComparison.OrdinalIgnoreCase);

    outLog.WriteLine($"Processing file '{displayFileName}'...");
    progress?.BeginFile(fileIndex, fileCount, displayFileName, isDecode ? ProgressStage.Decoding : ProgressStage.Encoding);

    try
    {
      if (isDecode)
      {
        outLog.WriteLine("> Decoding from PNG...");
        targetFileName = DecodeFromPng(fullSourcePath, targetDir, ref tempFileName, progress, cancellationToken, force, key);
        cancellationToken.ThrowIfCancellationRequested();
        EnsureTargetCanBeWritten(targetFileName, force);
        var sourceDacl = CopyFileMetadata(fullSourcePath, tempFileName, Path.GetFileName(targetFileName));
        CommitWithWindowsAcl(
          ref tempFileName,
          targetDir,
          ref targetFileName,
          sourceDacl,
          force,
          (string temp, ref string target, bool useOverwrite, ref string _, ref string _) =>
            MoveFileWithOverwrite(temp, target, useOverwrite));
      }
      else
      {
        outLog.WriteLine("> Encoding to PNG...");
        targetFileName = EncodeToPng(fullSourcePath, targetDir, tempFileName, progress, cancellationToken, force, key, out var overwriteExisting);
        cancellationToken.ThrowIfCancellationRequested();
        var sourceDacl = CopyFileMetadata(fullSourcePath, tempFileName, Path.GetFileName(targetFileName));
        var sourceBaseName = Path.GetFileName(fullSourcePath);
        CommitWithWindowsAcl(
          ref tempFileName,
          targetDir,
          ref targetFileName,
          sourceDacl,
          overwriteExisting,
          (string temp, ref string target, bool useOverwrite, ref string backupPath, ref string backupOriginalPath) =>
          {
            if (overwriteExisting)
              MoveEncodedOverwriteWithCheck(temp, target, useOverwrite, backupPath, sourceBaseName, key, cancellationToken);
            else
              MoveEncodedFile(temp, targetDir, sourceBaseName, ref target, force, key, sourceDacl, ref backupPath, ref backupOriginalPath, cancellationToken);
          });
      }

      progress?.EndFile(true);
      outLog.WriteLine($"File '{displayFileName}' ==> '{Path.GetFileName(targetFileName)}' processed.");
      errorMessage = null;
      return true;
    }
    catch (OperationCanceledException)
    {
      progress?.EndFile(false);
      TryDeleteFile(tempFileName);
      throw;
    }
    catch (Exception exception)
    {
      progress?.EndFile(false);
      TryDeleteFile(tempFileName);
      errorMessage = $"{displayFileName}: {exception.Message}";
      var abortedLine = targetFileName != null
        ? $"File '{displayFileName}' ==> '{Path.GetFileName(targetFileName)}' aborted."
        : $"File '{displayFileName}' aborted.";
      errLog.WriteLine($"Error: {exception.Message}\n{abortedLine}");
      return false;
    }
  }

  /// <summary>
  /// Decodes a <c>.x.png</c> file into <paramref name="tempFileName"/> and returns the validated destination path inside <paramref name="targetDir"/>.
  /// Tries <see cref="PngCodec.StoredZlibReadStream"/> first to enforce exact end-of-stream boundaries, then falls back to
  /// <see cref="PngCodec.ExactZlibByteReadStream"/> + <see cref="ZLibStream"/> for Huffman-compressed or mixed stored-then-Huffman streams.
  /// If the partial temp file from the stored attempt cannot be deleted immediately, updates <paramref name="tempFileName"/> to a fresh path and retries cleanup.
  /// </summary>
  private static string DecodeFromPng(string sourcePath, string targetDir, ref string tempFileName, IProgressReporter progress, CancellationToken cancellationToken, bool force, string key)
  {
    using var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, FileBufferSize, FileOptions.SequentialScan);
    var (width, height) = PngCodec.ReadAndValidateHeader(source);
    var imageDataSize = checked((ulong)width * height * PngCodec.BytesPerPixel);
    var afterIhdrPosition = source.Position;

    ulong maxReported = 0;
    byte[] derivedKeyCache = null;
    byte[] derivedSaltCache = null;
    var derivedIterationsCache = 0;
    try
    {
      if (DecodeFromPngCore(source, width, height, imageDataSize, targetDir, tempFileName, progress, true, cancellationToken, force, key, ref maxReported, ref derivedKeyCache, ref derivedSaltCache, ref derivedIterationsCache) is { } restoredPath)
        return restoredPath;

      source.Position = afterIhdrPosition;
      TryDeleteFile(tempFileName);
      string staleTempFile = null;
      if (File.Exists(tempFileName))
      {
        staleTempFile = tempFileName;
        tempFileName = Path.Combine(targetDir, $".{Guid.NewGuid():N}{TempExtension}");
      }

      try
      {
        return DecodeFromPngCore(source, width, height, imageDataSize, targetDir, tempFileName, progress, false, cancellationToken, force, key, ref maxReported, ref derivedKeyCache, ref derivedSaltCache, ref derivedIterationsCache);
      }
      finally
      {
        TryDeleteFile(staleTempFile);
      }
    }
    finally
    {
      if (derivedKeyCache != null) CryptographicOperations.ZeroMemory(derivedKeyCache);
    }
  }

  private static string DecodeFromPngCore(
    FileStream source,
    uint width,
    uint height,
    ulong imageDataSize,
    string targetDir,
    string tempFileName,
    IProgressReporter progress,
    bool useStoredStream,
    CancellationToken cancellationToken,
    bool force,
    string key,
    ref ulong maxReported,
    ref byte[] derivedKeyCache,
    ref byte[] derivedSaltCache,
    ref int derivedIterationsCache)
  {
    using var idatStream = new PngCodec.PngIdatReadStream(source, cancellationToken);
    using var storedStream = useStoredStream ? PngCodec.StoredZlibReadStream.TryCreate(idatStream) : null;
    if (useStoredStream && (storedStream == null)) return null;

    using var exactIdatStream = useStoredStream ? null : new PngCodec.ExactZlibByteReadStream(idatStream);
    using var zlibStream = useStoredStream ? null : new ZLibStream(exactIdatStream, CompressionMode.Decompress, true);
    Stream decompressedStream = useStoredStream ? storedStream : zlibStream;
    using var pixelStream = new PngCodec.PngPixelReadStream(decompressedStream, width, height);

    byte[] contentKey = null;
    try
    {
      var (payloadLength, restoredName, baseNonce, isStaticMode) = ReadXpngMetadata(
        pixelStream,
        imageDataSize,
        key,
        out contentKey,
        ref derivedKeyCache,
        ref derivedSaltCache,
        ref derivedIterationsCache);

      var targetFileName = ResolveSafeTargetPath(targetDir, restoredName);
      EnsureTargetCanBeWritten(targetFileName, force);

      if (maxReported == 0) progress?.Report(0, payloadLength);
      using (var aesGcm = new AesGcm(contentKey, XpngCrypto.TagSize))
      using (var tempOutput = new FileStream(tempFileName, FileMode.CreateNew, FileAccess.Write, FileShare.None, FileBufferSize, FileOptions.SequentialScan))
      {
        CopyExactDecrypted(pixelStream, tempOutput, payloadLength, aesGcm, baseNonce, isStaticMode, progress, cancellationToken, ref maxReported);
        tempOutput.Flush();
      }

      pixelStream.DrainAndVerify(cancellationToken);
      if (useStoredStream)
        storedStream.VerifyEndAndTrailer(pixelStream.ComputedAdler32);
      else
        exactIdatStream.VerifyEndAndTrailer(pixelStream.ComputedAdler32);
      return targetFileName;
    }
    catch (PngCodec.NonStoredDeflateBlockException) when (useStoredStream)
    {
      return null;
    }
    finally
    {
      if ((contentKey != null) && !ReferenceEquals(contentKey, derivedKeyCache))
        CryptographicOperations.ZeroMemory(contentKey);
    }
  }

  // XPNG v2 layout inside raw RGBA pixel bytes:
  //   anchor (16 random bytes) | maskedHeader (6: ("XPNG", version=0x02, mode=0x00|0x01) XOR SHA-256(anchor)[..6])
  //   | mode 0x00: embeddedKey (32) | baseNonce (12)
  //   | mode 0x01: salt (16) | pbkdf2Iterations (4 LE) | baseNonce (12)
  //   | metaPlaintextLen (4 LE) | AES-GCM(metadata: payloadLen(8 LE) | nameLen(2 LE) | UTF-16LE name) | tag (16)
  //   | payload chunks (each up to 256 KiB ciphertext + 16-byte tag)
  //   | random padding.
  private static (ulong PayloadLength, string RestoredName, byte[] BaseNonce, bool IsStaticMode) ReadXpngMetadata(
    Stream pixelStream,
    ulong imageDataSize,
    string staticKey,
    out byte[] contentKey,
    ref byte[] derivedKeyCache,
    ref byte[] derivedSaltCache,
    ref int derivedIterationsCache)
  {
    contentKey = null;
    if (imageDataSize < (XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.NonceSize + 4 + 10 + XpngCrypto.TagSize))
      throw new InvalidDataException("Invalid or unsupported XPNG format.");

    Span<byte> prefix = stackalloc byte[XpngCrypto.MaskedHeaderPrefixSize];
    PngCodec.ReadExactlyOrThrow(pixelStream, prefix, "Invalid or unsupported XPNG format.");
    if (!XpngCrypto.TryReadMaskedHeader(prefix, out var mode))
      throw new InvalidDataException("Invalid or unsupported XPNG format.");

    byte[] preamble;
    byte[] baseNonce = new byte[XpngCrypto.NonceSize];
    bool isStaticMode;

    if (mode == XpngCrypto.ModeEmbeddedKey)
    {
      isStaticMode = false;
      if (imageDataSize < (XpngCrypto.EmbeddedPreambleSize + 4 + 10 + XpngCrypto.TagSize))
        throw new InvalidDataException("Truncated XPNG metadata header.");

      preamble = new byte[XpngCrypto.EmbeddedPreambleSize];
      prefix.CopyTo(preamble);
      PngCodec.ReadExactlyOrThrow(pixelStream, preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize), "Truncated XPNG metadata header.");
      contentKey = new byte[XpngCrypto.KeySize];
      preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize, XpngCrypto.KeySize).CopyTo(contentKey);
      preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.KeySize, XpngCrypto.NonceSize).CopyTo(baseNonce);
    }
    else if (mode == XpngCrypto.ModeStaticKey)
    {
      isStaticMode = true;
      if (imageDataSize < (XpngCrypto.StaticPreambleSize + 4 + 10 + XpngCrypto.TagSize))
        throw new InvalidDataException("Truncated XPNG metadata header.");

      if (string.IsNullOrEmpty(staticKey))
        throw new InvalidDataException("This XPNG file requires a key (-k/--key).");

      preamble = new byte[XpngCrypto.StaticPreambleSize];
      prefix.CopyTo(preamble);
      PngCodec.ReadExactlyOrThrow(pixelStream, preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize), "Truncated XPNG metadata header.");

      var saltSpan = preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize, XpngCrypto.SaltSize);
      var iterations = BinaryPrimitives.ReadUInt32LittleEndian(preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize, 4));
      if ((iterations < XpngCrypto.MinPbkdf2Iterations) || (iterations > XpngCrypto.MaxPbkdf2Iterations))
        throw new InvalidDataException("Unsupported XPNG key derivation iteration count.");

      preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize + 4, XpngCrypto.NonceSize).CopyTo(baseNonce);

      var cacheHit = (derivedKeyCache != null) &&
                     (derivedIterationsCache == (int)iterations) &&
                     (derivedSaltCache != null) &&
                     saltSpan.SequenceEqual(derivedSaltCache);
      if (!cacheHit)
      {
        derivedKeyCache ??= new byte[XpngCrypto.KeySize];
        XpngCrypto.DeriveStaticKey(staticKey, saltSpan, (int)iterations, derivedKeyCache);
        derivedSaltCache = saltSpan.ToArray();
        derivedIterationsCache = (int)iterations;
      }

      contentKey = derivedKeyCache;
    }
    else
    {
      throw new InvalidDataException("Invalid or unsupported XPNG format.");
    }

    Span<byte> metaLenBuf = stackalloc byte[4];
    PngCodec.ReadExactlyOrThrow(pixelStream, metaLenBuf, "Truncated XPNG metadata header.");
    var metaPlaintextLenU32 = BinaryPrimitives.ReadUInt32LittleEndian(metaLenBuf);
    const uint maxMetaPlaintextLen = 10u + (ushort.MaxValue * 2u);
    if ((metaPlaintextLenU32 < 10u) || (metaPlaintextLenU32 > maxMetaPlaintextLen) || ((metaPlaintextLenU32 & 1u) != 0u))
      throw new InvalidDataException("Corrupted XPNG metadata length.");

    var metaPlaintextLen = (int)metaPlaintextLenU32;
    var metadataSize = checked((ulong)preamble.Length + 4 + (ulong)metaPlaintextLen + XpngCrypto.TagSize);
    if (metadataSize > imageDataSize) throw new InvalidDataException("Truncated XPNG metadata header.");

    var metaCiphertext = new byte[metaPlaintextLen];
    Span<byte> metaTag = stackalloc byte[XpngCrypto.TagSize];
    PngCodec.ReadExactlyOrThrow(pixelStream, metaCiphertext, "Truncated XPNG metadata header.");
    PngCodec.ReadExactlyOrThrow(pixelStream, metaTag, "Truncated XPNG metadata tag.");

    var metaPlaintext = new byte[metaPlaintextLen];
    Span<byte> metaNonce = stackalloc byte[XpngCrypto.NonceSize];
    XpngCrypto.DeriveChunkNonce(baseNonce, 0, metaNonce);
    var metaAad = XpngCrypto.BuildMetadataAad(preamble, false, metaPlaintextLen);

    try
    {
      using var aesGcm = new AesGcm(contentKey, XpngCrypto.TagSize);
      aesGcm.Decrypt(metaNonce, metaCiphertext, metaTag, metaPlaintext, metaAad);
    }
    catch (AuthenticationTagMismatchException)
    {
      CryptographicOperations.ZeroMemory(contentKey);
      if (ReferenceEquals(contentKey, derivedKeyCache))
      {
        derivedKeyCache = null;
        derivedSaltCache = null;
        derivedIterationsCache = 0;
      }

      contentKey = null;
      throw new InvalidDataException(isStaticMode ? "Invalid key or corrupted XPNG file." : "Corrupted XPNG metadata.");
    }

    var payloadLength = BinaryPrimitives.ReadUInt64LittleEndian(metaPlaintext.AsSpan(0, 8));
    var fileNameLength = BinaryPrimitives.ReadUInt16LittleEndian(metaPlaintext.AsSpan(8, 2));
    if ((10 + (fileNameLength * 2)) != metaPlaintextLen)
      throw new InvalidDataException("Corrupted XPNG file name length.");

    var chunkCount = payloadLength == 0 ? 0UL : ((payloadLength - 1) / XpngCrypto.ChunkSize) + 1;
    var payloadSectionSize = checked(payloadLength + checked(chunkCount * XpngCrypto.TagSize));
    if (payloadSectionSize > (imageDataSize - metadataSize))
      throw new InvalidDataException("Corrupted XPNG payload or file name length.");

    // Guard against crafted huge-dimension decompression bombs: legitimate 4:3 XPNG padding is strictly < 1 scanline.
    var usedBytes = metadataSize + payloadSectionSize;
    var maxPaddingBytes = Math.Max(1024UL * 1024, (8UL * (ulong)Math.Sqrt(usedBytes)) + 64);
    if ((imageDataSize - usedBytes) > maxPaddingBytes)
      throw new InvalidDataException("Corrupted XPNG image dimensions or excessive padding.");

    return (payloadLength, DecodeUtf16LeCodeUnits(metaPlaintext.AsSpan(10, fileNameLength * 2)), baseNonce, isStaticMode);
  }

  // Preserve raw UTF-16LE code units losslessly (including unpaired surrogates permitted by NTFS).
  internal static byte[] EncodeUtf16LeCodeUnits(string text)
  {
    var bytes = new byte[text.Length * 2];
    for (var i = 0; i < text.Length; i++) BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(i * 2, 2), text[i]);
    return bytes;
  }

  internal static string DecodeUtf16LeCodeUnits(ReadOnlySpan<byte> bytes)
  {
    if (bytes.IsEmpty) return string.Empty;

    var chars = new char[bytes.Length / 2];
    for (var i = 0; i < chars.Length; i++) chars[i] = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(i * 2, 2));
    return new string(chars);
  }

  // Reads only the header and XPNG metadata (intentional O(header) check; does not verify trailing payload/CRC/IEND so large candidates stay fast and -f can replace partially corrupted duplicates).
  // Returns false only for non-XPNG/corrupted/missing-key/vanished candidates; I/O and access errors propagate so locked duplicates are not silently suffixed.
  private static bool TryReadEmbeddedFileName(string path, string key, out string embeddedName, out bool fileMissing, CancellationToken cancellationToken = default)
  {
    fileMissing = false;
    byte[] contentKey = null;
    byte[] derivedKeyCache = null;
    byte[] derivedSaltCache = null;
    var derivedIterationsCache = 0;
    try
    {
      using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
      var (width, height) = PngCodec.ReadAndValidateHeader(source);
      var imageDataSize = checked((ulong)width * height * PngCodec.BytesPerPixel);

      using var idatStream = new PngCodec.PngIdatReadStream(source, cancellationToken);
      using var zlibStream = new ZLibStream(idatStream, CompressionMode.Decompress, true);
      using var pixelStream = new PngCodec.PngPixelReadStream(zlibStream, width, height);

      (_, embeddedName, _, _) = ReadXpngMetadata(
        pixelStream,
        imageDataSize,
        key,
        out contentKey,
        ref derivedKeyCache,
        ref derivedSaltCache,
        ref derivedIterationsCache);
      return true;
    }
    catch (FileNotFoundException)
    {
      embeddedName = null;
      fileMissing = true;
      return false;
    }
    catch (Exception exception) when (exception is InvalidDataException or OverflowException)
    {
      embeddedName = null;
      return false;
    }
    finally
    {
      if ((contentKey != null) && !ReferenceEquals(contentKey, derivedKeyCache))
        CryptographicOperations.ZeroMemory(contentKey);
      if (derivedKeyCache != null)
        CryptographicOperations.ZeroMemory(derivedKeyCache);
    }
  }

  /// <summary>
  /// Encodes <paramref name="sourcePath"/> into a standard 8-bit RGBA PNG sized close to 4:3 inside <paramref name="tempFileName"/>.
  /// Uses chunked AES-256-GCM with either a random embedded 32-byte key (default) or a PBKDF2-SHA256 derived key (when <paramref name="key"/> is supplied).
  /// </summary>
  private static string EncodeToPng(string sourcePath, string targetDir, string tempFileName, IProgressReporter progress, CancellationToken cancellationToken, bool force, string key, out bool overwriteExisting)
  {
    var baseName = Path.GetFileName(sourcePath);
    if (baseName.Length > ushort.MaxValue) throw new InvalidOperationException("Source file name is too long for XPNG format.");

    if ((key != null) && (key.Length == 0)) throw new ArgumentException("Key cannot be empty.", nameof(key));
    var targetFileName = ResolveUniqueEncodedPath(targetDir, baseName, force, key, out overwriteExisting, cancellationToken);

    var fileNameBytes = EncodeUtf16LeCodeUnits(baseName);
    var fileNameLength = (ushort)(fileNameBytes.Length / 2);
    var isStaticMode = key != null;
    var metaPlaintextLen = 10 + fileNameBytes.Length;

    var preamble = new byte[isStaticMode ? XpngCrypto.StaticPreambleSize : XpngCrypto.EmbeddedPreambleSize];
    XpngCrypto.WriteMaskedHeader(preamble, isStaticMode ? XpngCrypto.ModeStaticKey : XpngCrypto.ModeEmbeddedKey);
    Span<byte> baseNonce = stackalloc byte[XpngCrypto.NonceSize];
    RandomNumberGenerator.Fill(baseNonce);

    var contentKey = new byte[XpngCrypto.KeySize];
    try
    {
      if (isStaticMode)
      {
        Span<byte> salt = preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize, XpngCrypto.SaltSize);
        RandomNumberGenerator.Fill(salt);
        BinaryPrimitives.WriteUInt32LittleEndian(preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize, 4), XpngCrypto.DefaultPbkdf2Iterations);
        baseNonce.CopyTo(preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize + 4, XpngCrypto.NonceSize));
        XpngCrypto.DeriveStaticKey(key, salt, XpngCrypto.DefaultPbkdf2Iterations, contentKey);
      }
      else
      {
        RandomNumberGenerator.Fill(contentKey);
        contentKey.CopyTo(preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize, XpngCrypto.KeySize));
        baseNonce.CopyTo(preamble.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.KeySize, XpngCrypto.NonceSize));
      }

      using var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, FileBufferSize, FileOptions.SequentialScan);
      var payloadLength = (ulong)source.Length;
      var payloadChunkCount = payloadLength == 0 ? 0UL : ((payloadLength - 1) / XpngCrypto.ChunkSize) + 1;
      var payloadSectionSize = checked(payloadLength + checked(payloadChunkCount * XpngCrypto.TagSize));
      var metaSectionSize = checked(4UL + (ulong)metaPlaintextLen + XpngCrypto.TagSize);
      var imageSize = checked((ulong)preamble.Length + metaSectionSize + payloadSectionSize);

      var pixels = ((imageSize - 1) / PngCodec.BytesPerPixel) + 1;
      var height = (uint)Math.Max(1.0, Math.Sqrt(pixels - (pixels / 4)));
      var widthUlong = ((pixels - 1) / height) + 1;
      if ((widthUlong > int.MaxValue) || (height > int.MaxValue)) throw new InvalidOperationException("File is too large for PNG dimensions.");

      var width = (uint)widthUlong;
      var paddedBytes = checked((ulong)width * height * PngCodec.BytesPerPixel);

      using var output = new FileStream(tempFileName, FileMode.CreateNew, FileAccess.Write, FileShare.None, FileBufferSize, FileOptions.SequentialScan);
      output.Write(PngCodec.Signature);
      PngCodec.WriteIhdrChunk(output, width, height);

      var writer = new PngCodec.StoredZlibIdatWriter(output, width);
      writer.WritePixels(preamble);

      using var aesGcm = new AesGcm(contentKey, XpngCrypto.TagSize);

      var metaPlaintext = new byte[metaPlaintextLen];
      BinaryPrimitives.WriteUInt64LittleEndian(metaPlaintext.AsSpan(0, 8), payloadLength);
      BinaryPrimitives.WriteUInt16LittleEndian(metaPlaintext.AsSpan(8, 2), fileNameLength);
      fileNameBytes.CopyTo(metaPlaintext, 10);

      var metaCiphertext = new byte[metaPlaintextLen];
      Span<byte> metaTag = stackalloc byte[XpngCrypto.TagSize];
      Span<byte> metaNonce = stackalloc byte[XpngCrypto.NonceSize];
      XpngCrypto.DeriveChunkNonce(baseNonce, 0, metaNonce);
      var metaAad = XpngCrypto.BuildMetadataAad(preamble, false, metaPlaintextLen);
      aesGcm.Encrypt(metaNonce, metaPlaintext, metaCiphertext, metaTag, metaAad);

      Span<byte> metaLenBuf = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32LittleEndian(metaLenBuf, (uint)metaPlaintextLen);
      writer.WritePixels(metaLenBuf);
      writer.WritePixels(metaCiphertext);
      writer.WritePixels(metaTag);

      progress?.Report(0, payloadLength);
      var plainBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
      var cipherBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
      Span<byte> chunkNonce = stackalloc byte[XpngCrypto.NonceSize];
      Span<byte> chunkTag = stackalloc byte[XpngCrypto.TagSize];
      Span<byte> chunkAad = stackalloc byte[XpngCrypto.NonceSize + 13];
      try
      {
        var remaining = payloadLength;
        var chunkIndex = 1UL;
        while (remaining > 0)
        {
          cancellationToken.ThrowIfCancellationRequested();
          var chunkLen = (int)Math.Min(remaining, XpngCrypto.ChunkSize);
          ReadExactFromSource(source, plainBuffer.AsSpan(0, chunkLen));
          remaining -= (ulong)chunkLen;
          var isFinal = remaining == 0;

          XpngCrypto.DeriveChunkNonce(baseNonce, chunkIndex, chunkNonce);
          XpngCrypto.BuildPayloadAad(baseNonce, chunkIndex, isFinal, chunkLen, chunkAad);
          aesGcm.Encrypt(chunkNonce, plainBuffer.AsSpan(0, chunkLen), cipherBuffer.AsSpan(0, chunkLen), chunkTag, chunkAad);
          writer.WritePixels(cipherBuffer.AsSpan(0, chunkLen));
          writer.WritePixels(chunkTag);

          chunkIndex++;
          progress?.Report(payloadLength - remaining, payloadLength);
        }

        if ((ulong)source.Length != payloadLength) throw new IOException("Source file size changed while encoding.");

        WriteRandomPadding(writer, paddedBytes - imageSize, plainBuffer, cancellationToken);
      }
      finally
      {
        CryptographicOperations.ZeroMemory(plainBuffer);
        ArrayPool<byte>.Shared.Return(plainBuffer);
        ArrayPool<byte>.Shared.Return(cipherBuffer);
      }

      writer.Finish();
      PngCodec.WriteChunk(output, PngCodec.IendChunkType, []);
      output.Flush();

      return targetFileName;
    }
    finally
    {
      CryptographicOperations.ZeroMemory(contentKey);
    }
  }

  private static void ReadExactFromSource(Stream source, Span<byte> destination)
  {
    var offset = 0;
    while (offset < destination.Length)
    {
      var read = source.Read(destination[offset..]);
      if (read == 0) throw new EndOfStreamException("Unexpected end of file while copying data.");
      offset += read;
    }
  }

  private static void EnsureTargetCanBeWritten(string targetFileName, bool force)
  {
    if (Directory.Exists(targetFileName)) throw new IOException($"Target directory already exists: '{targetFileName}'.");
    if (!force && Path.Exists(targetFileName)) throw new IOException($"Target file already exists: '{targetFileName}'.");
  }

  // Clears ReadOnly before overwriting when requested, restoring the original attributes if the move fails.
  private static void MoveFileWithOverwrite(string tempFileName, string targetFileName, bool overwrite)
  {
    if (!overwrite)
    {
      File.Move(tempFileName, targetFileName, false);
      return;
    }

    FileAttributes? previousAttributes = null;
    try
    {
      var current = File.GetAttributes(targetFileName);
      if ((current & FileAttributes.ReadOnly) != 0)
      {
        File.SetAttributes(targetFileName, current & ~FileAttributes.ReadOnly);
        previousAttributes = current;
      }
    }
    catch (FileNotFoundException)
    {
      // Target disappeared between existence check and attribute read; proceed with move.
    }

    try
    {
      File.Move(tempFileName, targetFileName, true);
    }
    catch
    {
      if (previousAttributes.HasValue)
        try
        {
          File.SetAttributes(targetFileName, previousAttributes.Value);
        }
        catch
        {
          // Best-effort restore of previous ReadOnly attribute.
        }

      throw;
    }
  }

  // Re-verifies the backed-up (or live) target right before overwriting so a concurrent swap with an unrelated file or different key is rejected and rolled back.
  // Proceeds if the target vanished before the check (fileMissing == true when backupPath == null), and forwards cancellationToken to the header read.
  internal static void MoveEncodedOverwriteWithCheck(
    string tempFileName,
    string targetFileName,
    bool useOverwrite,
    string backupPath,
    string sourceBaseName,
    string key,
    CancellationToken cancellationToken = default)
  {
    var candidateToCheck = backupPath ?? targetFileName;
    if (!IsExactDuplicate(candidateToCheck, sourceBaseName, key, out var fileMissing, cancellationToken) && !fileMissing)
      throw new IOException($"Target file changed while encoding: '{targetFileName}'.");
    MoveFileWithOverwrite(tempFileName, targetFileName, useOverwrite);
  }

  // Called only when the initial target is a new slot (overwrite:false); retries up to MaxMoveAttempts on concurrent slot creation or when a duplicate disappears before backup and reappears before move.
  // Routes overwrite retries through MoveEncodedOverwriteWithCheck to guard against TOCTOU swaps with unrelated or differently keyed files, preserves targetFileName if re-resolution throws,
  // and fails immediately once a backup exists (so CommitWithWindowsAcl restores it) or when overwriting without a Windows backup.
  internal static void MoveEncodedFile(
    string tempFileName,
    string targetDir,
    string baseName,
    ref string targetFileName,
    bool force,
    string key,
    byte[] sourceDacl,
    ref string backupFileName,
    ref string backupOriginalPath,
    CancellationToken cancellationToken)
  {
    var overwriteExisting = false;
    for (var attempt = 0; attempt < MaxMoveAttempts; attempt++)
    {
      cancellationToken.ThrowIfCancellationRequested();
      var hasMoreAttempts = (attempt + 1) < MaxMoveAttempts;
      var useWindowsBackup = overwriteExisting && (sourceDacl != null) && OperatingSystem.IsWindows();
      if (useWindowsBackup) backupFileName = TryMoveTargetToBackup(targetDir, targetFileName, out backupOriginalPath);

      try
      {
        if (overwriteExisting)
          MoveEncodedOverwriteWithCheck(tempFileName, targetFileName, !useWindowsBackup, backupFileName, baseName, key, cancellationToken);
        else
          MoveFileWithOverwrite(tempFileName, targetFileName, false);
        return;
      }
      catch (Exception exception) when (hasMoreAttempts &&
                                        (!overwriteExisting || (useWindowsBackup && (backupFileName == null))) &&
                                        exception is IOException or UnauthorizedAccessException &&
                                        Path.Exists(targetFileName))
      {
        // On a collision (or when the target vanished before backup and reappeared before move), re-resolve without retrying overwrite:false against it.
        targetFileName = ResolveUniqueEncodedPath(targetDir, baseName, force, key, out overwriteExisting, cancellationToken);
      }
    }
  }

  // Uses the EnumerateFileSystemEntries overload without EnumerationOptions (AttributesToSkip = None) so hidden/system candidates are included.
  // Treats directories and unreadable/non-XPNG files as occupied slots, rejects exact case-insensitive duplicates unless -f is set, picks the lowest duplicate index under -f, and checks cancellationToken per candidate.
  internal static string ResolveUniqueEncodedPath(string targetDir, string baseName, bool force, string key, out bool overwriteExisting, CancellationToken cancellationToken = default)
  {
    overwriteExisting = false;
    var stem = Path.GetFileNameWithoutExtension(baseName);
    if (string.IsNullOrEmpty(stem)) stem = baseName;

    var searchPattern = stem.IndexOfAny(['*', '?']) >= 0 ? $"*{XpngExtension}" : $"{stem}*{XpngExtension}";
    HashSet<int> usedIndices = [];
    string bestDuplicatePath = null;
    var bestDuplicateIndex = int.MaxValue;

    foreach (var existingPath in Directory.EnumerateFileSystemEntries(targetDir, searchPattern))
    {
      cancellationToken.ThrowIfCancellationRequested();
      if (!TryGetCandidateIndex(Path.GetFileName(existingPath), stem, out var candidateIndex)) continue;

      if (Directory.Exists(existingPath))
      {
        usedIndices.Add(candidateIndex);
        continue;
      }

      if (!IsExactDuplicate(existingPath, baseName, key, out var fileMissing, cancellationToken))
      {
        if (!fileMissing) usedIndices.Add(candidateIndex);
        continue;
      }

      if (!force) throw new IOException($"Target file already exists: '{existingPath}'.");
      if (candidateIndex < bestDuplicateIndex)
      {
        bestDuplicateIndex = candidateIndex;
        bestDuplicatePath = existingPath;
      }

      usedIndices.Add(candidateIndex);
    }

    if (bestDuplicatePath != null)
    {
      overwriteExisting = true;
      return bestDuplicatePath;
    }

    for (var index = 0; index < int.MaxValue; index++)
    {
      if (usedIndices.Contains(index)) continue;

      var fileName = index == 0 ? stem + XpngExtension : $"{stem} ({index}){XpngExtension}";
      return ValidateEncodedFileNameLength(Path.Combine(targetDir, fileName));
    }

    throw new IOException($"Could not find an available output file name for '{baseName}'.");
  }

  private static string ValidateEncodedFileNameLength(string candidatePath)
  {
    if (OperatingSystem.IsWindows() && (Path.GetFileName(candidatePath).Length > 255)) throw new PathTooLongException($"Output file name exceeds the Windows 255-character limit: '{Path.GetFileName(candidatePath)}'.");
    return candidatePath;
  }

  // Matches "<stem>.x.png" (index 0) or "<stem> (<n>).x.png" (n >= 1, no leading zeros), case-insensitively.
  private static bool TryGetCandidateIndex(string fileName, string stem, out int index)
  {
    index = 0;
    if (!fileName.EndsWith(XpngExtension, StringComparison.OrdinalIgnoreCase)) return false;

    var body = fileName.AsSpan(0, fileName.Length - XpngExtension.Length);
    if (body.Equals(stem, StringComparison.OrdinalIgnoreCase)) return true;

    if ((body.Length <= (stem.Length + 3)) ||
        !body.StartsWith(stem, StringComparison.OrdinalIgnoreCase) ||
        (body[stem.Length] != ' ') ||
        (body[stem.Length + 1] != '(') ||
        (body[^1] != ')'))
      return false;

    var numSpan = body.Slice(stem.Length + 2, body.Length - stem.Length - 3);
    if (numSpan.IsEmpty || (numSpan[0] == '0')) return false;

    return int.TryParse(numSpan, NumberStyles.None, CultureInfo.InvariantCulture, out index) && (index > 0);
  }

  private static bool IsExactDuplicate(string candidatePath, string sourceBaseName, string key, out bool fileMissing, CancellationToken cancellationToken = default)
  {
    return TryReadEmbeddedFileName(candidatePath, key, out var embeddedName, out fileMissing, cancellationToken) &&
           string.Equals(embeddedName, sourceBaseName, StringComparison.OrdinalIgnoreCase);
  }

  private static void CopyExactDecrypted(
    Stream source,
    Stream destination,
    ulong byteCount,
    AesGcm aesGcm,
    ReadOnlySpan<byte> baseNonce,
    bool isStaticMode,
    IProgressReporter progress,
    CancellationToken cancellationToken,
    ref ulong maxReported)
  {
    if (byteCount == 0) return;

    var cipherBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
    var plainBuffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
    Span<byte> chunkNonce = stackalloc byte[XpngCrypto.NonceSize];
    Span<byte> chunkTag = stackalloc byte[XpngCrypto.TagSize];
    Span<byte> chunkAad = stackalloc byte[XpngCrypto.NonceSize + 13];
    try
    {
      var remaining = byteCount;
      var chunkIndex = 1UL;
      while (remaining > 0)
      {
        cancellationToken.ThrowIfCancellationRequested();
        var chunkLen = (int)Math.Min(remaining, XpngCrypto.ChunkSize);
        PngCodec.ReadExactlyOrThrow(source, cipherBuffer.AsSpan(0, chunkLen), "Truncated XPNG payload.");
        PngCodec.ReadExactlyOrThrow(source, chunkTag, "Truncated XPNG payload tag.");

        remaining -= (ulong)chunkLen;
        var isFinal = remaining == 0;

        XpngCrypto.DeriveChunkNonce(baseNonce, chunkIndex, chunkNonce);
        XpngCrypto.BuildPayloadAad(baseNonce, chunkIndex, isFinal, chunkLen, chunkAad);
        try
        {
          aesGcm.Decrypt(chunkNonce, cipherBuffer.AsSpan(0, chunkLen), chunkTag, plainBuffer.AsSpan(0, chunkLen), chunkAad);
        }
        catch (AuthenticationTagMismatchException)
        {
          throw new InvalidDataException(isStaticMode ? "Invalid key or corrupted XPNG file." : "Corrupted XPNG payload.");
        }

        destination.Write(plainBuffer, 0, chunkLen);
        chunkIndex++;
        var processed = byteCount - remaining;
        if (processed >= maxReported)
        {
          maxReported = processed;
          progress?.Report(processed, byteCount);
        }
      }
    }
    finally
    {
      CryptographicOperations.ZeroMemory(plainBuffer);
      ArrayPool<byte>.Shared.Return(cipherBuffer);
      ArrayPool<byte>.Shared.Return(plainBuffer);
    }
  }

  private static void WriteRandomPadding(PngCodec.StoredZlibIdatWriter writer, ulong paddingLength, byte[] buffer, CancellationToken cancellationToken)
  {
    var remaining = paddingLength;
    while (remaining > 0)
    {
      cancellationToken.ThrowIfCancellationRequested();
      var chunkLen = (int)Math.Min(remaining, (ulong)buffer.Length);
      var slice = buffer.AsSpan(0, chunkLen);
      RandomNumberGenerator.Fill(slice);
      writer.WritePixels(slice);
      remaining -= (ulong)chunkLen;
    }
  }

  // Rejects separators, relative segments, drive/root prefixes, trailing dots/spaces, and Windows reserved device names.
  private static string ResolveSafeTargetPath(string targetDir, string restoredName)
  {
    if (string.IsNullOrEmpty(restoredName) ||
        restoredName is "." or ".." ||
        restoredName.EndsWith(' ') ||
        restoredName.EndsWith('.') ||
        (restoredName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) ||
        (restoredName.IndexOfAny(['\\', '/']) >= 0) ||
        (Path.GetFileName(restoredName) != restoredName) ||
        (OperatingSystem.IsWindows() && IsWindowsReservedDeviceName(restoredName)))
      throw new InvalidDataException($"Invalid restored file name '{restoredName}'.");

    var fullTargetDir = Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
    var fullTargetPath = Path.GetFullPath(Path.Combine(fullTargetDir, restoredName));
    if (!fullTargetPath.StartsWith(fullTargetDir, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException($"Restored file path escapes target directory: '{restoredName}'.");

    return fullTargetPath;
  }

  private static bool IsWindowsReservedDeviceName(string fileName)
  {
    var dotIndex = fileName.IndexOf('.');
    var baseName = (dotIndex >= 0 ? fileName.AsSpan(0, dotIndex) : fileName.AsSpan()).TrimEnd(' ');
    return baseName.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
           baseName.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
           baseName.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
           baseName.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
           baseName.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
           baseName.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase) ||
           ((baseName.Length == 4) &&
            (baseName.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
             baseName.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
            baseName[3] is >= '1' and <= '9' or '\u00B9' or '\u00B2' or '\u00B3');
  }

  // Apply timestamps and attributes before moving; capture the Windows DACL and apply it after moving so restrictive ACLs cannot block File.Move or temp cleanup.
  private static byte[] CopyFileMetadata(string sourcePath, string targetPath, string displayName)
  {
    try
    {
      File.SetCreationTimeUtc(targetPath, File.GetCreationTimeUtc(sourcePath));
      File.SetLastAccessTimeUtc(targetPath, File.GetLastAccessTimeUtc(sourcePath));
      File.SetLastWriteTimeUtc(targetPath, File.GetLastWriteTimeUtc(sourcePath));
      File.SetAttributes(targetPath, File.GetAttributes(sourcePath));

      if (OperatingSystem.IsWindows())
      {
        var sourceSecurity = new FileInfo(sourcePath).GetAccessControl(AccessControlSections.Access);
        return sourceSecurity.GetSecurityDescriptorBinaryForm();
      }

      return null;
    }
    catch (Exception exception)
    {
      throw new IOException($"Could not copy metadata for '{displayName}': {exception.Message}", exception);
    }
  }

  internal delegate void MoveTargetAction(
    string tempFileName,
    ref string targetFileName,
    bool overwrite,
    ref string backupFileName,
    ref string backupOriginalPath);

  /// <summary>
  /// Moves <paramref name="tempFileName"/> to <paramref name="targetFileName"/> before applying <paramref name="sourceDacl"/> so restrictive Windows ACLs cannot block the move or temp cleanup.
  /// Clears <paramref name="tempFileName"/> once moved; if the move or ACL application fails, deletes a newly created target (on ACL failure) or restores any backup (created upfront when <paramref name="overwrite"/> is <c>true</c>, or dynamically by <paramref name="moveAction"/> on retry) under its original casing.
  /// Reports the backup path in the thrown <see cref="IOException"/> if the original file cannot be restored.
  /// </summary>
  internal static void CommitWithWindowsAcl(
    ref string tempFileName,
    string targetDir,
    ref string targetFileName,
    byte[] sourceDacl,
    bool overwrite,
    MoveTargetAction moveAction)
  {
    var shouldBackup = overwrite && (sourceDacl != null) && OperatingSystem.IsWindows();
    string backupOriginalPath = null;
    var backupFileName = shouldBackup ? TryMoveTargetToBackup(targetDir, targetFileName, out backupOriginalPath) : null;
    var moveOverwrite = (backupFileName == null) && overwrite;

    void RestoreBackupOrThrow(Exception cause, string fallbackTarget)
    {
      if (!TryRestoreBackup(backupFileName, backupOriginalPath ?? fallbackTarget))
        throw new IOException(
          $"{cause.Message} Original file could not be restored and remains at '{backupFileName}'.",
          cause);
    }

    try
    {
      moveAction(tempFileName, ref targetFileName, moveOverwrite, ref backupFileName, ref backupOriginalPath);
    }
    catch (Exception moveException)
    {
      RestoreBackupOrThrow(moveException, targetFileName);
      throw;
    }

    var committedPath = targetFileName;
    tempFileName = null;
    try
    {
      ApplyWindowsAcl(committedPath, sourceDacl, Path.GetFileName(committedPath));
    }
    catch (Exception aclException)
    {
      TryDeleteFile(committedPath);
      RestoreBackupOrThrow(aclException, committedPath);
      throw;
    }

    TryDeleteFile(backupFileName);
  }

  // Guard against TOCTOU directory replacement: Win32 MoveFileExW renames directories too, which TryDeleteFile would silently ignore.
  private static string TryMoveTargetToBackup(string targetDir, string targetFileName, out string originalPath)
  {
    originalPath = ResolveExactCasingPath(targetDir, targetFileName);
    if (Directory.Exists(originalPath)) throw new IOException($"Target directory already exists: '{originalPath}'.");
    var backupFileName = Path.Combine(targetDir, $".{Guid.NewGuid():N}{TempExtension}");
    try
    {
      File.Move(originalPath, backupFileName, false);
      return backupFileName;
    }
    catch (FileNotFoundException)
    {
      originalPath = null;
      return null;
    }
  }

  // Queries NTFS directly so a backup rollback restores the pre-existing file's exact on-disk casing instead of the caller's casing.
  // Prefers an exact Ordinal match (for case-sensitive NTFS directories) and falls back to caller casing if multiple entries differ only by case.
  private static string ResolveExactCasingPath(string targetDir, string targetFileName)
  {
    var leaf = Path.GetFileName(targetFileName);
    if (string.IsNullOrEmpty(leaf) || (leaf.IndexOfAny(['*', '?']) >= 0)) return targetFileName;

    try
    {
      string uniqueMatch = null;
      var matchCount = 0;
      foreach (var entry in Directory.EnumerateFileSystemEntries(targetDir, leaf, new EnumerationOptions
               {
                 AttributesToSkip = FileAttributes.None,
                 MatchType = MatchType.Simple
               }))
      {
        if (string.Equals(Path.GetFileName(entry), leaf, StringComparison.Ordinal)) return entry;
        uniqueMatch = entry;
        matchCount++;
      }

      if (matchCount == 1) return uniqueMatch;
    }
    catch
    {
      // Fall back to caller-supplied path if directory enumeration fails.
    }

    return targetFileName;
  }

  // Returns false only when the backup file still exists and could not be moved back (so callers can report its path).
  private static bool TryRestoreBackup(string backupFileName, string targetFileName)
  {
    if (string.IsNullOrEmpty(backupFileName)) return true;

    try
    {
      if (!File.Exists(backupFileName)) return true;
      if (!Path.Exists(targetFileName))
      {
        File.Move(backupFileName, targetFileName, false);
        return true;
      }
    }
    catch
    {
      // Best-effort restore of previous target file.
    }

    return false;
  }

  private static void ApplyWindowsAcl(string targetPath, byte[] binarySecurityDescriptor, string displayName)
  {
    if ((binarySecurityDescriptor == null) || !OperatingSystem.IsWindows()) return;

    try
    {
      // Re-import via binary form so AccessRulesModified is set; passing sourceSecurity directly is a no-op.
      var targetSecurity = new FileSecurity();
      targetSecurity.SetSecurityDescriptorBinaryForm(binarySecurityDescriptor, AccessControlSections.Access);
      new FileInfo(targetPath).SetAccessControl(targetSecurity);
    }
    catch (Exception exception)
    {
      throw new IOException($"Could not copy metadata for '{displayName}': {exception.Message}", exception);
    }
  }

  private static void TryDeleteFile(string path)
  {
    if (string.IsNullOrEmpty(path)) return;

    try
    {
      if (!File.Exists(path)) return;

      var attrs = File.GetAttributes(path);
      if ((attrs & FileAttributes.ReadOnly) != 0) File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
      File.Delete(path);
    }
    catch
    {
      // Best-effort cleanup of temporary files.
    }
  }
}
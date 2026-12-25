using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace XPNG;

/// <summary>
/// Chunked authenticated encryption helper for XPNG v2 using <see cref="AesGcm"/> (256-bit key, 96-bit nonce, 128-bit tag)
/// and <see cref="Rfc2898DeriveBytes.Pbkdf2"/> (HMAC-SHA256) for static user keys.
/// </summary>
internal static class XpngCrypto
{
  public const int AnchorSize = 16;
  public const int MagicSize = 4;
  public const byte FormatVersion = 0x02;
  public const byte ModeEmbeddedKey = 0x00;
  public const byte ModeStaticKey = 0x01;

  public const int CommonHeaderSize = MagicSize + 2; // masked ("XPNG" + version + mode)
  public const int MaskedHeaderPrefixSize = AnchorSize + CommonHeaderSize; // 22 bytes
  public const int KeySize = 32;
  public const int SaltSize = 16;
  public const int NonceSize = 12;
  public const int TagSize = 16;
  public const int ChunkSize = 262144; // 256 KiB plaintext per payload chunk

  public const int DefaultPbkdf2Iterations = 210_000;
  public const int MinPbkdf2Iterations = 1_000;
  public const int MaxPbkdf2Iterations = 10_000_000;

  public const int EmbeddedPreambleSize = MaskedHeaderPrefixSize + KeySize + NonceSize; // 66 bytes
  public const int StaticPreambleSize = MaskedHeaderPrefixSize + SaltSize + 4 + NonceSize; // 54 bytes

  internal static readonly byte[] MagicBytes = "XPNG"u8.ToArray();
  internal static readonly UTF8Encoding StrictUtf8 = new(false, true);

  /// <summary>Encodes a non-empty static key as strict UTF-8 bytes, rejecting unpaired UTF-16 surrogates.</summary>
  public static byte[] GetStrictUtf8KeyBytes(string key, string paramName = "key")
  {
    if (string.IsNullOrEmpty(key)) throw new ArgumentException("Key cannot be empty.", paramName);

    try
    {
      return StrictUtf8.GetBytes(key);
    }
    catch (EncoderFallbackException exception)
    {
      throw new ArgumentException("Key contains invalid Unicode surrogate characters.", paramName, exception);
    }
  }

  /// <summary>Writes a 16-byte random anchor followed by the 6-byte common header (<c>"XPNG"</c>, version, mode) XOR-masked with <c>SHA-256(anchor)[..6]</c>.</summary>
  public static void WriteMaskedHeader(Span<byte> destination, byte mode)
  {
    var anchor = destination[..AnchorSize];
    RandomNumberGenerator.Fill(anchor);
    WriteMaskedHeaderWithAnchor(destination, anchor, mode);
  }

  /// <summary>
  /// Writes <paramref name="anchor"/> followed by the 6-byte common header XOR-masked with <c>SHA-256(anchor)[..6]</c>.
  /// Safe when <paramref name="anchor"/> equals or partially overlaps <paramref name="destination"/> (hashes the copied destination slice).
  /// </summary>
  public static void WriteMaskedHeaderWithAnchor(Span<byte> destination, ReadOnlySpan<byte> anchor, byte mode)
  {
    if (anchor.Length != AnchorSize) throw new ArgumentException($"Anchor must be exactly {AnchorSize} bytes.", nameof(anchor));

    var anchorDest = destination[..AnchorSize];
    anchor.CopyTo(anchorDest);
    Span<byte> mask = stackalloc byte[32];
    SHA256.HashData(anchorDest, mask);

    var header = destination.Slice(AnchorSize, CommonHeaderSize);
    for (var i = 0; i < MagicSize; i++) header[i] = (byte)(MagicBytes[i] ^ mask[i]);
    header[MagicSize] = (byte)(FormatVersion ^ mask[MagicSize]);
    header[MagicSize + 1] = (byte)(mode ^ mask[MagicSize + 1]);
  }

  /// <summary>Unmasks and validates the 22-byte header prefix (<c>anchor | masked header</c>), outputting the format mode on success.</summary>
  public static bool TryReadMaskedHeader(ReadOnlySpan<byte> prefix, out byte mode)
  {
    mode = 0;
    if (prefix.Length < MaskedHeaderPrefixSize) return false;

    Span<byte> mask = stackalloc byte[32];
    SHA256.HashData(prefix[..AnchorSize], mask);
    var maskedHeader = prefix.Slice(AnchorSize, CommonHeaderSize);

    for (var i = 0; i < MagicSize; i++)
      if ((byte)(maskedHeader[i] ^ mask[i]) != MagicBytes[i]) return false;

    var version = (byte)(maskedHeader[MagicSize] ^ mask[MagicSize]);
    if (version != FormatVersion) return false;

    mode = (byte)(maskedHeader[MagicSize + 1] ^ mask[MagicSize + 1]);
    return mode is ModeEmbeddedKey or ModeStaticKey;
  }

  /// <summary>Derives a 256-bit key from a UTF-8 static key and salt using PBKDF2-HMAC-SHA256.</summary>
  public static void DeriveStaticKey(string key, ReadOnlySpan<byte> salt, int iterations, Span<byte> outputKey)
  {
    if (string.IsNullOrEmpty(key)) throw new ArgumentException("Key cannot be empty.", nameof(key));
    if (salt.Length != SaltSize) throw new ArgumentException($"Salt must be exactly {SaltSize} bytes.", nameof(salt));
    if (outputKey.Length != KeySize) throw new ArgumentException($"Output key must be exactly {KeySize} bytes.", nameof(outputKey));
    if ((iterations < MinPbkdf2Iterations) || (iterations > MaxPbkdf2Iterations))
      throw new InvalidDataException("Unsupported XPNG key derivation iteration count.");

    var passwordBytes = GetStrictUtf8KeyBytes(key, nameof(key));
    try
    {
      Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, outputKey, iterations, HashAlgorithmName.SHA256);
    }
    finally
    {
      CryptographicOperations.ZeroMemory(passwordBytes);
    }
  }

  /// <summary>Builds a unique 12-byte GCM nonce for <paramref name="chunkIndex"/> by XORing the last 8 bytes of <paramref name="baseNonce"/> with the little-endian counter.</summary>
  public static void DeriveChunkNonce(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, Span<byte> outputNonce)
  {
    baseNonce.CopyTo(outputNonce);
    var counter = BinaryPrimitives.ReadUInt64LittleEndian(outputNonce[4..]) ^ chunkIndex;
    BinaryPrimitives.WriteUInt64LittleEndian(outputNonce[4..], counter);
  }

  /// <summary>Writes the 13-byte per-chunk AAD tail: <c>chunkIndex (8 LE) | isFinal (1) | plaintextLen (4 LE)</c>.</summary>
  public static void WriteChunkAad(Span<byte> destination, ulong chunkIndex, bool isFinal, int plaintextLength)
  {
    BinaryPrimitives.WriteUInt64LittleEndian(destination[..8], chunkIndex);
    destination[8] = isFinal ? (byte)1 : (byte)0;
    BinaryPrimitives.WriteUInt32LittleEndian(destination[9..13], (uint)plaintextLength);
  }

  /// <summary>Computes the metadata chunk AAD: <c>preamble | chunkIndex (8 LE) | isFinal (1) | plaintextLen (4 LE)</c>.</summary>
  public static byte[] BuildMetadataAad(ReadOnlySpan<byte> preamble, bool isFinal, int plaintextLength)
  {
    var aad = new byte[preamble.Length + 13];
    preamble.CopyTo(aad);
    WriteChunkAad(aad.AsSpan(preamble.Length), 0, isFinal, plaintextLength);
    return aad;
  }

  /// <summary>Computes the payload chunk AAD: <c>baseNonce (12) | chunkIndex (8 LE) | isFinal (1) | plaintextLen (4 LE)</c>.</summary>
  public static void BuildPayloadAad(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, bool isFinal, int plaintextLength, Span<byte> destination)
  {
    baseNonce.CopyTo(destination);
    WriteChunkAad(destination[NonceSize..], chunkIndex, isFinal, plaintextLength);
  }
}

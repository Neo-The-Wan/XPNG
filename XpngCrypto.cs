using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace XPNG;

/// <summary>
/// Cryptographic primitives and binary framing constants for the XPNG v2 format
/// (SHA-256-masked header, PBKDF2-HMAC-SHA256 static key derivation, and per-chunk AES-256-GCM nonce/AAD helpers).
/// </summary>
internal static class XpngCrypto
{
  public const int AnchorSize = 16;
  public const int MagicSize = 4;
  public const byte FormatVersion = 0x02;
  public const byte ModeEmbeddedKey = 0x00;
  public const byte ModeStaticKey = 0x01;

  public const int CommonHeaderSize = MagicSize + 2;
  public const int MaskedHeaderPrefixSize = AnchorSize + CommonHeaderSize;
  public const int KeySize = 32;
  public const int SaltSize = 16;
  public const int NonceSize = 12;
  public const int TagSize = 16;
  public const int ChunkSize = 262144;

  public const int DefaultPbkdf2Iterations = 210_000;
  public const int MinPbkdf2Iterations = 1_000;
  public const int MaxPbkdf2Iterations = 10_000_000;

  public const int EmbeddedPreambleSize = MaskedHeaderPrefixSize + KeySize + NonceSize;
  public const int StaticPreambleSize = MaskedHeaderPrefixSize + SaltSize + 4 + NonceSize;

  internal static ReadOnlySpan<byte> MagicBytes => "XPNG"u8;
  // Reject unpaired UTF-16 surrogates instead of replacing with U+FFFD so distinct invalid strings never collide as the same key.
  internal static readonly UTF8Encoding StrictUtf8 = new(false, true);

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

  public static void WriteMaskedHeader(Span<byte> destination, byte mode)
  {
    var anchor = destination[..AnchorSize];
    RandomNumberGenerator.Fill(anchor);
    WriteMaskedHeaderWithAnchor(destination, anchor, mode);
  }

  /// <summary>
  /// Masks <c>"XPNG"</c>, <see cref="FormatVersion"/>, and <paramref name="mode"/> by XORing with <c>SHA-256(anchor)</c>.
  /// Safe when <paramref name="anchor"/> overlaps <paramref name="destination"/>.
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

  /// <summary>
  /// Derives a 256-bit key via PBKDF2-HMAC-SHA256 and zeros the temporary UTF-8 password buffer before returning.
  /// </summary>
  /// <exception cref="ArgumentException"><paramref name="key"/> is empty/invalid UTF-8, or <paramref name="salt"/>/<paramref name="outputKey"/> has an unexpected length.</exception>
  /// <exception cref="InvalidDataException"><paramref name="iterations"/> is outside [<see cref="MinPbkdf2Iterations"/>, <see cref="MaxPbkdf2Iterations"/>].</exception>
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

  /// <summary>
  /// XORs <paramref name="chunkIndex"/> (little-endian) into bytes 4..11 of <paramref name="baseNonce"/>;
  /// chunk <c>0</c> is reserved for metadata and payload chunks start at <c>1</c>.
  /// </summary>
  public static void DeriveChunkNonce(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, Span<byte> outputNonce)
  {
    baseNonce.CopyTo(outputNonce);
    var counter = BinaryPrimitives.ReadUInt64LittleEndian(outputNonce[4..]) ^ chunkIndex;
    BinaryPrimitives.WriteUInt64LittleEndian(outputNonce[4..], counter);
  }

  /// <summary>
  /// Encodes the 13-byte chunk AAD trailer: <c>chunkIndex (8 B LE) | isFinal (1 B) | plaintextLength (4 B LE)</c>.
  /// </summary>
  public static void WriteChunkAad(Span<byte> destination, ulong chunkIndex, bool isFinal, int plaintextLength)
  {
    BinaryPrimitives.WriteUInt64LittleEndian(destination[..8], chunkIndex);
    destination[8] = isFinal ? (byte)1 : (byte)0;
    BinaryPrimitives.WriteUInt32LittleEndian(destination[9..13], (uint)plaintextLength);
  }

  public static void BuildMetadataAad(ReadOnlySpan<byte> preamble, bool isFinal, int plaintextLength, Span<byte> destination)
  {
    preamble.CopyTo(destination);
    WriteChunkAad(destination[preamble.Length..], 0, isFinal, plaintextLength);
  }

  public static byte[] BuildMetadataAad(ReadOnlySpan<byte> preamble, bool isFinal, int plaintextLength)
  {
    var aad = new byte[preamble.Length + 13];
    BuildMetadataAad(preamble, isFinal, plaintextLength, aad);
    return aad;
  }

  public static void BuildPayloadAad(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, bool isFinal, int plaintextLength, Span<byte> destination)
  {
    baseNonce.CopyTo(destination);
    WriteChunkAad(destination[NonceSize..], chunkIndex, isFinal, plaintextLength);
  }
}

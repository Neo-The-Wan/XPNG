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
public partial class XpngTests
{
  /// <summary>Verifies <c>XpngCrypto</c> nonce derivation is deterministic, distinct per chunk, and PBKDF2 key derivation validates arguments.</summary>
  [Fact]
  public void XpngCrypto_NonceAndKeyDerivation_WorkAndValidateArguments()
  {
    var baseNonce = new byte[XpngCrypto.NonceSize];
    new Random(123).NextBytes(baseNonce);
    var nonce0 = new byte[XpngCrypto.NonceSize];
    var nonce1 = new byte[XpngCrypto.NonceSize];
    var nonce2 = new byte[XpngCrypto.NonceSize];
    XpngCrypto.DeriveChunkNonce(baseNonce, 0, nonce0);
    XpngCrypto.DeriveChunkNonce(baseNonce, 1, nonce1);
    XpngCrypto.DeriveChunkNonce(baseNonce, 2, nonce2);

    Assert.Equal(baseNonce, nonce0);
    Assert.NotEqual(nonce0, nonce1);
    Assert.NotEqual(nonce1, nonce2);

    var salt = new byte[XpngCrypto.SaltSize];
    new Random(456).NextBytes(salt);
    var derived1 = new byte[XpngCrypto.KeySize];
    var derived2 = new byte[XpngCrypto.KeySize];
    var derivedOther = new byte[XpngCrypto.KeySize];
    XpngCrypto.DeriveStaticKey("secret", salt, XpngCrypto.MinPbkdf2Iterations, derived1);
    XpngCrypto.DeriveStaticKey("secret", salt, XpngCrypto.MinPbkdf2Iterations, derived2);
    XpngCrypto.DeriveStaticKey("other", salt, XpngCrypto.MinPbkdf2Iterations, derivedOther);
    Assert.Equal(derived1, derived2);
    Assert.NotEqual(derived1, derivedOther);

    Assert.Throws<ArgumentException>(() => XpngCrypto.DeriveStaticKey("", salt, XpngCrypto.MinPbkdf2Iterations, derived1));
    Assert.Throws<ArgumentException>(() => XpngCrypto.DeriveStaticKey("bad\uD800key", salt, XpngCrypto.MinPbkdf2Iterations, derived1));
    Assert.Throws<ArgumentException>(() => XpngCrypto.DeriveStaticKey("secret", new byte[8], XpngCrypto.MinPbkdf2Iterations, derived1));
    Assert.Throws<ArgumentException>(() => XpngCrypto.DeriveStaticKey("secret", salt, XpngCrypto.MinPbkdf2Iterations, new byte[8]));
    Assert.Throws<InvalidDataException>(() => XpngCrypto.DeriveStaticKey("secret", salt, XpngCrypto.MinPbkdf2Iterations - 1, derived1));
    Assert.Throws<InvalidDataException>(() => XpngCrypto.DeriveStaticKey("secret", salt, XpngCrypto.MaxPbkdf2Iterations + 1, derived1));

    var prefix1 = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    var prefix2 = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    XpngCrypto.WriteMaskedHeader(prefix1, XpngCrypto.ModeStaticKey);
    XpngCrypto.WriteMaskedHeader(prefix2, XpngCrypto.ModeStaticKey);
    Assert.NotEqual(prefix1, prefix2);
    Assert.Equal(-1, prefix1.AsSpan().IndexOf(XpngCrypto.MagicBytes));
    Assert.True(XpngCrypto.TryReadMaskedHeader(prefix1, out var mode1));
    Assert.Equal(XpngCrypto.ModeStaticKey, mode1);

    var badPrefix = (byte[])prefix1.Clone();
    badPrefix[0] ^= 0x01;
    Assert.False(XpngCrypto.TryReadMaskedHeader(badPrefix, out _));
  }

  /// <summary>Verifies static-key AES-256-GCM round-trips, rejects missing/wrong keys directly, rejects tampering, and supports Base64 registry storage.</summary>
  [Fact]
  public void Main_StaticKeyOption_RoundTripErrorsTamperingAndRegistryBase64()
  {
    const string secret = "p@ss\"w%rd! 🔐";
    var srcPath = Path.Combine(_tempDir, "secret.bin");
    var pngPath = Path.Combine(_tempDir, "secret.x.png");
    var payload = new byte[XpngCrypto.ChunkSize + 137];
    new Random(4242).NextBytes(payload);
    File.WriteAllBytes(srcPath, payload);

    // Encode with static key via --key; verify masked header has no plaintext "XPNG" magic and decodes as ModeStaticKey.
    Assert.Equal(0, XPNG.Main(["-b", "--key", secret, srcPath]));
    Assert.True(File.Exists(pngPath));
    var pngBytes = File.ReadAllBytes(pngPath);
    var pixels = ReadRawPngPixels(pngBytes);
    Assert.Equal(-1, pixels.AsSpan().IndexOf(XpngCrypto.MagicBytes));
    Assert.True(XpngCrypto.TryReadMaskedHeader(pixels, out var staticMode));
    Assert.Equal(XpngCrypto.ModeStaticKey, staticMode);

    // Missing key on a keyed file fails directly with exit code 5.
    File.Delete(srcPath);
    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.False(File.Exists(srcPath));

    // Wrong key fails directly with exit code 5.
    Assert.Equal(5, XPNG.Main(["-b", "-k", "wrong-key", pngPath]));
    Assert.False(File.Exists(srcPath));

    // Correct key decodes exact multi-chunk payload.
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, pngPath]));
    Assert.Equal(payload, File.ReadAllBytes(srcPath));

    // Tampering with a byte in the payload ciphertext fails authentication cleanly.
    var tamperedPixels = (byte[])pixels.Clone();
    tamperedPixels[XpngCrypto.StaticPreambleSize + 50] ^= 0x01;
    var ihdr = pngBytes[16..29];
    var width = BinaryPrimitives.ReadUInt32BigEndian(ihdr.AsSpan(0, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(ihdr.AsSpan(4, 4));
    var tamperedPath = Path.Combine(_tempDir, "tampered.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, CompressScanlines(tamperedPixels, (int)width * 4, (int)height, 0));
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(tamperedPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", "-k", secret, tamperedPath]));

    // Encoding without -k produces ModeEmbeddedKey with a masked header and still decodes seamlessly even when -k is supplied.
    var plainSrc = Path.Combine(_tempDir, "dyn.txt");
    var plainPng = Path.Combine(_tempDir, "dyn.x.png");
    var plainData = Encoding.UTF8.GetBytes("dynamic key payload");
    File.WriteAllBytes(plainSrc, plainData);
    Assert.Equal(0, XPNG.Main(["-b", plainSrc]));
    var dynPixels = ReadRawPngPixels(File.ReadAllBytes(plainPng));
    Assert.Equal(-1, dynPixels.AsSpan().IndexOf(XpngCrypto.MagicBytes));
    Assert.True(XpngCrypto.TryReadMaskedHeader(dynPixels, out var dynMode));
    Assert.Equal(XpngCrypto.ModeEmbeddedKey, dynMode);
    File.Delete(plainSrc);
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, plainPng]));
    Assert.Equal(plainData, File.ReadAllBytes(plainSrc));

    // Duplicate detection with matching key rejects without -f; with different key suffixes to avoid overwriting.
    File.WriteAllBytes(srcPath, payload);
    Assert.Equal(5, XPNG.Main(["-b", "-k", secret, srcPath]));
    Assert.Equal(0, XPNG.Main(["-b", "-k", "other-key", srcPath]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "secret (1).x.png")));

    // Legacy v1 / invalid header is rejected cleanly (no backward compatibility).
    var badPixels = new byte[128];
    new Random(9).NextBytes(badPixels);
    var legacyPath = Path.Combine(_tempDir, "legacy.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(8, 4));
      WriteChunk(ms, IdatChunkType, CompressScanlines(badPixels, 32, 4, 0));
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(legacyPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", legacyPath]));

    // Empty payload with static key round-trips cleanly.
    var emptySrc = Path.Combine(_tempDir, "empty_keyed.bin");
    var emptyPng = Path.Combine(_tempDir, "empty_keyed.x.png");
    File.WriteAllBytes(emptySrc, []);
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, emptySrc]));
    File.Delete(emptySrc);
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, emptyPng]));
    Assert.Empty(File.ReadAllBytes(emptySrc));

    // Windows ShellRegistration stores Base64 Key value, reads it back, clears it on keyless re-register, and rejects invalid Base64.
    if (OperatingSystem.IsWindows())
    {
      var tempSubKey = $@"Software\xpng_key_tests_{Guid.NewGuid():N}";
      try
      {
        using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;
        var fakeExe = Path.Combine(_tempDir, "XPNG.exe");
        ShellRegistration.Register(testClassesKey, fakeExe, secret);

        using (var fileVerb = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath)!)
        {
          var stored = (string)fileVerb.GetValue(ShellRegistration.KeyValueName)!;
          Assert.Equal(Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)), stored);
          using var cmd = fileVerb.OpenSubKey("command")!;
          Assert.Contains("-x -- \"%1\"", (string)cmd.GetValue(null)!);
        }

        Assert.True(ShellRegistration.TryReadRegisteredKey(testClassesKey, out var readKey, out var readErr));
        Assert.Null(readErr);
        Assert.Equal(secret, readKey);

        // Corrupt Base64 returns false with clear error.
        using (var fileVerb = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath, true)!)
        {
          fileVerb.SetValue(ShellRegistration.KeyValueName, "!!!not-base64!!!");
        }

        Assert.False(ShellRegistration.TryReadRegisteredKey(testClassesKey, out _, out var badErr));
        Assert.Contains("Base64", badErr);

        // Re-registering without a key removes the Key value and restores plain command.
        ShellRegistration.Register(testClassesKey, fakeExe);
        using (var fileVerb = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath)!)
        {
          Assert.Null(fileVerb.GetValue(ShellRegistration.KeyValueName));
          using var cmd = fileVerb.OpenSubKey("command")!;
          Assert.EndsWith("\" -- \"%1\"", (string)cmd.GetValue(null)!);
          Assert.DoesNotContain(" -x --", (string)cmd.GetValue(null)!);
        }

        Assert.False(ShellRegistration.TryReadRegisteredKey(testClassesKey, out _, out _));
      }
      finally
      {
        Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
      }
    }
  }

  /// <summary>Regression test ensuring Huffman-compressed (<c>BTYPE!=00</c>) <c>.x.png</c> files still decode via the <see cref="ZLibStream"/> fallback.</summary>
  [Fact]
  public void Main_HuffmanCompressedXpng_StillRoundTrips()
  {
    var key = CreateDeterministicKey(79);
    var nameBytes = Encoding.Unicode.GetBytes("huffman.txt");
    var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("compressible huffman payload ", 200)));
    var pixelData = BuildEncodedPixelData(key, 80, nameBytes, payload, out var width, out var height, out var rowBytes);

    using MemoryStream compressed = new();
    using (ZLibStream zlib = new(compressed, CompressionLevel.Fastest, true))
    {
      for (var row = 0; row < height; row++)
      {
        zlib.WriteByte(0);
        zlib.Write(pixelData, row * rowBytes, rowBytes);
      }
    }

    var pngPath = Path.Combine(_tempDir, "huffman.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed.ToArray());
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "huffman.txt")));
  }

  /// <summary>Verifies <c>XpngCrypto</c> AES-256-GCM encryption/decryption round-trips cleanly and detects key or AAD mismatches.</summary>
  [Fact]
  public void XpngCrypto_AesGcm_RoundTripAndAuthentication()
  {
    var key = new byte[XpngCrypto.KeySize];
    var baseNonce = new byte[XpngCrypto.NonceSize];
    var chunkNonce = new byte[XpngCrypto.NonceSize];
    var aad = new byte[XpngCrypto.NonceSize + 13];
    new Random(11).NextBytes(key);
    new Random(22).NextBytes(baseNonce);
    XpngCrypto.DeriveChunkNonce(baseNonce, 1, chunkNonce);
    XpngCrypto.BuildPayloadAad(baseNonce, 1, true, 32, aad);

    var original = Encoding.UTF8.GetBytes("round-trip aes-256-gcm payload!!");
    var ciphertext = new byte[original.Length];
    var tag = new byte[XpngCrypto.TagSize];
    var decrypted = new byte[original.Length];

    using var aesGcm = new AesGcm(key, XpngCrypto.TagSize);
    aesGcm.Encrypt(chunkNonce, original, ciphertext, tag, aad);
    Assert.NotEqual(original, ciphertext);

    aesGcm.Decrypt(chunkNonce, ciphertext, tag, decrypted, aad);
    Assert.Equal(original, decrypted);

    // Flipping isFinal in AAD must fail authentication.
    var badAad = (byte[])aad.Clone();
    badAad[XpngCrypto.NonceSize + 8] = 0;
    Assert.Throws<AuthenticationTagMismatchException>(() => aesGcm.Decrypt(chunkNonce, ciphertext, tag, decrypted, badAad));
  }

  /// <summary>Verifies encoding the same file twice produces distinct images (fresh random key and nonce) and both round-trip identically.</summary>
  [Fact]
  public void Main_EncodingSameFileTwice_ProducesDistinctImagesAndRoundTrips()
  {
    var dir1 = Path.Combine(_tempDir, "enc1");
    var dir2 = Path.Combine(_tempDir, "enc2");
    Directory.CreateDirectory(dir1);
    Directory.CreateDirectory(dir2);

    var zeros = new byte[2048];
    var src1 = Path.Combine(dir1, "zeros.bin");
    var src2 = Path.Combine(dir2, "zeros.bin");
    File.WriteAllBytes(src1, zeros);
    File.WriteAllBytes(src2, zeros);

    Assert.Equal(0, XPNG.Main(["-b", src1]));
    Assert.Equal(0, XPNG.Main(["-b", src2]));

    var png1Path = Path.Combine(dir1, "zeros.x.png");
    var png2Path = Path.Combine(dir2, "zeros.x.png");
    Assert.NotEqual(File.ReadAllBytes(png1Path), File.ReadAllBytes(png2Path));

    File.Delete(src1);
    File.Delete(src2);
    Assert.Equal(0, XPNG.Main(["-b", png1Path]));
    Assert.Equal(0, XPNG.Main(["-b", png2Path]));
    Assert.Equal(zeros, File.ReadAllBytes(src1));
    Assert.Equal(zeros, File.ReadAllBytes(src2));
  }

  /// <summary>Verifies tampering with any region of a static-key XPNG v2 file (anchor, masked header, salt, iterations, nonce, metadata, tags, or reordered chunks) fails authentication.</summary>
  [Fact]
  public void Main_StaticKey_TamperingEveryHeaderAndChunkZone_IsRejected()
  {
    const string secret = "tamper-test-key";
    var srcPath = Path.Combine(_tempDir, "zones.bin");
    var pngPath = Path.Combine(_tempDir, "zones.x.png");
    var payload = new byte[XpngCrypto.ChunkSize + 64]; // 2 payload chunks (non-final + final)
    new Random(1234).NextBytes(payload);
    File.WriteAllBytes(srcPath, payload);

    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, srcPath]));
    File.Delete(srcPath);

    var pngBytes = File.ReadAllBytes(pngPath);
    var pixels = ReadRawPngPixels(pngBytes);
    var width = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(16, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(20, 4));
    var metaLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(pixels.AsSpan(XpngCrypto.StaticPreambleSize, 4));
    var metaCipherOffset = XpngCrypto.StaticPreambleSize + 4;
    var metaTagOffset = metaCipherOffset + metaLen;
    var chunk1Offset = metaTagOffset + XpngCrypto.TagSize;
    var chunk1TagOffset = chunk1Offset + XpngCrypto.ChunkSize;
    var chunk2Offset = chunk1TagOffset + XpngCrypto.TagSize;
    var chunk2TagOffset = chunk2Offset + 64;

    int[] tamperOffsets =
    [
      0,                                                  // anchor
      XpngCrypto.AnchorSize,                              // masked header
      XpngCrypto.MaskedHeaderPrefixSize,                  // salt
      XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize, // iterations
      XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize + 4, // baseNonce
      XpngCrypto.StaticPreambleSize,                      // metaPlaintextLen
      metaCipherOffset,                                   // meta ciphertext
      metaTagOffset,                                      // meta tag
      chunk1Offset,                                       // non-final payload chunk
      chunk1TagOffset,                                    // non-final payload tag
      chunk2Offset,                                       // final payload chunk
      chunk2TagOffset                                     // final payload tag
    ];

    foreach (var offset in tamperOffsets)
    {
      var mutated = (byte[])pixels.Clone();
      mutated[offset] ^= 0x01;
      var badPath = Path.Combine(_tempDir, $"tamper_{offset}.x.png");
      WriteRawPng(badPath, width, height, mutated, CompressionLevel.NoCompression);
      Assert.Equal(5, XPNG.Main(["-b", "-k", secret, badPath]));
      Assert.False(File.Exists(srcPath));
    }

    // Swapping first 64 bytes of chunk 1 and chunk 2 must fail authentication.
    var swapped = (byte[])pixels.Clone();
    for (var i = 0; i < 64; i++) (swapped[chunk1Offset + i], swapped[chunk2Offset + i]) = (swapped[chunk2Offset + i], swapped[chunk1Offset + i]);
    var swappedPath = Path.Combine(_tempDir, "swapped_chunks.x.png");
    WriteRawPng(swappedPath, width, height, swapped, CompressionLevel.NoCompression);
    Assert.Equal(5, XPNG.Main(["-b", "-k", secret, swappedPath]));
    Assert.False(File.Exists(srcPath));
  }

  /// <summary>Verifies out-of-bounds PBKDF2 iteration counts in a static-key preamble are rejected cleanly.</summary>
  [Theory]
  [InlineData(XpngCrypto.MinPbkdf2Iterations - 1)]
  [InlineData(XpngCrypto.MaxPbkdf2Iterations + 1)]
  public void Main_StaticKey_OutOfBoundsPbkdf2Iterations_IsRejected(int invalidIterations)
  {
    const string secret = "iter-test-key";
    var srcPath = Path.Combine(_tempDir, $"iter_{invalidIterations}.bin");
    var pngPath = Path.Combine(_tempDir, $"iter_{invalidIterations}.x.png");
    File.WriteAllBytes(srcPath, [1, 2, 3, 4]);
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, srcPath]));
    File.Delete(srcPath);

    var pngBytes = File.ReadAllBytes(pngPath);
    var pixels = ReadRawPngPixels(pngBytes);
    var width = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(16, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(20, 4));
    BinaryPrimitives.WriteUInt32LittleEndian(
      pixels.AsSpan(XpngCrypto.MaskedHeaderPrefixSize + XpngCrypto.SaltSize, 4),
      (uint)invalidIterations);

    var badPath = Path.Combine(_tempDir, $"bad_iter_{invalidIterations}.x.png");
    WriteRawPng(badPath, width, height, pixels, CompressionLevel.NoCompression);
    Assert.Equal(5, XPNG.Main(["-b", "-k", secret, badPath]));
    Assert.False(File.Exists(srcPath));
  }

  /// <summary>Verifies Huffman-compressed static-key <c>.x.png</c> files round-trip via the <see cref="ZLibStream"/> fallback using the cached PBKDF2 key.</summary>
  [Fact]
  public void Main_HuffmanCompressedStaticKeyXpng_RoundTrips()
  {
    const string secret = "huffman-key";
    var srcPath = Path.Combine(_tempDir, "huff_static.txt");
    var pngPath = Path.Combine(_tempDir, "huff_static.x.png");
    var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("static-key huffman payload ", 100)));
    File.WriteAllBytes(srcPath, payload);

    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, srcPath]));
    var pngBytes = File.ReadAllBytes(pngPath);
    var pixels = ReadRawPngPixels(pngBytes);
    var width = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(16, 4));
    var height = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.AsSpan(20, 4));

    var huffmanPath = Path.Combine(_tempDir, "huff_static_compressed.x.png");
    WriteRawPng(huffmanPath, width, height, pixels, CompressionLevel.Fastest);

    File.Delete(srcPath);
    Assert.Equal(0, XPNG.Main(["-b", "-k", secret, huffmanPath]));
    Assert.Equal(payload, File.ReadAllBytes(srcPath));
  }

  /// <summary>Verifies <c>-f</c> with <c>-k</c> overwrites only the duplicate encrypted with the matching key and leaves files with another key intact.</summary>
  [Fact]
  public void Main_StaticKey_ForceOverwriteExactDuplicate_AndDifferentKeySuffixes()
  {
    var srcPath = Path.Combine(_tempDir, "dup_key.txt");
    var slot0 = Path.Combine(_tempDir, "dup_key.x.png");
    var slot1 = Path.Combine(_tempDir, "dup_key (1).x.png");

    File.WriteAllText(srcPath, "v1-keyA");
    Assert.Equal(0, XPNG.Main(["-b", "-k", "keyA", srcPath]));
    File.WriteAllText(srcPath, "v1-keyB");
    Assert.Equal(0, XPNG.Main(["-b", "-k", "keyB", srcPath]));
    Assert.True(File.Exists(slot0));
    Assert.True(File.Exists(slot1));
    var slot0Before = File.ReadAllBytes(slot0);

    // Re-encoding with -f -k keyB must overwrite only slot1 and leave slot0 untouched.
    File.WriteAllText(srcPath, "v2-keyB");
    Assert.Equal(0, XPNG.Main(["-bfk", "keyB", srcPath]));
    Assert.Equal(slot0Before, File.ReadAllBytes(slot0));

    File.Delete(srcPath);
    Assert.Equal(0, XPNG.Main(["-b", "-k", "keyB", slot1]));
    Assert.Equal("v2-keyB", File.ReadAllText(srcPath));
  }

  /// <summary>Verifies <c>ProcessFile</c> rejects an empty string key (<c>""</c>) instead of silently falling back to embedded-key mode.</summary>
  [Fact]
  public void ProcessFile_EmptyStringKey_FailsWithoutEncoding()
  {
    var srcPath = Path.Combine(_tempDir, "empty_key_arg.txt");
    File.WriteAllText(srcPath, "must not encode unencrypted");

    Assert.False(XpngProcessor.ProcessFile(srcPath, out var errorMessage, key: ""));
    Assert.Contains("empty", errorMessage, StringComparison.OrdinalIgnoreCase);
    Assert.False(File.Exists(Path.Combine(_tempDir, "empty_key_arg.x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies <c>GetStrictUtf8KeyBytes</c> matches UTF-8 for valid keys, rejects empty/surrogate keys (including in <c>ProcessFile</c> decode), and <c>WriteMaskedHeaderWithAnchor</c> validates length and handles exact and partial overlap.</summary>
  [Fact]
  public void XpngCrypto_StrictUtf8KeyBytesAndMaskedHeaderOverlap_ValidateInputs()
  {
    const string validKey = "clé-secrète-🔐";
    Assert.Equal(Encoding.UTF8.GetBytes(validKey), XpngCrypto.GetStrictUtf8KeyBytes(validKey));
    Assert.Throws<ArgumentException>(() => XpngCrypto.GetStrictUtf8KeyBytes(null));
    Assert.Throws<ArgumentException>(() => XpngCrypto.GetStrictUtf8KeyBytes(""));

    var highEx = Assert.Throws<ArgumentException>(() => XpngCrypto.GetStrictUtf8KeyBytes("a\uD800b"));
    Assert.IsType<EncoderFallbackException>(highEx.InnerException);
    var lowEx = Assert.Throws<ArgumentException>(() => XpngCrypto.GetStrictUtf8KeyBytes("a\uDC00b"));
    Assert.IsType<EncoderFallbackException>(lowEx.InnerException);

    // ProcessFile also rejects decoding a static-key file when passed an unpaired surrogate key.
    var srcPath = Path.Combine(_tempDir, "surr_decode.bin");
    var pngPath = Path.Combine(_tempDir, "surr_decode.x.png");
    File.WriteAllBytes(srcPath, [1, 2, 3]);
    Assert.Equal(0, XPNG.Main(["-b", "-k", "valid-key", srcPath]));
    File.Delete(srcPath);
    Assert.False(XpngProcessor.ProcessFile(pngPath, out var decodeErr, key: "bad\uD800key"));
    Assert.Contains("surrogate", decodeErr, StringComparison.OrdinalIgnoreCase);
    Assert.False(File.Exists(srcPath));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // WriteMaskedHeaderWithAnchor rejects bad anchor length and handles both exact and partial overlapping anchor/destination spans cleanly.
    Assert.Throws<ArgumentException>(() => XpngCrypto.WriteMaskedHeaderWithAnchor(new byte[XpngCrypto.MaskedHeaderPrefixSize], new byte[4], XpngCrypto.ModeEmbeddedKey));
    var prefix = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    new Random(77).NextBytes(prefix.AsSpan(0, XpngCrypto.AnchorSize));
    var expectedAnchor = prefix[..XpngCrypto.AnchorSize].ToArray();
    XpngCrypto.WriteMaskedHeaderWithAnchor(prefix, prefix.AsSpan(0, XpngCrypto.AnchorSize), XpngCrypto.ModeStaticKey);
    Assert.Equal(expectedAnchor, prefix[..XpngCrypto.AnchorSize]);
    Assert.True(XpngCrypto.TryReadMaskedHeader(prefix, out var mode));
    Assert.Equal(XpngCrypto.ModeStaticKey, mode);

    var partialPrefix = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    new Random(78).NextBytes(partialPrefix.AsSpan(4, XpngCrypto.AnchorSize));
    var expectedPartialAnchor = partialPrefix.AsSpan(4, XpngCrypto.AnchorSize).ToArray();
    XpngCrypto.WriteMaskedHeaderWithAnchor(partialPrefix, partialPrefix.AsSpan(4, XpngCrypto.AnchorSize), XpngCrypto.ModeEmbeddedKey);
    Assert.Equal(expectedPartialAnchor, partialPrefix[..XpngCrypto.AnchorSize]);
    Assert.True(XpngCrypto.TryReadMaskedHeader(partialPrefix, out var partialMode));
    Assert.Equal(XpngCrypto.ModeEmbeddedKey, partialMode);
  }

  /// <summary>Verifies <c>TryReadMaskedHeader</c> rejects short prefixes, invalid version/mode bytes, reverse partial overlap, and high chunk indices preserve the nonce prefix.</summary>
  [Fact]
  public void XpngCrypto_HeaderRejectionReverseOverlapAndHighChunkIndex()
  {
    // Short prefix returns false without throwing.
    Assert.False(XpngCrypto.TryReadMaskedHeader(new byte[XpngCrypto.MaskedHeaderPrefixSize - 1], out _));

    // Invalid format version and mode bytes are rejected even with valid magic and mask.
    var badVersion = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    XpngCrypto.WriteMaskedHeader(badVersion, XpngCrypto.ModeEmbeddedKey);
    badVersion[XpngCrypto.AnchorSize + XpngCrypto.MagicSize] ^= 0x01;
    Assert.False(XpngCrypto.TryReadMaskedHeader(badVersion, out _));

    var badMode = new byte[XpngCrypto.MaskedHeaderPrefixSize];
    XpngCrypto.WriteMaskedHeader(badMode, XpngCrypto.ModeEmbeddedKey);
    badMode[XpngCrypto.AnchorSize + XpngCrypto.MagicSize + 1] ^= 0x02;
    Assert.False(XpngCrypto.TryReadMaskedHeader(badMode, out _));

    // Reverse partial overlap (anchor starts before destination).
    var buf = new byte[XpngCrypto.MaskedHeaderPrefixSize + 4];
    new Random(79).NextBytes(buf.AsSpan(0, XpngCrypto.AnchorSize));
    var expectedAnchor = buf[..XpngCrypto.AnchorSize].ToArray();
    XpngCrypto.WriteMaskedHeaderWithAnchor(buf.AsSpan(4, XpngCrypto.MaskedHeaderPrefixSize), buf.AsSpan(0, XpngCrypto.AnchorSize), XpngCrypto.ModeStaticKey);
    Assert.Equal(expectedAnchor, buf.AsSpan(4, XpngCrypto.AnchorSize).ToArray());
    Assert.True(XpngCrypto.TryReadMaskedHeader(buf.AsSpan(4, XpngCrypto.MaskedHeaderPrefixSize), out var revMode));
    Assert.Equal(XpngCrypto.ModeStaticKey, revMode);

    // High chunk index preserves the 4-byte nonce prefix and differs from chunks 0 and 1.
    var baseNonce = new byte[XpngCrypto.NonceSize];
    new Random(80).NextBytes(baseNonce);
    var nonce1 = new byte[XpngCrypto.NonceSize];
    var nonceMax = new byte[XpngCrypto.NonceSize];
    XpngCrypto.DeriveChunkNonce(baseNonce, 1, nonce1);
    XpngCrypto.DeriveChunkNonce(baseNonce, ulong.MaxValue, nonceMax);
    Assert.Equal(baseNonce[..4], nonceMax[..4]);
    Assert.NotEqual(baseNonce, nonceMax);
    Assert.NotEqual(nonce1, nonceMax);
  }

  private static void WriteRawPng(string path, uint width, uint height, byte[] pixels, CompressionLevel level)
  {
    var rowBytes = (int)width * 4;
    using MemoryStream compressed = new();
    using (ZLibStream zlib = new(compressed, level, true))
    {
      for (var row = 0; row < height; row++)
      {
        zlib.WriteByte(0);
        zlib.Write(pixels, row * rowBytes, rowBytes);
      }
    }

    using MemoryStream ms = new();
    ms.Write(PngSignature);
    WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
    WriteChunk(ms, IdatChunkType, compressed.ToArray());
    WriteChunk(ms, IendChunkType, []);
    File.WriteAllBytes(path, ms.ToArray());
  }
}

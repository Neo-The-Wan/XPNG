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
  /// <summary>Verifies decoding refuses to overwrite an existing target file and deletes its temporary file.</summary>
  [Fact]
  public void Main_DecodeRefusesToOverwriteExistingTarget_AndCleansUpTempFile()
  {
    var pngPath = Path.Combine(_tempDir, "existing.x.png");
    var targetPath = Path.Combine(_tempDir, "existing.txt");
    var key = CreateDeterministicKey(7);
    var nameBytes = Encoding.Unicode.GetBytes("existing.txt");
    File.WriteAllBytes(pngPath, BuildXpng(key, 11, (ushort)(nameBytes.Length / 2), nameBytes, Encoding.UTF8.GetBytes("new content")));
    File.WriteAllText(targetPath, "original content");

    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.Equal("original content", File.ReadAllText(targetPath));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Regression test ensuring explicit Windows DACL rules are copied instead of silently skipped by <c>SetAccessControl</c>.</summary>
  [Fact]
  public void Main_PreservesExplicitWindowsAcl()
  {
    if (!OperatingSystem.IsWindows()) return;

    var sourcePath = Path.Combine(_tempDir, "acl.txt");
    File.WriteAllText(sourcePath, "acl payload");

    var currentUser = WindowsIdentity.GetCurrent().User!;
    var sourceInfo = new FileInfo(sourcePath);
    var security = sourceInfo.GetAccessControl(AccessControlSections.Access);
    security.AddAccessRule(new FileSystemAccessRule(
      currentUser,
      FileSystemRights.ReadAndExecute | FileSystemRights.WriteAttributes,
      AccessControlType.Allow));
    sourceInfo.SetAccessControl(security);

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));

    var targetSecurity = new FileInfo(Path.Combine(_tempDir, "acl.x.png")).GetAccessControl(AccessControlSections.Access);
    var hasExplicitRule = false;
    foreach (FileSystemAccessRule rule in targetSecurity.GetAccessRules(true, false, typeof(SecurityIdentifier)))
      if (rule.IdentityReference.Equals(currentUser) &&
          (rule.AccessControlType == AccessControlType.Allow) &&
          ((rule.FileSystemRights & FileSystemRights.ReadAndExecute) == FileSystemRights.ReadAndExecute))
      {
        hasExplicitRule = true;
        break;
      }

    Assert.True(hasExplicitRule);
  }

  /// <summary>Verifies valid ancillary chunks before <c>IDAT</c> are skipped cleanly during decoding.</summary>
  [Fact]
  public void Main_SkipsValidAncillaryChunkBeforeIdat()
  {
    var key = CreateDeterministicKey(23);
    var nameBytes = Encoding.Unicode.GetBytes("ancillary.txt");
    var payload = Encoding.UTF8.GetBytes("hello ancillary world");
    var textData = Encoding.ASCII.GetBytes("Comment\0XPNG");
    var pngPathBytes = BuildXpng(key, (ulong)payload.Length, (ushort)(nameBytes.Length / 2), nameBytes, payload, extraChunkBeforeIdat: ("tEXt", textData));

    var pngPath = Path.Combine(_tempDir, "ancillary.x.png");
    File.WriteAllBytes(pngPath, pngPathBytes);

    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "ancillary.txt")));
  }

  /// <summary>Verifies non-consecutive <c>IDAT</c> chunks and unexpected critical chunks are rejected.</summary>
  [Fact]
  public void Main_RejectsNonConsecutiveIdatAndUnexpectedCriticalChunk()
  {
    var key = CreateDeterministicKey(29);
    var nameBytes = Encoding.Unicode.GetBytes("bad_chunk.txt");
    byte[] payload = [1, 2, 3, 4];

    // Unexpected critical chunk "ABCD" before IDAT.
    var criticalPath = Path.Combine(_tempDir, "bad_critical.x.png");
    File.WriteAllBytes(criticalPath, BuildXpng(key, 4, (ushort)(nameBytes.Length / 2), nameBytes, payload, extraChunkBeforeIdat: ("ABCD", [0x01])));

    // Ancillary chunk placed between two IDAT chunks.
    var nonConsecutivePath = Path.Combine(_tempDir, "non_consecutive.x.png");
    File.WriteAllBytes(nonConsecutivePath, BuildXpngWithSplitIdatAndGap(key, nameBytes, payload));

    Assert.Equal(5, XPNG.Main(["-b", criticalPath]));
    Assert.Equal(5, XPNG.Main(["-b", nonConsecutivePath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies directory round-trip encoding/decoding across extension collisions, empty files, dotfiles, Unicode names, and multi-IDAT files.</summary>
  [Fact]
  public void Main_RoundTripDirectory_HandlesCollisionsEmptyUnicodeAndMultiIdatFiles()
  {
    var dataDir = Path.Combine(_tempDir, "roundtrip");
    Directory.CreateDirectory(dataDir);

    var bigBytes = new byte[300_000]; // Exceeds CopyBufferSize (256 KiB), IdatChunkSize (64 KiB), and DeflateStoredBlockMaxSize (65535 B).
    new Random(42).NextBytes(bigBytes);

    (string Name, byte[] Data)[] files =
    [
      ("a.txt", Encoding.UTF8.GetBytes("hello text")),
      ("a.jpg", Enumerable.Range(0, 256).Select(i => (byte)i).ToArray()),
      ("empty.bin", []),
      ("café_日本語.dat", Encoding.UTF8.GetBytes("données accentuées")),
      ("big.bin", bigBytes),
      (".env", Encoding.UTF8.GetBytes("KEY=VALUE"))
    ];

    foreach (var (name, data) in files) File.WriteAllBytes(Path.Combine(dataDir, name), data);

    Assert.Equal(0, XPNG.Main(["-b", dataDir + Path.DirectorySeparatorChar]));

    string[] expectedEncodedNames =
    [
      "a.x.png",
      "a (1).x.png",
      "empty.x.png",
      "café_日本語.x.png",
      "big.x.png",
      ".env.x.png"
    ];
    var actualEncodedNames = Directory.GetFiles(dataDir, "*.x.png").Select(Path.GetFileName).OrderBy(n => n).ToArray()!;
    Assert.Equal(expectedEncodedNames.OrderBy(n => n).ToArray(), actualEncodedNames);

    foreach (var encodedName in expectedEncodedNames)
    {
      var idatCount = AssertValidPngAndCountIdatChunks(File.ReadAllBytes(Path.Combine(dataDir, encodedName)));
      if (encodedName == "big.x.png") Assert.True(idatCount > 1, "Expected large file to be split across multiple IDAT chunks.");
    }

    foreach (var (name, _) in files) File.Delete(Path.Combine(dataDir, name));

    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dataDir, "*.X.PNG")]));

    foreach (var (name, expected) in files)
    {
      var restoredPath = Path.Combine(dataDir, name);
      Assert.True(File.Exists(restoredPath), $"Missing restored file {restoredPath}");
      Assert.Equal(expected, File.ReadAllBytes(restoredPath));
    }
  }

  /// <summary>Verifies <see cref="FileAttributes.ReadOnly"/> and UTC creation/write timestamps are copied to the output file.</summary>
  [Fact]
  public void Main_PreservesReadOnlyAttributeAndUtcTimestamps()
  {
    var sourcePath = Path.Combine(_tempDir, "ro.txt");
    File.WriteAllText(sourcePath, "readonly payload");
    var expectedTime = new DateTime(2022, 6, 15, 10, 20, 30, DateTimeKind.Utc);
    File.SetCreationTimeUtc(sourcePath, expectedTime);
    File.SetLastWriteTimeUtc(sourcePath, expectedTime);
    File.SetAttributes(sourcePath, FileAttributes.ReadOnly);

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));

    var pngPath = Path.Combine(_tempDir, "ro.x.png");
    Assert.True((File.GetAttributes(pngPath) & FileAttributes.ReadOnly) != 0);
    Assert.Equal(expectedTime, File.GetCreationTimeUtc(pngPath));
    Assert.Equal(expectedTime, File.GetLastWriteTimeUtc(pngPath));
  }

  /// <summary>Verifies encoding skips unreadable/non-XPNG targets by appending a numeric suffix without overwriting them.</summary>
  [Fact]
  public void Main_EncodeCollision_AddsNumericSuffixWithoutOverwritingExistingTarget()
  {
    var sourcePath = Path.Combine(_tempDir, "dup.txt");
    var existingPath = Path.Combine(_tempDir, "dup.x.png");
    var secondExistingPath = Path.Combine(_tempDir, "dup (1).x.png");
    var expectedTargetPath = Path.Combine(_tempDir, "dup (2).x.png");
    File.WriteAllText(sourcePath, "source data");
    File.WriteAllText(existingPath, "existing target");
    File.WriteAllText(secondExistingPath, "second existing target");

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));
    Assert.Equal("existing target", File.ReadAllText(existingPath));
    Assert.Equal("second existing target", File.ReadAllText(secondExistingPath));
    Assert.True(File.Exists(expectedTargetPath));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    File.Delete(sourcePath);
    Assert.Equal(0, XPNG.Main(["-b", expectedTargetPath]));
    Assert.Equal("source data", File.ReadAllText(sourcePath));
  }

  /// <summary>Verifies re-encoding a file whose original name already exists fails while another extension gets a numeric suffix.</summary>
  [Fact]
  public void Main_EncodeExactDuplicate_ReturnsErrorWhileExtensionCollisionUsesSuffix()
  {
    var txtPath = Path.Combine(_tempDir, "dup.txt");
    var jpgPath = Path.Combine(_tempDir, "dup.jpg");
    File.WriteAllText(txtPath, "text v1");
    File.WriteAllText(jpgPath, "image v1");

    Assert.Equal(0, XPNG.Main(["-b", txtPath]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "dup.x.png")));

    // Same original name (even with modified content) is refused.
    File.WriteAllText(txtPath, "text v2");
    Assert.Equal(5, XPNG.Main(["-b", txtPath]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "dup (1).x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // Different extension sharing the same stem is allowed with a suffix.
    Assert.Equal(0, XPNG.Main(["-b", jpgPath]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "dup (1).x.png")));

    // Re-encoding the suffixed file's original name is also refused.
    Assert.Equal(5, XPNG.Main(["-b", jpgPath]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "dup (2).x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies numbering gaps still detect exact duplicates, reject case-insensitive matches, and reuse the first free slot for other extensions.</summary>
  [Fact]
  public void Main_EncodeNumberingGap_DetectsDuplicateRegardlessOfCaseAndReusesFreeSlotForOtherExtension()
  {
    var suffixedPath = Path.Combine(_tempDir, "gap (1).x.png");
    var sameNameDifferentCase = Path.Combine(_tempDir, "gap.txt");
    var otherExtension = Path.Combine(_tempDir, "gap.jpg");
    var key = CreateDeterministicKey(31);
    var nameBytes = Encoding.Unicode.GetBytes("GAP.TXT");
    File.WriteAllBytes(suffixedPath, BuildXpng(key, 8, (ushort)(nameBytes.Length / 2), nameBytes, Encoding.UTF8.GetBytes("existing")));
    File.WriteAllText(sameNameDifferentCase, "duplicate");
    File.WriteAllText(otherExtension, "different extension");

    // Duplicate exists in gap (1).x.png even though gap.x.png is absent (case-insensitive match).
    Assert.Equal(5, XPNG.Main(["-b", sameNameDifferentCase]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "gap.x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // Another extension reuses the free gap.x.png slot.
    Assert.Equal(0, XPNG.Main(["-b", otherExtension]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "gap.x.png")));
  }

  /// <summary>Verifies non-canonical candidate names such as leading zeros or extra suffixes are ignored when numbering slots.</summary>
  [Fact]
  public void Main_EncodeIgnoresNonCanonicalSuffixCandidates()
  {
    File.WriteAllText(Path.Combine(_tempDir, "slot (01).x.png"), "not a canonical slot");
    File.WriteAllText(Path.Combine(_tempDir, "slot (0).x.png"), "not a canonical slot");
    File.WriteAllText(Path.Combine(_tempDir, "slot_extra.x.png"), "not a canonical slot");
    var sourcePath = Path.Combine(_tempDir, "slot.txt");
    File.WriteAllText(sourcePath, "payload");

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "slot.x.png")));

    var otherExt = Path.Combine(_tempDir, "slot.jpg");
    File.WriteAllText(otherExt, "payload 2");
    Assert.Equal(0, XPNG.Main(["-b", otherExt]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "slot (1).x.png")));
  }

  /// <summary>Verifies invalid, traversal, trailing dot/space, and Windows reserved device filenames embedded in <c>.x.png</c> files are blocked without writing outside the target directory.</summary>
  [Theory]
  [InlineData("")]
  [InlineData(".")]
  [InlineData("..")]
  [InlineData(@"..\escaped.txt")]
  [InlineData("sub/file.txt")]
  [InlineData(@"sub\file.txt")]
  [InlineData(@"C:\Windows\System32\cmd.exe")]
  [InlineData("bad|name.txt")]
  [InlineData("CON")]
  [InlineData("CON .txt")]
  [InlineData("nul.txt")]
  [InlineData("NUL   .bin")]
  [InlineData("CONIN$")]
  [InlineData("CONOUT$")]
  [InlineData("COM1.dat")]
  [InlineData("COM\u00B9.dat")]
  [InlineData("lpt9")]
  [InlineData("LPT\u00B2")]
  [InlineData("trailing.txt.")]
  [InlineData("trailing.txt ")]
  public void Main_BlocksInvalidOrTraversalRestoredNames_AndCleansUpTempFile(string forgedName)
  {
    var subDir = Path.Combine(_tempDir, $"evil_{Guid.NewGuid():N}");
    Directory.CreateDirectory(subDir);
    var pngPath = Path.Combine(subDir, "evil.x.png");
    var key = CreateDeterministicKey(37);
    var nameBytes = Encoding.Unicode.GetBytes(forgedName);
    File.WriteAllBytes(pngPath, BuildXpng(key, 4, (ushort)(nameBytes.Length / 2), nameBytes, [1, 2, 3, 4]));

    Assert.Equal(5, XPNG.Main(["-b", pngPath]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "escaped.txt")));
    Assert.Empty(Directory.GetFiles(subDir, "*.tmp"));
  }

  /// <summary>Verifies encoding skips directories that already occupy candidate <c>.x.png</c> names and picks the next free suffix.</summary>
  [Fact]
  public void Main_EncodeCollisionWithDirectoryName_UsesNextNumericSuffix()
  {
    var dirCollision = Path.Combine(_tempDir, "folder.x.png");
    Directory.CreateDirectory(dirCollision);
    var sourcePath = Path.Combine(_tempDir, "folder.txt");
    File.WriteAllText(sourcePath, "directory collision payload");

    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));
    Assert.True(Directory.Exists(dirCollision));
    Assert.True(File.Exists(Path.Combine(_tempDir, "folder (1).x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    File.Delete(sourcePath);
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(_tempDir, "folder (1).x.png")]));
    Assert.Equal("directory collision payload", File.ReadAllText(sourcePath));
  }

  /// <summary>Verifies decoding refuses to restore onto an existing directory with the same name and cleans up its temporary file.</summary>
  [Fact]
  public void Main_DecodeRefusesToOverwriteExistingDirectory_AndCleansUpTempFile()
  {
    var pngPath = Path.Combine(_tempDir, "dir_target.x.png");
    var targetDirPath = Path.Combine(_tempDir, "dir_target.txt");
    Directory.CreateDirectory(targetDirPath);
    var key = CreateDeterministicKey(13);
    var nameBytes = Encoding.Unicode.GetBytes("dir_target.txt");
    File.WriteAllBytes(pngPath, BuildXpng(key, 4, (ushort)(nameBytes.Length / 2), nameBytes, [1, 2, 3, 4]));

    List<(string Message, string Title, uint Type)> dialogs = [];
    Assert.Equal(5, XPNG.Run([pngPath], false, (msg, title, type) => dialogs.Add((msg, title, type))));
    var (message, _, _) = Assert.Single(dialogs);
    Assert.Contains("already exists", message);
    Assert.True(Directory.Exists(targetDirPath));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Regression test ensuring directory scans, <c>*.*</c>, and <c>*.</c> include extensionless files.</summary>
  [Fact]
  public void Main_DirectoryAndWildcardScans_IncludeExtensionlessFiles()
  {
    var dir = Path.Combine(_tempDir, "noext_scan");
    Directory.CreateDirectory(dir);
    var noExt = Path.Combine(dir, "README");
    var withExt = Path.Combine(dir, "notes.txt");
    var noExtData = Encoding.UTF8.GetBytes("extensionless payload");
    var withExtData = Encoding.UTF8.GetBytes("with extension payload");
    File.WriteAllBytes(noExt, noExtData);
    File.WriteAllBytes(withExt, withExtData);

    // 1. Directory scan includes extensionless file.
    Assert.Equal(0, XPNG.Main(["-b", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "README.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "notes.x.png")));

    // 2. Wildcard *.* includes extensionless file.
    File.Delete(Path.Combine(dir, "README.x.png"));
    File.Delete(Path.Combine(dir, "notes.x.png"));
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "*.*")]));
    Assert.True(File.Exists(Path.Combine(dir, "README.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "notes.x.png")));

    // 3. Wildcard *. matches extensionless file only.
    File.Delete(Path.Combine(dir, "README.x.png"));
    File.Delete(Path.Combine(dir, "notes.x.png"));
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "*.")]));
    Assert.True(File.Exists(Path.Combine(dir, "README.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "notes.x.png")));

    // Restore and verify round-trip.
    File.Delete(noExt);
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "README.x.png")]));
    Assert.Equal(noExtData, File.ReadAllBytes(noExt));
  }

  /// <summary>Verifies mixed zlib streams (stored block followed by Huffman-compressed block) fall back cleanly to <see cref="ZLibStream"/> and round-trip.</summary>
  [Fact]
  public void Main_MixedStoredAndHuffmanBlocks_RoundTrips()
  {
    var key = CreateDeterministicKey(83);
    var nameBytes = Encoding.Unicode.GetBytes("mixed.txt");
    var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("mixed deflate block payload ", 200)));
    var pixelData = BuildEncodedPixelData(key, 84, nameBytes, payload, out var width, out var height, out var rowBytes);
    var scanlines = BuildUncompressedScanlines(pixelData, rowBytes, (int)height);

    // Build a valid RFC 1950 zlib stream: first block stored (BFINAL=0, BTYPE=00), second block Huffman-compressed (BFINAL=1).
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

    using MemoryStream zlibBytes = new();
    zlibBytes.Write([0x78, 0x01]);
    zlibBytes.WriteByte(0x00); // BFINAL=0, BTYPE=00 (stored).
    Span<byte> lenHeader = stackalloc byte[4];
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[..2], (ushort)firstLen);
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[2..4], (ushort)~firstLen);
    zlibBytes.Write(lenHeader);
    zlibBytes.Write(scanlines, 0, firstLen);
    zlibBytes.Write(huffmanBlock);
    Span<byte> adlerBuf = stackalloc byte[4];
    BinaryPrimitives.WriteUInt32BigEndian(adlerBuf, ComputeReferenceAdler32(scanlines));
    zlibBytes.Write(adlerBuf);

    var pngPath = Path.Combine(_tempDir, "mixed.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, zlibBytes.ToArray());
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "mixed.txt")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies the Huffman <see cref="ZLibStream"/> fallback rejects a corrupted Adler-32 trailer and extra trailing <c>IDAT</c> data.</summary>
  [Fact]
  public void Main_HuffmanStream_RejectsCorruptedTrailerAndTrailingIdat()
  {
    var key = CreateDeterministicKey(91);
    var nameBytes = Encoding.Unicode.GetBytes("huff_err.txt");
    var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("huffman integrity check ", 100)));
    var pixelData = BuildEncodedPixelData(key, 92, nameBytes, payload, out var width, out var height, out var rowBytes);

    byte[] compressed;
    using (MemoryStream ms = new())
    {
      using (ZLibStream zlib = new(ms, CompressionLevel.Fastest, true))
      {
        for (var row = 0; row < height; row++)
        {
          zlib.WriteByte(0);
          zlib.Write(pixelData, row * rowBytes, rowBytes);
        }
      }

      compressed = ms.ToArray();
    }

    // 1. Corrupted Adler-32 trailer byte.
    var badAdler = (byte[])compressed.Clone();
    badAdler[^1] ^= 0xFF;
    var badAdlerPath = Path.Combine(_tempDir, "huff_bad_adler.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, badAdler);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(badAdlerPath, ms.ToArray());
    }

    // 2. Large trailing IDAT chunk appended after the valid Huffman zlib stream.
    var extraIdatPath = Path.Combine(_tempDir, "huff_extra_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, IdatChunkType, new byte[16384]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(extraIdatPath, ms.ToArray());
    }

    // 3. Forged trailing bytes inside the same IDAT chunk ending with the valid Adler-32 trailer.
    var adler = compressed[^4..];
    var forgedSameIdatPath = Path.Combine(_tempDir, "huff_forged_same_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, [.. compressed, 0xAA, 0xBB, 0xCC, 0xDD, .. adler]);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(forgedSameIdatPath, ms.ToArray());
    }

    // 4. Separate small trailing IDAT chunk containing the exact valid Adler-32 trailer.
    var forgedExtraIdatPath = Path.Combine(_tempDir, "huff_forged_extra_idat.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, compressed);
      WriteChunk(ms, IdatChunkType, adler);
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(forgedExtraIdatPath, ms.ToArray());
    }

    Assert.Equal(5, XPNG.Main(["-b", badAdlerPath]));
    Assert.Equal(5, XPNG.Main(["-b", extraIdatPath]));
    Assert.Equal(5, XPNG.Main(["-b", forgedSameIdatPath]));
    Assert.Equal(5, XPNG.Main(["-b", forgedExtraIdatPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Regression test ensuring encoding fails safely instead of creating a suffixed file when an existing candidate is exclusively locked.</summary>
  [Fact]
  public void Main_EncodeLockedExistingCandidate_FailsInsteadOfSuffixing()
  {
    var sourcePath = Path.Combine(_tempDir, "locked.txt");
    var existingPng = Path.Combine(_tempDir, "locked.x.png");
    File.WriteAllText(sourcePath, "v1");
    Assert.Equal(0, XPNG.Main(["-b", sourcePath]));

    using (FileStream _ = new(existingPng, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
    {
      Assert.Equal(5, XPNG.Main(["-b", sourcePath]));
    }

    Assert.False(File.Exists(Path.Combine(_tempDir, "locked (1).x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies encoding fails cleanly with no leftover temp file when the resulting <c>.x.png</c> name exceeds Windows' 255-character limit.</summary>
  [Fact]
  public void Main_EncodeOutputNameExceedingWindowsLimit_ReturnsErrorWithoutTempFile()
  {
    if (!OperatingSystem.IsWindows()) return;

    var longName = new string('a', 250) + ".txt"; // 254 chars (valid NTFS); output ".x.png" is 256 chars (> 255).
    var longPath = Path.Combine(_tempDir, longName);
    try
    {
      File.WriteAllText(longPath, "too long output name");
    }
    catch (PathTooLongException)
    {
      return; // Environment does not allow long temp directory + file paths.
    }

    Assert.Equal(5, XPNG.Main(["-b", longPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.x.png"));
  }

  /// <summary>Verifies <c>-e</c>/<c>-d</c> filter directory and wildcard scans, reject explicit conflicts with exit code <c>3</c>, and disable filtering when both are passed.</summary>
  [Fact]
  public void Main_EncodeAndDecodeModes_FilterScansRejectExplicitConflictsAndCombineAsBoth()
  {
    var dir = Path.Combine(_tempDir, "modes");
    Directory.CreateDirectory(dir);
    var rawPath = Path.Combine(dir, "plain.txt");
    var encodedSource = Path.Combine(dir, "packed.bin");
    var encodedPath = Path.Combine(dir, "packed.x.png");
    File.WriteAllText(rawPath, "plain payload");
    File.WriteAllBytes(encodedSource, Encoding.UTF8.GetBytes("packed payload"));
    Assert.Equal(0, XPNG.Main(["-b", encodedSource]));
    File.Delete(encodedSource);

    // Explicit conflicts fail fast with exit code 3 without touching files.
    Assert.Equal(3, XPNG.Main(["-b", "-e", encodedPath]));
    Assert.Equal(3, XPNG.Main(["-b", "-d", rawPath]));
    Assert.False(File.Exists(Path.Combine(dir, "plain.x.png")));
    Assert.False(File.Exists(encodedSource));

    // -e on directory encodes only plain.txt and skips packed.x.png.
    Assert.Equal(0, XPNG.Main(["-b", "-e", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "plain.x.png")));
    Assert.False(File.Exists(encodedSource));

    // -d on directory decodes only .x.png files and skips plain.txt.
    File.Delete(Path.Combine(dir, "plain.x.png"));
    Assert.Equal(0, XPNG.Main(["-b", "-d", dir]));
    Assert.True(File.Exists(encodedSource));
    Assert.False(File.Exists(Path.Combine(dir, "plain.x.png")));

    // -e and -d together are rejected as conflicting with exit code 3 without touching files.
    File.Delete(encodedSource);
    Assert.Equal(3, XPNG.Main(["-b", "-e", "-d", dir]));
    Assert.False(File.Exists(Path.Combine(dir, "plain.x.png")));
    Assert.False(File.Exists(encodedSource));

    // Bundled -be on directory encodes only plain.txt and skips packed.x.png.
    Assert.Equal(0, XPNG.Main(["-be", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "plain.x.png")));
    Assert.False(File.Exists(encodedSource));

    // Default mode (no -e or -d) encodes plain.txt and decodes packed.x.png.
    File.Delete(Path.Combine(dir, "plain.x.png"));
    Assert.Equal(0, XPNG.Main(["-b", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "plain.x.png")));
    Assert.True(File.Exists(encodedSource));

    // Directory with no matching files for -d returns 0 with info dialog.
    var encodeOnlyDir = Path.Combine(_tempDir, "no_xpng");
    Directory.CreateDirectory(encodeOnlyDir);
    File.WriteAllText(Path.Combine(encodeOnlyDir, "only.txt"), "text");
    List<(string Message, string Title, uint Type)> dialogs = [];
    Assert.Equal(0, XPNG.Run([encodeOnlyDir], false, (m, t, u) => dialogs.Add((m, t, u)), mode: XPNG.ProcessingMode.DecodeOnly));
    Assert.Contains("No files found", Assert.Single(dialogs).Message);
  }

  /// <summary>Verifies <c>-f</c>/<c>--force</c> overwrites existing and <c>ReadOnly</c> targets on both decode and encode (in place for exact duplicates) while preserving suffixing for other extensions and refusing directories.</summary>
  [Fact]
  public void Main_ForceFlag_OverwritesTargetsAndReadOnlyFiles_RefusesDirectories_AndSuffixesOtherExtensions()
  {
    var txtPath = Path.Combine(_tempDir, "force.txt");
    var jpgPath = Path.Combine(_tempDir, "force.jpg");
    var txtPng = Path.Combine(_tempDir, "force.x.png");
    var jpgPng = Path.Combine(_tempDir, "force (1).x.png");
    File.WriteAllText(txtPath, "v1");
    File.WriteAllText(jpgPath, "jpg v1");
    Assert.Equal(0, XPNG.Main(["-b", txtPath]));
    Assert.Equal(0, XPNG.Main(["-b", jpgPath]));

    // Mark suffixed exact duplicate ReadOnly and update source content.
    File.SetAttributes(jpgPng, FileAttributes.ReadOnly);
    File.WriteAllText(jpgPath, "jpg v2");

    // Without -f, re-encoding fails.
    Assert.Equal(5, XPNG.Main(["-b", jpgPath]));

    // With -f, overwrites force (1).x.png in place without creating force (2).x.png.
    Assert.Equal(0, XPNG.Main(["-b", "-f", jpgPath]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "force (2).x.png")));
    File.Delete(jpgPath);
    Assert.Equal(0, XPNG.Main(["-b", jpgPng]));
    Assert.Equal("jpg v2", File.ReadAllText(jpgPath));

    // Decoding with -f overwrites an existing ReadOnly target file.
    File.WriteAllText(txtPath, "old readonly");
    File.SetAttributes(txtPath, FileAttributes.ReadOnly);
    Assert.Equal(5, XPNG.Main(["-b", txtPng]));
    Assert.Equal(0, XPNG.Main(["-b", "--force", txtPng]));
    Assert.Equal("v1", File.ReadAllText(txtPath));

    // Decoding with -f still refuses to overwrite an existing directory.
    File.Delete(txtPath);
    Directory.CreateDirectory(txtPath);
    Assert.Equal(5, XPNG.Main(["-b", "-f", txtPng]));
    Assert.True(Directory.Exists(txtPath));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies <c>-f</c> deterministically overwrites the lowest-indexed exact duplicate when multiple duplicates coexist, and preserves original metadata on self-overwrite decode.</summary>
  [Fact]
  public void Main_ForceFlag_PicksLowestDuplicateIndex_AndPreservesMetadataOnSelfOverwrite()
  {
    // 1. Multiple external exact duplicates: -f overwrites multi.x.png (index 0) and leaves multi (1).x.png untouched.
    var srcPath = Path.Combine(_tempDir, "multi.txt");
    var dup0 = Path.Combine(_tempDir, "multi.x.png");
    var dup1 = Path.Combine(_tempDir, "multi (1).x.png");
    var key = CreateDeterministicKey(127);
    var nameBytes = Encoding.Unicode.GetBytes("multi.txt");
    var oldDupBytes = BuildXpng(key, 3, (ushort)(nameBytes.Length / 2), nameBytes, Encoding.UTF8.GetBytes("old"));
    File.WriteAllBytes(dup0, oldDupBytes);
    File.WriteAllBytes(dup1, oldDupBytes);
    File.WriteAllText(srcPath, "new content");

    Assert.Equal(0, XPNG.Main(["-b", "-f", srcPath]));
    Assert.NotEqual(oldDupBytes, File.ReadAllBytes(dup0));
    Assert.Equal(oldDupBytes, File.ReadAllBytes(dup1));

    // 2. Forged .x.png embedding its own filename under -f preserves original UTC timestamps.
    var selfPng = Path.Combine(_tempDir, "self.x.png");
    var selfNameBytes = Encoding.Unicode.GetBytes("self.x.png");
    var selfPayload = Encoding.UTF8.GetBytes("restored bytes");
    File.WriteAllBytes(selfPng, BuildXpng(key, (ulong)selfPayload.Length, (ushort)(selfNameBytes.Length / 2), selfNameBytes, selfPayload));
    DateTime expectedTime = new(2021, 5, 10, 8, 15, 30, DateTimeKind.Utc);
    File.SetCreationTimeUtc(selfPng, expectedTime);
    File.SetLastWriteTimeUtc(selfPng, expectedTime);

    Assert.Equal(0, XPNG.Main(["-b", "-f", selfPng]));
    Assert.Equal(selfPayload, File.ReadAllBytes(selfPng));
    Assert.Equal(expectedTime, File.GetCreationTimeUtc(selfPng));
    Assert.Equal(expectedTime, File.GetLastWriteTimeUtc(selfPng));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies console logging is written only in batch mode and suppressed in GUI mode.</summary>
  [Fact]
  public void Run_WritesConsoleLogsOnlyInBatchMode()
  {
    var sourcePath = Path.Combine(_tempDir, "log_test.txt");
    File.WriteAllText(sourcePath, "log payload");

    using StringWriter guiOut = new();
    using StringWriter guiErr = new();
    List<(string Message, string Title, uint Type)> guiDialogs = [];
    Assert.Equal(0, XPNG.Run([sourcePath], false, (m, t, u) => guiDialogs.Add((m, t, u)), outputLog: guiOut, errorLog: guiErr));
    Assert.Equal(string.Empty, guiOut.ToString());
    Assert.Equal(string.Empty, guiErr.ToString());
    Assert.Empty(guiDialogs);

    Assert.Equal(3, XPNG.Run([Path.Combine(_tempDir, "*.none")], false, (m, t, u) => guiDialogs.Add((m, t, u)), outputLog: guiOut, errorLog: guiErr));
    Assert.Equal(string.Empty, guiOut.ToString());
    Assert.Equal(string.Empty, guiErr.ToString());
    Assert.Single(guiDialogs);

    File.Delete(Path.Combine(_tempDir, "log_test.x.png"));
    using StringWriter batchOut = new();
    using StringWriter batchErr = new();
    List<(string Message, string Title, uint Type)> batchDialogs = [];
    Assert.Equal(0, XPNG.Run([sourcePath], true, (m, t, u) => batchDialogs.Add((m, t, u)), outputLog: batchOut, errorLog: batchErr));
    Assert.Contains("log_test.txt", batchOut.ToString());
    Assert.Contains("log_test.x.png", batchOut.ToString());
    Assert.Equal(string.Empty, batchErr.ToString());
    Assert.Empty(batchDialogs);

    Assert.Equal(3, XPNG.Run([Path.Combine(_tempDir, "*.none")], true, (m, t, u) => batchDialogs.Add((m, t, u)), outputLog: batchOut, errorLog: batchErr));
    Assert.Contains("Invalid path", batchErr.ToString());
    Assert.Empty(batchDialogs);
  }

  /// <summary>Verifies <c>ExactZlibByteReadStream</c> yields one byte per read, enforces exact boundaries and Adler-32 matching, supports repeated <c>Dispose</c>, and honors the read-only stream contract.</summary>
  [Fact]
  public void ExactZlibByteReadStream_EnforcesSingleByteReadsBoundariesTrailerAndReadOnlyContract()
  {
    var payload = Encoding.UTF8.GetBytes("exact zlib byte boundary test payload");
    var expectedAdler = ComputeReferenceAdler32(payload);
    var adlerBytes = new byte[4];
    BinaryPrimitives.WriteUInt32BigEndian(adlerBytes, expectedAdler);
    byte[] streamBytes = [.. payload, .. adlerBytes];

    // 1. Valid stream: Read yields 1 byte at a time, VerifyEndAndTrailer succeeds, double Dispose is safe.
    using (MemoryStream png = new())
    {
      WriteChunk(png, IdatChunkType, streamBytes);
      WriteChunk(png, IendChunkType, []);
      png.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(png);
      PngCodec.ExactZlibByteReadStream exact = new(idat);
      Assert.True(exact.CanRead);
      Assert.False(exact.CanSeek);
      Assert.False(exact.CanWrite);
      Assert.Throws<NotSupportedException>(() => exact.Length);
      Assert.Throws<NotSupportedException>(() => exact.Position);
      Assert.Throws<NotSupportedException>(() => exact.Position = 0);
      Assert.Throws<NotSupportedException>(() => exact.Seek(0, SeekOrigin.Begin));
      Assert.Throws<NotSupportedException>(() => exact.SetLength(0));
      Assert.Throws<NotSupportedException>(() => exact.Write([1], 0, 1));
      Assert.Throws<ArgumentNullException>(() => exact.Read(null!, 0, 1));
      exact.Flush();

      var readBuf = new byte[16];
      using MemoryStream consumed = new();
      while (true)
      {
        var n = exact.Read(readBuf, 0, readBuf.Length);
        if (n == 0) break;
        Assert.Equal(1, n);
        consumed.Write(readBuf, 0, 1);
      }

      Assert.Equal(streamBytes, consumed.ToArray());
      exact.VerifyEndAndTrailer(expectedAdler);
      exact.Dispose();
      exact.Dispose();
    }

    // 2. Trailing byte left buffered inside ExactZlibByteReadStream is rejected.
    using (MemoryStream png = new())
    {
      WriteChunk(png, IdatChunkType, [.. streamBytes, 0x99]);
      WriteChunk(png, IendChunkType, []);
      png.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(png);
      using PngCodec.ExactZlibByteReadStream exact = new(idat);
      for (var i = 0; i < streamBytes.Length; i++) Assert.Equal(streamBytes[i], exact.ReadByte());
      Assert.Throws<InvalidDataException>(() => exact.VerifyEndAndTrailer(expectedAdler));
    }

    // 3. Mismatched Adler-32 trailer and truncated (< 4 byte) stream are rejected.
    using (MemoryStream badAdlerPng = new())
    {
      WriteChunk(badAdlerPng, IdatChunkType, streamBytes);
      WriteChunk(badAdlerPng, IendChunkType, []);
      badAdlerPng.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(badAdlerPng);
      using PngCodec.ExactZlibByteReadStream exact = new(idat);
      while (exact.ReadByte() != -1)
      {
      }

      Assert.Throws<InvalidDataException>(() => exact.VerifyEndAndTrailer(expectedAdler ^ 1u));
    }

    using (MemoryStream shortPng = new())
    {
      WriteChunk(shortPng, IdatChunkType, [0x01, 0x02, 0x03]);
      WriteChunk(shortPng, IendChunkType, []);
      shortPng.Position = 0;

      using PngCodec.PngIdatReadStream idat = new(shortPng);
      using PngCodec.ExactZlibByteReadStream exact = new(idat);
      while (exact.ReadByte() != -1)
      {
      }

      Assert.Throws<InvalidDataException>(() => exact.VerifyEndAndTrailer(expectedAdler));
    }
  }

  /// <summary>Verifies <c>PngCodec.ReadAndValidateHeader</c> rejects missing <c>IHDR</c>, invalid chunk type/length, zero dimensions, and dimensions exceeding <c>int.MaxValue</c>.</summary>
  [Fact]
  public void ReadAndValidateHeader_RejectsMalformedIhdrAndInvalidDimensions()
  {
    // Missing IHDR after signature.
    using (MemoryStream ms = new(PngSignature))
    {
      Assert.Throws<InvalidDataException>(() => PngCodec.ReadAndValidateHeader(ms));
    }

    // Wrong chunk type instead of IHDR.
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, Encoding.ASCII.GetBytes("tEXt"), BuildIhdrData(1, 1));
      ms.Position = 0;
      Assert.Throws<InvalidDataException>(() => PngCodec.ReadAndValidateHeader(ms));
    }

    // Invalid IHDR length (12 bytes instead of 13).
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(1, 1)[..12]);
      ms.Position = 0;
      Assert.Throws<InvalidDataException>(() => PngCodec.ReadAndValidateHeader(ms));
    }

    // Invalid dimensions: zero width, zero height, and width > int.MaxValue.
    foreach (var (w, h) in new[] { (0u, 1u), (1u, 0u), (0x8000_0000u, 1u), (1u, 0x8000_0000u) })
    {
      using MemoryStream ms = new();
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(w, h));
      ms.Position = 0;
      Assert.Throws<InvalidDataException>(() => PngCodec.ReadAndValidateHeader(ms));
    }
  }

  /// <summary>Verifies encoding fails cleanly when the base <c>.x.png</c> fits in 255 characters but the collision suffix <c> (1)</c> pushes it over the Windows limit.</summary>
  [Fact]
  public void Main_EncodeSuffixedOutputExceedingWindowsLimit_ReturnsErrorWithoutTempFile()
  {
    if (!OperatingSystem.IsWindows()) return;

    var stem = new string('s', 249); // "<stem>.x.png" is 255 chars (allowed); "<stem> (1).x.png" is 259 chars (> 255).
    var firstPath = Path.Combine(_tempDir, stem + ".txt");
    var secondPath = Path.Combine(_tempDir, stem + ".jpg");
    try
    {
      File.WriteAllText(firstPath, "first");
      File.WriteAllText(secondPath, "second");
    }
    catch (PathTooLongException)
    {
      return; // Environment does not allow long temp directory + file paths.
    }

    Assert.Equal(0, XPNG.Main(["-b", firstPath]));
    Assert.True(File.Exists(Path.Combine(_tempDir, stem + ".x.png")));
    Assert.Equal(5, XPNG.Main(["-b", secondPath]));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies decoding accepts an empty final DEFLATE stored block (<c>BFINAL=1, BTYPE=0, LEN=0</c>) immediately after exact scanline data.</summary>
  [Fact]
  public void Main_StoredStreamWithEmptyFinalBlock_RoundTrips()
  {
    var key = CreateDeterministicKey(113);
    var nameBytes = Encoding.Unicode.GetBytes("empty_final.txt");
    var payload = Encoding.UTF8.GetBytes("exact data followed by empty final stored block");
    var pixelData = BuildEncodedPixelData(key, 98, nameBytes, payload, out var width, out var height, out var rowBytes);
    var scanlines = BuildUncompressedScanlines(pixelData, rowBytes, (int)height);

    using MemoryStream zlibBytes = new();
    zlibBytes.Write([0x78, 0x01]);
    zlibBytes.WriteByte(0x00); // Non-final stored block containing all scanlines.
    Span<byte> lenHeader = stackalloc byte[4];
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[..2], (ushort)scanlines.Length);
    BinaryPrimitives.WriteUInt16LittleEndian(lenHeader[2..4], (ushort)~scanlines.Length);
    zlibBytes.Write(lenHeader);
    zlibBytes.Write(scanlines);
    zlibBytes.Write([0x01, 0x00, 0x00, 0xFF, 0xFF]); // Empty final stored block.
    Span<byte> adlerBuf = stackalloc byte[4];
    BinaryPrimitives.WriteUInt32BigEndian(adlerBuf, ComputeReferenceAdler32(scanlines));
    zlibBytes.Write(adlerBuf);

    var pngPath = Path.Combine(_tempDir, "empty_final.x.png");
    using (MemoryStream ms = new())
    {
      ms.Write(PngSignature);
      WriteChunk(ms, IhdrChunkType, BuildIhdrData(width, height));
      WriteChunk(ms, IdatChunkType, zlibBytes.ToArray());
      WriteChunk(ms, IendChunkType, []);
      File.WriteAllBytes(pngPath, ms.ToArray());
    }

    Assert.Equal(0, XPNG.Main(["-b", pngPath]));
    Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_tempDir, "empty_final.txt")));
  }

  /// <summary>Verifies an existing directory with no direct eligible files is not reported as an invalid path and does not recurse into subdirectories.</summary>
  [Fact]
  public void Run_DirectoryWithNoDirectFiles_ReturnsZeroWithoutRecursingOrErrorDialog()
  {
    var parent = Path.Combine(_tempDir, "only_subdirs");
    var child = Path.Combine(parent, "nested");
    Directory.CreateDirectory(child);
    var nestedFile = Path.Combine(child, "keep.txt");
    File.WriteAllText(nestedFile, "do not recurse");
    File.WriteAllText(Path.Combine(parent, ".leftover.xpng.tmp"), "temp");

    // 1. Standalone directory with no direct files returns 0 with info dialog and no progress reporter.
    List<(string Message, string Title, uint Type)> dialogs = [];
    var factoryCalled = false;
    var exitCode = XPNG.Run(
      [parent],
      false,
      (m, t, u) => dialogs.Add((m, t, u)),
      () =>
      {
        factoryCalled = true;
        return new RecordingProgressReporter();
      });
    Assert.Equal(0, exitCode);
    Assert.False(factoryCalled);
    var (message, title, type) = Assert.Single(dialogs);
    Assert.Equal("XPNG", title);
    Assert.Equal(0x00050040u, type);
    Assert.Contains("No files found", message);
    Assert.Empty(Directory.GetFiles(child, "*.x.png"));

    // 2. Same directory alongside a real file skips cleanly and processes the real file with no dialog.
    dialogs.Clear();
    var realFile = Path.Combine(_tempDir, "real.txt");
    File.WriteAllText(realFile, "process me");
    Assert.Equal(0, XPNG.Run([parent, realFile], false, (m, t, u) => dialogs.Add((m, t, u))));
    Assert.Empty(dialogs);
    Assert.True(File.Exists(Path.Combine(_tempDir, "real.x.png")));
    Assert.Empty(Directory.GetFiles(child, "*.x.png"));
  }

  /// <summary>Verifies <c>CommitWithWindowsAcl</c> rolls back a newly created target, restores the previous target (including original casing) on failure, and reports stranded backups.</summary>
  [Fact]
  public void CommitWithWindowsAcl_RollsBackNewTargetAndRestoresOverwrittenTargetOnFailure()
  {
    if (!OperatingSystem.IsWindows()) return;

    byte[] invalidDacl = [0x01, 0x02, 0x03]; // Invalid binary security descriptor forces SetAccessControl to fail.

    // 1. New target (overwrite=false): created target is deleted when ACL application fails.
    var newTemp = Path.Combine(_tempDir, "new.tmp");
    var newTarget = Path.Combine(_tempDir, "new.txt");
    File.WriteAllText(newTemp, "new payload");
    Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref newTemp,
      _tempDir,
      ref newTarget,
      invalidDacl,
      false,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => File.Move(temp, target, useOverwrite)));
    Assert.Null(newTemp);
    Assert.False(File.Exists(newTarget));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // 2. Existing target (overwrite=true): previous content, ReadOnly attribute, and original casing are restored when ACL application fails.
    var overwriteTemp = Path.Combine(_tempDir, "ow.tmp");
    var existingUpper = Path.Combine(_tempDir, "Existing_OW.TXT");
    var existingLower = Path.Combine(_tempDir, "existing_ow.txt");
    File.WriteAllText(overwriteTemp, "replacement payload");
    File.WriteAllText(existingUpper, "original payload");
    File.SetAttributes(existingUpper, FileAttributes.ReadOnly);
    Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref overwriteTemp,
      _tempDir,
      ref existingLower,
      invalidDacl,
      true,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => File.Move(temp, target, useOverwrite)));
    Assert.Null(overwriteTemp);
    Assert.True(File.Exists(existingUpper));
    Assert.Equal("Existing_OW.TXT", Path.GetFileName(Directory.GetFiles(_tempDir, "existing_ow.txt")[0]));
    Assert.Equal("original payload", File.ReadAllText(existingUpper));
    Assert.True((File.GetAttributes(existingUpper) & FileAttributes.ReadOnly) != 0);
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // 3. Existing target (overwrite=true): backup is restored when the move itself fails.
    var failingTemp = Path.Combine(_tempDir, "fail_move.tmp");
    File.WriteAllText(failingTemp, "unused");
    Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref failingTemp,
      _tempDir,
      ref existingLower,
      invalidDacl,
      true,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => throw new IOException("simulated move failure")));
    Assert.NotNull(failingTemp);
    Assert.True(File.Exists(existingUpper));
    Assert.Equal("original payload", File.ReadAllText(existingUpper));
    Assert.True((File.GetAttributes(existingUpper) & FileAttributes.ReadOnly) != 0);

    // 4. Existing target (overwrite=true): if a locked committed file blocks rollback, the error names the stranded backup file.
    var lockedTemp = Path.Combine(_tempDir, "locked_ow.tmp");
    var lockedTarget = Path.Combine(_tempDir, "locked_ow.txt");
    File.WriteAllText(lockedTemp, "replacement");
    File.WriteAllText(lockedTarget, "original");
    FileStream lockHandle = null;
    try
    {
      var ex = Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
        ref lockedTemp,
        _tempDir,
        ref lockedTarget,
        invalidDacl,
        true,
        (string temp, ref string target, bool useOverwrite, ref string _, ref string _) =>
        {
          File.Move(temp, target, useOverwrite);
          lockHandle = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.None);
        }));
      Assert.Contains(".xpng.tmp", ex.Message);
      Assert.Contains("remains at", ex.Message);
    }
    finally
    {
      lockHandle?.Dispose();
    }
  }

  /// <summary>Verifies <c>CommitWithWindowsAcl</c> handles dynamically backed-up targets (retry race), missing targets under <c>overwrite:true</c>, and cleans up backups on success.</summary>
  [Fact]
  public void CommitWithWindowsAcl_DynamicRetryBackupMissingTargetAndSuccessCleanup()
  {
    if (!OperatingSystem.IsWindows()) return;

    byte[] invalidDacl = [0x01, 0x02, 0x03];

    // 1. Starts with overwrite=false, then moveAction backs up a concurrently created duplicate before failing ACL application.
    var retryTemp = Path.Combine(_tempDir, "retry.tmp");
    var retryTarget = Path.Combine(_tempDir, "Retry_Dup.TXT");
    File.WriteAllText(retryTemp, "new encoded data");
    File.WriteAllText(retryTarget, "concurrent duplicate");
    Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref retryTemp,
      _tempDir,
      ref retryTarget,
      invalidDacl,
      false,
      (string temp, ref string target, bool _, ref string backupPath, ref string backupOriginalPath) =>
      {
        backupOriginalPath = target;
        backupPath = Path.Combine(_tempDir, $".{Guid.NewGuid():N}{XpngProcessor.TempExtension}");
        File.Move(target, backupPath, false);
        File.Move(temp, target, false);
      }));
    Assert.Null(retryTemp);
    Assert.Equal("concurrent duplicate", File.ReadAllText(retryTarget));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // 2. overwrite=true when target does not exist yet: deletes newly created target and does not report a stranded backup.
    var freshTemp = Path.Combine(_tempDir, "fresh_ow.tmp");
    var freshTarget = Path.Combine(_tempDir, "fresh_ow.txt");
    File.WriteAllText(freshTemp, "fresh payload");
    var freshEx = Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref freshTemp,
      _tempDir,
      ref freshTarget,
      invalidDacl,
      true,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => File.Move(temp, target, useOverwrite)));
    Assert.DoesNotContain("remains at", freshEx.Message);
    Assert.False(File.Exists(freshTarget));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // 3. Successful overwrite with a valid DACL commits the new content and deletes the temporary backup.
    var okTemp = Path.Combine(_tempDir, "ok_ow.tmp");
    var okTarget = Path.Combine(_tempDir, "ok_ow.txt");
    File.WriteAllText(okTemp, "updated content");
    File.WriteAllText(okTarget, "old content");
    var validDacl = new FileInfo(okTemp).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
    XpngProcessor.CommitWithWindowsAcl(
      ref okTemp,
      _tempDir,
      ref okTarget,
      validDacl,
      true,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => File.Move(temp, target, useOverwrite));
    Assert.Null(okTemp);
    Assert.Equal("updated content", File.ReadAllText(okTarget));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies <c>CommitWithWindowsAcl</c> refuses to back up an existing directory when overwriting, leaving it intact.</summary>
  [Fact]
  public void CommitWithWindowsAcl_OverwriteExistingDirectory_ThrowsWithoutRenamingDirectory()
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempFile = Path.Combine(_tempDir, "dir_ow.tmp");
    var existingDir = Path.Combine(_tempDir, "dir_ow_target");
    Directory.CreateDirectory(existingDir);
    File.WriteAllText(Path.Combine(existingDir, "keep.txt"), "keep");
    File.WriteAllText(tempFile, "replacement");
    var dummyDacl = new FileInfo(tempFile).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();

    Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
      ref tempFile,
      _tempDir,
      ref existingDir,
      dummyDacl,
      true,
      (string temp, ref string target, bool useOverwrite, ref string _, ref string _) => File.Move(temp, target, useOverwrite)));

    Assert.True(Directory.Exists(existingDir));
    Assert.Equal("keep", File.ReadAllText(Path.Combine(existingDir, "keep.txt")));
    Assert.Empty(Directory.GetDirectories(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies re-encoding a hidden file detects the hidden <c>.x.png</c> duplicate, overwrites it in place with <c>-f</c>, and assigns a suffix to another extension sharing the stem.</summary>
  [Fact]
  public void Main_ReencodeHiddenFile_DetectsDuplicateOverwritesWithForceAndSuffixesOtherExtension()
  {
    if (!OperatingSystem.IsWindows()) return;

    var hiddenTxt = Path.Combine(_tempDir, "secret.txt");
    var hiddenPng = Path.Combine(_tempDir, "secret.x.png");
    var otherExt = Path.Combine(_tempDir, "secret.log");
    File.WriteAllText(hiddenTxt, "hidden v1");
    File.SetAttributes(hiddenTxt, FileAttributes.Hidden);
    File.WriteAllText(otherExt, "other extension");

    Assert.Equal(0, XPNG.Main(["-b", hiddenTxt]));
    Assert.True((File.GetAttributes(hiddenPng) & FileAttributes.Hidden) != 0);

    // Re-encoding without -f must see the hidden secret.x.png and refuse it as a duplicate.
    File.SetAttributes(hiddenTxt, FileAttributes.Normal);
    File.WriteAllText(hiddenTxt, "hidden v2");
    File.SetAttributes(hiddenTxt, FileAttributes.Hidden);
    Assert.Equal(5, XPNG.Main(["-b", hiddenTxt]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "secret (1).x.png")));

    // Re-encoding with -f overwrites secret.x.png in place while preserving Hidden.
    Assert.Equal(0, XPNG.Main(["-b", "-f", hiddenTxt]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "secret (1).x.png")));
    Assert.True((File.GetAttributes(hiddenPng) & FileAttributes.Hidden) != 0);

    // Different extension with the same stem skips the hidden slot 0 and uses slot 1.
    Assert.Equal(0, XPNG.Main(["-b", otherExt]));
    Assert.True(File.Exists(Path.Combine(_tempDir, "secret (1).x.png")));

    File.Delete(hiddenTxt);
    Assert.Equal(0, XPNG.Main(["-b", hiddenPng]));
    Assert.Equal("hidden v2", File.ReadAllText(hiddenTxt));
  }

  /// <summary>Verifies multi-dot extensions share their stem correctly during collision numbering and restore their exact original names.</summary>
  [Fact]
  public void Main_MultiDotExtensions_PreserveOriginalNamesAcrossCollision()
  {
    var gzPath = Path.Combine(_tempDir, "archive.tar.gz");
    var bz2Path = Path.Combine(_tempDir, "archive.tar.bz2");
    var gzData = Encoding.UTF8.GetBytes("gzip archive");
    var bz2Data = Encoding.UTF8.GetBytes("bzip2 archive");
    File.WriteAllBytes(gzPath, gzData);
    File.WriteAllBytes(bz2Path, bz2Data);

    Assert.Equal(0, XPNG.Main(["-b", gzPath, bz2Path]));
    var png0 = Path.Combine(_tempDir, "archive.tar.x.png");
    var png1 = Path.Combine(_tempDir, "archive.tar (1).x.png");
    Assert.True(File.Exists(png0));
    Assert.True(File.Exists(png1));

    File.Delete(gzPath);
    File.Delete(bz2Path);
    Assert.Equal(0, XPNG.Main(["-b", png0, png1]));
    Assert.Equal(gzData, File.ReadAllBytes(gzPath));
    Assert.Equal(bz2Data, File.ReadAllBytes(bz2Path));
  }

  /// <summary>Verifies <c>-f</c> decode never overwrites an existing target when the source PNG is corrupted, and supports self-overwriting a <c>.x.png</c> whose embedded name matches its own filename.</summary>
  [Fact]
  public void Main_DecodeForce_CorruptedSourcePreservesExistingTarget_AndSelfOverwriteRoundTrips()
  {
    var targetPath = Path.Combine(_tempDir, "keep.txt");
    var corruptPng = Path.Combine(_tempDir, "keep.x.png");
    File.WriteAllText(targetPath, "untouched original");
    File.SetAttributes(targetPath, FileAttributes.ReadOnly);

    var key = CreateDeterministicKey(73);
    var keepNameBytes = Encoding.Unicode.GetBytes("keep.txt");
    var validForKeep = BuildXpng(key, 7, (ushort)(keepNameBytes.Length / 2), keepNameBytes, Encoding.UTF8.GetBytes("newbad!"));
    // Truncate inside the PNG stream so decode fails after opening the source.
    File.WriteAllBytes(corruptPng, validForKeep[..(validForKeep.Length - 20)]);

    Assert.Equal(5, XPNG.Main(["-b", "-f", corruptPng]));
    Assert.Equal("untouched original", File.ReadAllText(targetPath));
    Assert.True((File.GetAttributes(targetPath) & FileAttributes.ReadOnly) != 0);
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

    // A .x.png whose embedded filename equals its own name refuses overwrite without -f and restores in place with -f.
    var selfPath = Path.Combine(_tempDir, "self.x.png");
    var selfNameBytes = Encoding.Unicode.GetBytes("self.x.png");
    var selfPayload = Encoding.UTF8.GetBytes("self-restored bytes");
    File.WriteAllBytes(selfPath, BuildXpng(key, (ulong)selfPayload.Length, (ushort)(selfNameBytes.Length / 2), selfNameBytes, selfPayload));
    File.SetAttributes(selfPath, FileAttributes.ReadOnly);

    Assert.Equal(5, XPNG.Main(["-b", selfPath]));
    Assert.Equal(0, XPNG.Main(["-b", "-f", selfPath]));
    Assert.Equal(selfPayload, File.ReadAllBytes(selfPath));
    Assert.True((File.GetAttributes(selfPath) & FileAttributes.ReadOnly) != 0);
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies a sibling whose stem contains <c> (1)</c> is tracked cleanly without causing false duplicate overwrites or slot collisions.</summary>
  [Fact]
  public void Main_EncodeStemWithNumericSuffix_AvoidsCollisionsAndOverwritesOnlyExactDuplicate()
  {
    var reportTxt = Path.Combine(_tempDir, "report.txt");
    var reportOneJpg = Path.Combine(_tempDir, "report (1).jpg");
    var reportJpg = Path.Combine(_tempDir, "report.jpg");
    File.WriteAllText(reportTxt, "report txt");
    File.WriteAllText(reportOneJpg, "report one jpg v1");
    File.WriteAllText(reportJpg, "report jpg");

    Assert.Equal(0, XPNG.Main(["-b", reportTxt]));
    Assert.Equal(0, XPNG.Main(["-b", reportOneJpg]));
    Assert.Equal(0, XPNG.Main(["-b", reportJpg]));

    var slot0 = Path.Combine(_tempDir, "report.x.png");
    var slot1 = Path.Combine(_tempDir, "report (1).x.png");
    var slot2 = Path.Combine(_tempDir, "report (2).x.png");
    Assert.True(File.Exists(slot0));
    Assert.True(File.Exists(slot1));
    Assert.True(File.Exists(slot2));

    var slot0Before = File.ReadAllBytes(slot0);
    var slot2Before = File.ReadAllBytes(slot2);

    // Re-encoding "report (1).jpg" rejects without -f and replaces only slot1 under -f.
    File.WriteAllText(reportOneJpg, "report one jpg v2");
    Assert.Equal(5, XPNG.Main(["-b", reportOneJpg]));
    Assert.Equal(0, XPNG.Main(["-b", "-f", reportOneJpg]));
    Assert.Equal(slot0Before, File.ReadAllBytes(slot0));
    Assert.Equal(slot2Before, File.ReadAllBytes(slot2));

    File.Delete(reportOneJpg);
    Assert.Equal(0, XPNG.Main(["-b", slot1]));
    Assert.Equal("report one jpg v2", File.ReadAllText(reportOneJpg));
  }

  /// <summary>Verifies TOCTOU overwrite protection rejects unrelated or differently keyed targets (restoring backups), allows vanished targets when <c>backupPath</c> is <c>null</c>, suffixes collisions in <c>MoveEncodedFile</c>, and honors cancellation during duplicate scanning.</summary>
  [Fact]
  public void MoveEncodedOverwriteWithCheck_RestoresUnrelatedTarget_AndResolveUniqueEncodedPathHonorsCancellation()
  {
    var key = CreateDeterministicKey(131);
    var unrelatedNameBytes = Encoding.Unicode.GetBytes("photo.jpg");
    var unrelatedPngBytes = BuildXpng(key, 9, (ushort)(unrelatedNameBytes.Length / 2), unrelatedNameBytes, Encoding.UTF8.GetBytes("unrelated"));

    var targetPath = Path.Combine(_tempDir, "photo.x.png");
    var tempPath = Path.Combine(_tempDir, "photo.tmp");
    File.WriteAllBytes(targetPath, unrelatedPngBytes);
    File.WriteAllText(tempPath, "new encoded photo.txt");

    // 1. Pre-cancelled token aborts duplicate scanning immediately.
    using (CancellationTokenSource cts = new())
    {
      cts.Cancel();
      Assert.Throws<OperationCanceledException>(() =>
        XpngProcessor.ResolveUniqueEncodedPath(_tempDir, "photo.txt", true, null, out _, cts.Token));
    }

    // 2. If the backed-up target is no longer an exact duplicate of photo.txt, overwrite fails and restores the unrelated file intact.
    if (OperatingSystem.IsWindows())
    {
      var dacl = new FileInfo(tempPath).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
      Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
        ref tempPath,
        _tempDir,
        ref targetPath,
        dacl,
        true,
        (string temp, ref string target, bool useOverwrite, ref string backupPath, ref string _) =>
          XpngProcessor.MoveEncodedOverwriteWithCheck(temp, target, useOverwrite, backupPath, "photo.txt", null)));
      Assert.NotNull(tempPath);
      Assert.Equal(unrelatedPngBytes, File.ReadAllBytes(targetPath));
      Assert.Empty(Directory.GetFiles(_tempDir, "*.xpng.tmp"));
    }

    // 3. Different static key on a backed-up target is rejected and restored intact.
    var srcKeyA = Path.Combine(_tempDir, "key_swap.txt");
    var pngKeyA = Path.Combine(_tempDir, "key_swap.x.png");
    File.WriteAllText(srcKeyA, "encrypted with keyA");
    Assert.Equal(0, XPNG.Main(["-b", "-k", "keyA", srcKeyA]));
    var keyAPngBytes = File.ReadAllBytes(pngKeyA);
    var swapTemp = Path.Combine(_tempDir, "key_swap.tmp");
    File.WriteAllText(swapTemp, "replacement with keyB");
    if (OperatingSystem.IsWindows())
    {
      var dacl = new FileInfo(swapTemp).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
      Assert.Throws<IOException>(() => XpngProcessor.CommitWithWindowsAcl(
        ref swapTemp,
        _tempDir,
        ref pngKeyA,
        dacl,
        true,
        (string temp, ref string target, bool useOverwrite, ref string backupPath, ref string _) =>
          XpngProcessor.MoveEncodedOverwriteWithCheck(temp, target, useOverwrite, backupPath, "key_swap.txt", "keyB")));
      Assert.NotNull(swapTemp);
      Assert.Equal(keyAPngBytes, File.ReadAllBytes(pngKeyA));
    }

    // 4. Missing target (vanished before overwrite) succeeds when backupPath is null.
    var missingTarget = Path.Combine(_tempDir, "vanished.x.png");
    var moveTemp = Path.Combine(_tempDir, "vanished.tmp");
    File.WriteAllText(moveTemp, "new payload");
    XpngProcessor.MoveEncodedOverwriteWithCheck(moveTemp, missingTarget, true, null, "vanished.txt", null);
    Assert.False(File.Exists(moveTemp));
    Assert.Equal("new payload", File.ReadAllText(missingTarget));

    // 5. With backupPath == null and an existing unrelated file, overwrite fails without touching the target.
    var liveUnrelated = Path.Combine(_tempDir, "live_unrelated.x.png");
    var liveTemp = Path.Combine(_tempDir, "live_unrelated.tmp");
    File.WriteAllBytes(liveUnrelated, unrelatedPngBytes);
    File.WriteAllText(liveTemp, "should not overwrite");
    Assert.Throws<IOException>(() =>
      XpngProcessor.MoveEncodedOverwriteWithCheck(liveTemp, liveUnrelated, true, null, "photo.txt", null));
    Assert.Equal(unrelatedPngBytes, File.ReadAllBytes(liveUnrelated));

    // 6. MoveEncodedFile retry path does not overwrite an unrelated colliding file and preserves targetFileName on error.
    var retryTarget = Path.Combine(_tempDir, "photo.x.png");
    var retryTemp = Path.Combine(_tempDir, "photo_retry.tmp");
    File.WriteAllBytes(retryTarget, unrelatedPngBytes);
    File.WriteAllText(retryTemp, "new photo.txt");
    string backup = null;
    string backupOrig = null;
    XpngProcessor.MoveEncodedFile(retryTemp, _tempDir, "photo.txt", ref retryTarget, true, null, null, ref backup, ref backupOrig, CancellationToken.None);
    Assert.Equal(unrelatedPngBytes, File.ReadAllBytes(Path.Combine(_tempDir, "photo.x.png")));
    Assert.Equal("photo (1).x.png", Path.GetFileName(retryTarget));
    Assert.Equal("new photo.txt", File.ReadAllText(retryTarget));
  }

  private static (uint Width, uint Height, byte[] ZlibData) BuildEncodedScanlines(
    byte[] key,
    ulong payloadLength,
    ushort fileNameLength,
    byte[] nameBytes,
    byte[] payload,
    byte filterByte)
  {
    var pixelData = BuildEncodedPixelData(key, 202, nameBytes, payload, out var width, out var height, out var rowBytes, payloadLength, fileNameLength);
    return (width, height, CompressScanlines(pixelData, rowBytes, (int)height, filterByte));
  }

  private static uint[] BuildCrcTable()
  {
    var table = new uint[256];
    for (uint i = 0; i < 256; i++)
    {
      var c = i;
      for (var k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB8_8320u ^ (c >> 1) : c >> 1;
      table[i] = c;
    }

    return table;
  }
}

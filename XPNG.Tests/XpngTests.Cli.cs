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
  /// <summary>Verifies bare filenames resolve against the current working directory during both encode and decode.</summary>
  [Fact]
  public void Main_BareRelativeFileName_ResolvesInCurrentDirectory()
  {
    var filePath = Path.Combine(_tempDir, "bare.txt");
    var expected = Encoding.UTF8.GetBytes("bare filename payload");
    File.WriteAllBytes(filePath, expected);

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = _tempDir;
      Assert.Equal(0, XPNG.Main(["-b", "bare.txt"]));
      var pngPath = Path.Combine(_tempDir, "bare.x.png");
      Assert.True(File.Exists(pngPath));

      File.Delete(filePath);
      Assert.Equal(0, XPNG.Main(["-b", "bare.x.png"]));
      Assert.Equal(expected, File.ReadAllBytes(filePath));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }
  }

  /// <summary>Verifies a directory path without a trailing separator encodes all files inside it.</summary>
  [Fact]
  public void Main_DirectoryWithoutTrailingSeparator_EncodesAllFiles()
  {
    var dir = Path.Combine(_tempDir, "no_trailing_sep");
    Directory.CreateDirectory(dir);
    var filePath = Path.Combine(dir, "sample.txt");
    File.WriteAllText(filePath, "directory test");

    Assert.Equal(0, XPNG.Main(["-b", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "sample.x.png")));
  }

  /// <summary>Verifies invoking <see cref="XPNG.Main"/> with no arguments returns exit code <c>1</c>.</summary>
  [Fact]
  public void Main_NoArgs_ReturnsUsageErrorCode()
  {
    Assert.Equal(1, XPNG.Main(["-b"]));
  }

  /// <summary>Verifies a wildcard pattern matching no files returns exit code <c>3</c>.</summary>
  [Fact]
  public void Main_NoMatchingFiles_ReturnsThree()
  {
    var missingPattern = Path.Combine(_tempDir, "*.doesnotexist");
    Assert.Equal(3, XPNG.Main(["-b", missingPattern]));
  }

  /// <summary>Verifies a non-existent input directory returns exit code <c>3</c> (unified with missing paths).</summary>
  [Fact]
  public void Main_NonExistentDirectory_ReturnsThree()
  {
    var missingDir = Path.Combine(_tempDir, "missing_dir", "*.txt");
    Assert.Equal(3, XPNG.Main(["-b", missingDir]));
  }

  /// <summary>Verifies directory and wildcard scans ignore leftover <c>.xpng.tmp</c> files while explicit literal paths remain processed.</summary>
  [Fact]
  public void Main_DirectoryAndWildcardBatch_SkipsLeftoverTempFiles_WhileLiteralPathStillWorks()
  {
    var batchDir = Path.Combine(_tempDir, "skip_tmp");
    Directory.CreateDirectory(batchDir);
    var leftoverTmp = Path.Combine(batchDir, ".deadbeef.xpng.tmp");
    File.WriteAllText(leftoverTmp, "leftover temp");
    var normalPath = Path.Combine(batchDir, "normal.txt");
    File.WriteAllText(normalPath, "real file");

    Assert.Equal(0, XPNG.Main(["-b", batchDir]));
    Assert.True(File.Exists(Path.Combine(batchDir, "normal.x.png")));
    Assert.Single(Directory.GetFiles(batchDir, "*.x.png"));

    // Wildcard matching only leftover temp files returns 3 (no matching files after filtering).
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(batchDir, "*.tmp")]));

    // Explicit literal path to a .xpng.tmp file is not filtered out.
    Assert.Equal(0, XPNG.Main(["-b", leftoverTmp]));
    Assert.True(File.Exists(Path.Combine(batchDir, ".deadbeef.xpng.x.png")));
  }

  /// <summary>Verifies launching without a console shows an informational usage dialog when no arguments are supplied.</summary>
  [Fact]
  public void Run_NoOutput_NoArgs_ShowsUsageInfoDialog()
  {
    List<(string Message, string Title, uint Type)> dialogs = [];

    var exitCode = XPNG.Run([], false, (msg, title, type) => dialogs.Add((msg, title, type)));

    Assert.Equal(1, exitCode);
    var (message, title, type) = Assert.Single(dialogs);
    Assert.Equal("XPNG", title);
    Assert.Equal(0x00050040u, type);
    Assert.Contains(
      "Usage:\r\n" +
      "  XPNG [-b|--batch] [-d|--decode|-e|--encode] [-f|--force] [-k|--key <Key>|-x|--xxx] [--] <FileOrDirectoryPath> [...]\r\n" +
      "  XPNG [-b|--batch] (-r|--register [-k|--key <Key>] | -u|--unregister)\r\n" +
      "  XPNG [-b|--batch] [-h|--help]",
      message);
    var idxB = message.IndexOf("-b, --batch", StringComparison.Ordinal);
    var idxD = message.IndexOf("-d, --decode", StringComparison.Ordinal);
    var idxE = message.IndexOf("-e, --encode", StringComparison.Ordinal);
    var idxF = message.IndexOf("-f, --force", StringComparison.Ordinal);
    var idxH = message.IndexOf("-h, --help", StringComparison.Ordinal);
    var idxK = message.IndexOf("-k, --key", StringComparison.Ordinal);
    var idxR = message.IndexOf("-r, --register", StringComparison.Ordinal);
    var idxU = message.IndexOf("-u, --unregister", StringComparison.Ordinal);
    var idxX = message.IndexOf("-x, --xxx", StringComparison.Ordinal);
    Assert.True((idxB >= 0) && (idxB < idxD) && (idxD < idxE) && (idxE < idxF) && (idxF < idxH) && (idxH < idxK) && (idxK < idxR) && (idxR < idxU) && (idxU < idxX));
    Assert.Contains("\r\n", message);
  }

  /// <summary>Verifies launching without a console shows an error dialog when path matching or resolution fails.</summary>
  [Fact]
  public void Run_NoOutput_InvalidPathAndResolutionError_ShowsErrorDialog()
  {
    List<(string Message, string Title, uint Type)> dialogs = [];

    var missingMatchCode = XPNG.Run(
      [Path.Combine(_tempDir, "*.doesnotexist")],
      false,
      (msg, title, type) => dialogs.Add((msg, title, type)));
    var missingDirCode = XPNG.Run(
      [Path.Combine(_tempDir, "missing_dir", "*.txt")],
      false,
      (msg, title, type) => dialogs.Add((msg, title, type)));

    Assert.Equal(3, missingMatchCode);
    Assert.Equal(3, missingDirCode);
    Assert.Equal(2, dialogs.Count);
    Assert.All(dialogs, d =>
    {
      Assert.Equal("XPNG - Error", d.Title);
      Assert.Equal(0x00050010u, d.Type);
    });
    Assert.Contains("Invalid path", dialogs[0].Message);
  }

  /// <summary>Verifies batch failures without a console stop at the first error and emit a single error dialog.</summary>
  [Fact]
  public void Run_NoOutput_BatchFailures_StopsOnFirstErrorAndShowsSingleDialog()
  {
    var batchDir = Path.Combine(_tempDir, "dialog_batch");
    Directory.CreateDirectory(batchDir);
    for (var i = 0; i < 3; i++) File.WriteAllBytes(Path.Combine(batchDir, $"bad_{i:D2}.x.png"), new byte[10]);

    List<(string Message, string Title, uint Type)> dialogs = [];
    RecordingProgressReporter reporter = new();
    var exitCode = XPNG.Run([batchDir], false, (msg, title, type) => dialogs.Add((msg, title, type)), () => reporter);

    Assert.Equal(5, exitCode);
    Assert.Single(reporter.Begun);
    var (message, title, type) = Assert.Single(dialogs);
    Assert.Equal("XPNG - Error", title);
    Assert.Equal(0x00050010u, type);
    Assert.StartsWith("bad_00.x.png:", message);
  }

  /// <summary>Verifies successful execution without a console does not show a dialog, and console runs never show dialogs on errors.</summary>
  [Fact]
  public void Run_NoDialogOnSuccessOrWhenOutputIsAvailable()
  {
    var sourcePath = Path.Combine(_tempDir, "quiet.txt");
    File.WriteAllText(sourcePath, "quiet payload");

    List<(string Message, string Title, uint Type)> dialogs = [];
    Assert.Equal(0, XPNG.Run([sourcePath], false, (msg, title, type) => dialogs.Add((msg, title, type))));
    Assert.Equal(1, XPNG.Run([], true, (msg, title, type) => dialogs.Add((msg, title, type))));
    Assert.Equal(3, XPNG.Run([Path.Combine(_tempDir, "*.none")], true, (msg, title, type) => dialogs.Add((msg, title, type))));
    Assert.Empty(dialogs);
  }

  /// <summary>Verifies empty and whitespace-only path arguments return <c>3</c> instead of encoding the current working directory.</summary>
  [Theory]
  [InlineData("")]
  [InlineData("   ")]
  public void Main_EmptyOrWhitespacePath_ReturnsThreeWithoutEncodingCurrentDirectory(string input)
  {
    var samplePath = Path.Combine(_tempDir, "keep_me.txt");
    File.WriteAllText(samplePath, "do not encode");

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = _tempDir;
      Assert.Equal(3, XPNG.Main(["-b", input]));
      Assert.Empty(Directory.GetFiles(_tempDir, "*.x.png"));
      Assert.True(File.Exists(samplePath));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }
  }

  /// <summary>Verifies invalid filename characters in the leaf segment and non-root colons return exit code <c>3</c> on Windows.</summary>
  [Fact]
  public void Main_InvalidLeafAndNonRootColonPaths_ReturnThree()
  {
    if (OperatingSystem.IsWindows())
    {
      Assert.Equal(3, XPNG.Main(["-b", "foo|bar"]));
      Assert.Equal(3, XPNG.Main(["-b", "foo<bar"]));
      Assert.Equal(3, XPNG.Main(["-b", "foo\"bar"]));
      Assert.Equal(3, XPNG.Main(["-b", "foo:ads"]));
      Assert.Equal(3, XPNG.Main(["-b", @"sub:ads\file.txt"]));
      Assert.Equal(3, XPNG.Main(["-b", @"C:\dir\sub:ads\file.txt"]));
    }
  }

  /// <summary>Verifies invalid wildcard patterns and non-root colons in directory segments fail cleanly with exit code <c>3</c>.</summary>
  [Fact]
  public void Main_RejectsInvalidWildcardAndNonRootColonDirectoryPatterns()
  {
    if (!OperatingSystem.IsWindows()) return;

    Assert.Equal(3, XPNG.Main(["-b", "*.txt|bad"]));
    Assert.Equal(3, XPNG.Main(["-b", "foo<*.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", "foo\"*.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", "*.txt:ads"]));
    Assert.Equal(3, XPNG.Main(["-b", @"sub:ads\*.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", @"C:\dir\sub:ads\*.txt"]));
  }

  /// <summary>Verifies multiple CLI arguments are processed together with deduplication and invalid args fail with <c>3</c>.</summary>
  [Fact]
  public void Run_MultipleArgs_ProcessesAllWithDeduplicationAndFailsOnInvalidArg()
  {
    var fileA = Path.Combine(_tempDir, "multi_a.txt");
    var fileB = Path.Combine(_tempDir, "multi_b.txt");
    File.WriteAllText(fileA, "alpha");
    File.WriteAllText(fileB, "beta");

    RecordingProgressReporter reporter = new();
    Assert.Equal(0, XPNG.Run([fileA, fileB, fileA], true, null, () => reporter));
    Assert.Equal(2, reporter.Begun.Count);
    Assert.Equal((0, 2, "multi_a.txt", ProgressStage.Encoding), reporter.Begun[0]);
    Assert.Equal((1, 2, "multi_b.txt", ProgressStage.Encoding), reporter.Begun[1]);
    Assert.True(File.Exists(Path.Combine(_tempDir, "multi_a.x.png")));
    Assert.True(File.Exists(Path.Combine(_tempDir, "multi_b.x.png")));

    List<(string Message, string Title, uint Type)> dialogs = [];
    Assert.Equal(3, XPNG.Run([fileA, Path.Combine(_tempDir, "*.missing")], false, (m, t, u) => dialogs.Add((m, t, u))));
    Assert.Contains("*.missing", Assert.Single(dialogs).Message);
  }

  /// <summary>Verifies hidden files are skipped on directory scans while explicit literal paths remain processed.</summary>
  [Fact]
  public void Main_DirectoryScan_SkipsHiddenFiles_WhileLiteralPathStillWorks()
  {
    if (!OperatingSystem.IsWindows()) return;

    var dir = Path.Combine(_tempDir, "hidden_scan");
    Directory.CreateDirectory(dir);
    var visible = Path.Combine(dir, "visible.txt");
    var hidden = Path.Combine(dir, "desktop.ini");
    File.WriteAllText(visible, "visible");
    File.WriteAllText(hidden, "hidden");
    File.SetAttributes(hidden, FileAttributes.Hidden);

    Assert.Equal(0, XPNG.Main(["-b", dir]));
    Assert.True(File.Exists(Path.Combine(dir, "visible.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "desktop.x.png")));

    Assert.Equal(0, XPNG.Main(["-b", hidden]));
    Assert.True(File.Exists(Path.Combine(dir, "desktop.x.png")));
  }

  /// <summary>Verifies <see cref="XPNG.Run"/> fails fast on invalid args without modifying earlier valid inputs, and deduplicates overlapping directory and file arguments.</summary>
  [Fact]
  public void Run_MultipleArgs_FailFastBeforeProcessing_AndDeduplicatesOverlappingDirectoryAndFile()
  {
    var dir = Path.Combine(_tempDir, "overlap");
    Directory.CreateDirectory(dir);
    var filePath = Path.Combine(dir, "item.txt");
    File.WriteAllText(filePath, "payload");

    Assert.Equal(3, XPNG.Run([filePath, Path.Combine(_tempDir, "*.none")], true, null));
    Assert.False(File.Exists(Path.Combine(dir, "item.x.png")));

    RecordingProgressReporter reporter = new();
    Assert.Equal(0, XPNG.Run([dir, filePath], true, null, () => reporter));
    Assert.Single(reporter.Begun);
    Assert.True(File.Exists(Path.Combine(dir, "item.x.png")));
  }

  /// <summary>Regression test ensuring literal lookups do not match unrelated files via Win32 trailing-dot normalization.</summary>
  [Fact]
  public void Main_LiteralPathWithTrailingDot_DoesNotMatchExtensionlessFile()
  {
    var noExt = Path.Combine(_tempDir, "README");
    File.WriteAllText(noExt, "literal check");

    Assert.Equal(3, XPNG.Main(["-b", noExt + "."]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "README.x.png")));
  }

  /// <summary>Verifies <c>ParseArguments</c> recognizes <c>-b</c>/<c>--batch</c>, <c>-d</c>/<c>--decode</c>, <c>-e</c>/<c>--encode</c>, <c>-f</c>/<c>--force</c>, <c>-h</c>/<c>--help</c>, <c>-k</c>/<c>--key</c>, <c>-r</c>/<c>--register</c>, <c>-u</c>/<c>--unregister</c>, and <c>-x</c>/<c>--xxx</c>, reports unknown options, respects <c>--</c>, preserves input order, rejects conflicting or invalid flags even alongside <c>-h</c>, and skips valid paths under <c>-h</c>.</summary>
  [Fact]
  public void ParseArguments_ParsesBatchModeForceHelpAndEndOfOptionsSeparator()
  {
    Assert.Equal(["a.txt", "b.txt"], XPNG.ParseArguments(["a.txt", "b.txt"], out var batch1, out var help1, out var mode1, out var modeSpec1, out var force1, out var reg1, out var unreg1, out var key1, out var useReg1, out var keyErr1, out var unknown1));
    Assert.False(batch1);
    Assert.False(help1);
    Assert.Equal(XPNG.ProcessingMode.Both, mode1);
    Assert.False(modeSpec1);
    Assert.False(force1);
    Assert.False(reg1);
    Assert.False(unreg1);
    Assert.Null(key1);
    Assert.False(useReg1);
    Assert.Null(keyErr1);
    Assert.Null(unknown1);

    Assert.Equal(["a.txt", "b.txt"], XPNG.ParseArguments(["-b", "a.txt", "b.txt"], out var batch2, out var help2, out var mode2, out var modeSpec2, out var force2, out _, out _, out _, out _, out _, out var unknown2));
    Assert.True(batch2);
    Assert.False(help2);
    Assert.Equal(XPNG.ProcessingMode.Both, mode2);
    Assert.False(modeSpec2);
    Assert.False(force2);
    Assert.Null(unknown2);

    Assert.Equal(["a.txt", "b.txt"], XPNG.ParseArguments(["a.txt", "--batch", "b.txt"], out var batch3, out var help3, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown3));
    Assert.True(batch3);
    Assert.False(help3);
    Assert.Null(unknown3);

    Assert.Equal(["-b", "--batch", "-d", "-e", "-f", "-h", "--help", "-k", "--key", "-r", "--register", "-u", "--unregister", "-file.txt"], XPNG.ParseArguments(["--", "-b", "--batch", "-d", "-e", "-f", "-h", "--help", "-k", "--key", "-r", "--register", "-u", "--unregister", "-file.txt"], out var batch4, out var help4, out var mode4, out var modeSpec4, out var force4, out var reg4, out var unreg4, out var key4, out var useReg4, out var keyErr4, out var unknown4));
    Assert.False(batch4);
    Assert.False(help4);
    Assert.Equal(XPNG.ProcessingMode.Both, mode4);
    Assert.False(modeSpec4);
    Assert.False(force4);
    Assert.False(reg4);
    Assert.False(unreg4);
    Assert.Null(key4);
    Assert.False(useReg4);
    Assert.Null(keyErr4);
    Assert.Null(unknown4);

    Assert.Equal(["-b"], XPNG.ParseArguments(["--batch", "--", "-b"], out var batch5, out var help5, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown5));
    Assert.True(batch5);
    Assert.False(help5);
    Assert.Null(unknown5);

    Assert.Empty(XPNG.ParseArguments(["-q", "-b", "a.txt"], out var batch6, out var help6, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown6));
    Assert.True(batch6);
    Assert.False(help6);
    Assert.Equal("-q", unknown6);

    Assert.Empty(XPNG.ParseArguments(["--help"], out var batch7, out var help7, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown7));
    Assert.False(batch7);
    Assert.True(help7);
    Assert.Null(unknown7);

    Assert.Empty(XPNG.ParseArguments(["-b", "-h"], out var batch8, out var help8, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown8));
    Assert.True(batch8);
    Assert.True(help8);
    Assert.Null(unknown8);

    // Single "-" is treated as a positional argument, not an unknown option.
    Assert.Equal(["-"], XPNG.ParseArguments(["-"], out var batch9, out var help9, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown9));
    Assert.False(batch9);
    Assert.False(help9);
    Assert.Null(unknown9);

    // -d / --decode, -e / --encode, -f / --force, bundled short flags, and -d + -e recorded as a conflict.
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-e", "-f", "a.txt"], out _, out _, out var modeE, out var modeSpecE, out var forceE, out _, out _, out _, out _, out _, out var unknownE));
    Assert.Equal(XPNG.ProcessingMode.EncodeOnly, modeE);
    Assert.True(modeSpecE);
    Assert.True(forceE);
    Assert.Null(unknownE);

    Assert.Equal(["a.x.png"], XPNG.ParseArguments(["--decode", "--force", "a.x.png"], out _, out _, out var modeD, out var modeSpecD, out var forceD, out _, out _, out _, out _, out _, out var unknownD));
    Assert.Equal(XPNG.ProcessingMode.DecodeOnly, modeD);
    Assert.True(modeSpecD);
    Assert.True(forceD);
    Assert.Null(unknownD);

    Assert.Equal(["dir"], XPNG.ParseArguments(["-e", "--decode", "dir"], out _, out _, out var modeBoth, out var modeSpecBoth, out _, out _, out _, out _, out _, out _, out var unknownBoth));
    Assert.Equal(XPNG.ProcessingMode.Both, modeBoth);
    Assert.True(modeSpecBoth);
    Assert.Null(unknownBoth);

    // Bundled short flags are expanded; unknown characters reject the entire token without side effects.
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-bef", "a.txt"], out var bBundled, out _, out var modeBundled, out var specBundled, out var fBundled, out _, out _, out _, out _, out _, out var unkBundled));
    Assert.True(bBundled);
    Assert.Equal(XPNG.ProcessingMode.EncodeOnly, modeBundled);
    Assert.True(specBundled);
    Assert.True(fBundled);
    Assert.Null(unkBundled);

    Assert.Empty(XPNG.ParseArguments(["-batch", "a.txt"], out var bBadBundle, out _, out _, out _, out _, out _, out _, out _, out _, out _, out var unkBadBundle));
    Assert.False(bBadBundle);
    Assert.Equal("-batch", unkBadBundle);

    // -k / --key and bundled -brk consume next argument; missing/empty/conflicting key reports keyError.
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-bk", "mySecret", "a.txt"], out var bKey, out _, out _, out _, out _, out _, out _, out var parsedKey, out var parsedUseReg, out var parsedKeyErr, out var unkKey));
    Assert.True(bKey);
    Assert.Equal("mySecret", parsedKey);
    Assert.False(parsedUseReg);
    Assert.Null(parsedKeyErr);
    Assert.Null(unkKey);

    Assert.Empty(XPNG.ParseArguments(["-b", "-k"], out var bMiss, out _, out _, out _, out _, out _, out _, out _, out _, out var missErr, out _));
    Assert.True(bMiss);
    Assert.NotNull(missErr);

    Assert.Empty(XPNG.ParseArguments(["-b", "--key", ""], out var bEmpty, out _, out _, out _, out _, out _, out _, out _, out _, out var emptyErr, out _));
    Assert.True(bEmpty);
    Assert.NotNull(emptyErr);

    Assert.Empty(XPNG.ParseArguments(["-b", "-k", "abc", "--xxx", "a.txt"], out _, out _, out _, out _, out _, out _, out _, out _, out _, out var conflictErr, out _));
    Assert.NotNull(conflictErr);

    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-bx", "a.txt"], out var bRegX, out _, out _, out _, out _, out _, out _, out _, out var useRegX, out var errRegX, out var unkRegX));
    Assert.True(bRegX);
    Assert.True(useRegX);
    Assert.Null(errRegX);
    Assert.Null(unkRegX);

    // -k inside a bundle not at the end is rejected cleanly.
    Assert.Empty(XPNG.ParseArguments(["-kb", "abc"], out var bBadK, out _, out _, out _, out _, out _, out _, out _, out _, out _, out var unkBadK));
    Assert.False(bBadK);
    Assert.Equal("-kb", unkBadK);

    // -r / --register and -u / --unregister.
    Assert.Empty(XPNG.ParseArguments(["-b", "-r"], out var batchR, out _, out _, out _, out _, out var regShort, out var unregShort, out _, out _, out _, out var unknownR));
    Assert.True(batchR);
    Assert.True(regShort);
    Assert.False(unregShort);
    Assert.Null(unknownR);

    Assert.Empty(XPNG.ParseArguments(["-brk", "regSecret"], out var batchRK, out _, out _, out _, out _, out var regRK, out _, out var keyRK, out _, out var errRK, out var unkRK));
    Assert.True(batchRK);
    Assert.True(regRK);
    Assert.Equal("regSecret", keyRK);
    Assert.Null(errRK);
    Assert.Null(unkRK);

    Assert.Empty(XPNG.ParseArguments(["--register", "--unregister"], out _, out _, out _, out _, out _, out var regLong, out var unregLong, out _, out _, out _, out var unknownRU));
    Assert.True(regLong);
    Assert.True(unregLong);
    Assert.Null(unknownRU);

    Assert.Empty(XPNG.ParseArguments(["-u"], out _, out _, out _, out _, out _, out var regU, out var unregU, out _, out _, out _, out var unknownU));
    Assert.False(regU);
    Assert.True(unregU);
    Assert.Null(unknownU);

    // Main returns 3 on unknown options, conflicting -r/-u or -d/-e, invalid -k usage, or processing flags without a path, and 1 on help.
    Assert.Equal(3, XPNG.Main(["-q", "-b", "a.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "-u"]));
    Assert.Equal(3, XPNG.Main(["-bru"]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "a.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "-d", "-e"]));
    Assert.Equal(3, XPNG.Main(["-b", "-u", "--decode", "--encode"]));
    Assert.Equal(3, XPNG.Main(["-b", "-u", "-f"]));
    Assert.Equal(3, XPNG.Main(["-b", "-u", "-k", "secret"]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "-x"]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "--xxx"]));
    Assert.Equal(3, XPNG.Main(["-b", "-k"]));
    Assert.Equal(3, XPNG.Main(["-b", "-k", ""]));
    Assert.Equal(3, XPNG.Main(["-b", "-k", "secret"]));
    Assert.Equal(3, XPNG.Main(["-b", "-x"]));
    Assert.Equal(3, XPNG.Main(["-b", "--xxx"]));
    Assert.Equal(3, XPNG.Main(["-b", "-d", "-e"]));
    Assert.Equal(3, XPNG.Main(["-bde", "dir"]));
    Assert.Equal(3, XPNG.Main(["-b", "-d"]));
    Assert.Equal(3, XPNG.Main(["-b", "-e"]));
    Assert.Equal(3, XPNG.Main(["-b", "-f"]));
    Assert.Equal(3, XPNG.Main(["-bf"]));
    Assert.Equal(1, XPNG.Main(["-b", "-h"]));
    Assert.Equal(1, XPNG.Main(["-bh"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-d", "-e"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-r", "-u"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-r", "a.txt"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-u", "-f"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-u", "-k", "secret"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-r", "-x"]));

    // Valid -h with a positional file path still shows help (exit 1) without processing the file.
    var helpTarget = Path.Combine(_tempDir, "help_skip.txt");
    File.WriteAllText(helpTarget, "do not encode");
    Assert.Equal(1, XPNG.Main(["-b", "-h", helpTarget]));
    Assert.False(File.Exists(Path.Combine(_tempDir, "help_skip.x.png")));
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-b", "-h", "a.txt"], out var helpBatch, out var parsedHelp, out _, out _, out _, out _, out _, out _, out _, out _, out var helpUnknown));
    Assert.True(helpBatch);
    Assert.True(parsedHelp);
    Assert.Null(helpUnknown);
    Assert.Equal(1, XPNG.Main(["--help", "-b"]));
    Assert.Equal(1, XPNG.Main(["-b"]));
  }

  /// <summary>Verifies quoted trailing-backslash directory arguments (ending with <c>"</c> from Win32 parsing) resolve cleanly while invalid trailing-dot/space directories are rejected.</summary>
  [Fact]
  public void Main_DirectoryEscapedTrailingQuoteRecovers_AndTrailingDotOrSpaceIsRejected()
  {
    if (!OperatingSystem.IsWindows()) return;

    var dir = Path.Combine(_tempDir, "quoted dir");
    Directory.CreateDirectory(dir);
    var sample = Path.Combine(dir, "sample.txt");
    File.WriteAllText(sample, "quoted dir payload");

    // Simulates Windows passing "C:\...\quoted dir\" as C:\...\quoted dir".
    Assert.Equal(0, XPNG.Main(["-b", dir + "\""]));
    Assert.True(File.Exists(Path.Combine(dir, "sample.x.png")));

    // Trailing quote on a non-existent path or a lone '"' must fail with 3 (never expanding '"' to "\").
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "missing\"")]));
    Assert.Equal(3, XPNG.Main(["-b", "\""]));

    // Trailing dot or space on an existing directory name (including parent segments and wildcards) must not match via Win32 normalization.
    Assert.Equal(3, XPNG.Main(["-b", dir + "."]));
    Assert.Equal(3, XPNG.Main(["-b", dir + " "]));
    Assert.Equal(3, XPNG.Main(["-b", dir + "." + Path.DirectorySeparatorChar]));
    Assert.Equal(3, XPNG.Main(["-b", dir + ".\""]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(dir + ".", "sample.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(dir + " ", "sample.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(dir + ".", "*.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(dir + " ", "*.txt")]));
  }

  /// <summary>Verifies <c>Main</c> prioritizes unknown options over <c>-h</c> and treats dash-prefixed names after <c>--</c> as literal file paths.</summary>
  [Fact]
  public void Main_UnknownOptionPrecedenceAndDashPrefixedFileAfterSeparator()
  {
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-z"]));

    var dashFile = Path.Combine(_tempDir, "-dash.txt");
    var expected = Encoding.UTF8.GetBytes("dash prefixed");
    File.WriteAllBytes(dashFile, expected);

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = _tempDir;
      Assert.Equal(0, XPNG.Main(["-b", "--", "-dash.txt"]));
      var pngPath = Path.Combine(_tempDir, "-dash.x.png");
      Assert.True(File.Exists(pngPath));

      File.Delete(dashFile);
      Assert.Equal(0, XPNG.Main(["-b", "--", "-dash.x.png"]));
      Assert.Equal(expected, File.ReadAllBytes(dashFile));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }

    Assert.Equal(["--", "-b"], XPNG.ParseArguments(["-b", "--", "--", "-b"], out var batch, out var showHelp, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown));
    Assert.True(batch);
    Assert.False(showHelp);
    Assert.Null(unknown);
  }

  /// <summary>Verifies malformed paths (trailing separator on a file, wildcard or invalid Windows char in a directory segment) return exit code <c>3</c> instead of <c>4</c>.</summary>
  [Fact]
  public void Main_MalformedFileTrailingSeparatorAndDirectoryWildcard_ReturnThree()
  {
    var filePath = Path.Combine(_tempDir, "regular.txt");
    File.WriteAllText(filePath, "regular file");

    Assert.Equal(3, XPNG.Main(["-b", filePath + Path.DirectorySeparatorChar]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "sub*", "regular.txt")]));
    if (OperatingSystem.IsWindows())
    {
      Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "bad|dir", "regular.txt")]));
      Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "bad<dir", "regular.txt")]));
    }
  }

  /// <summary>Verifies a regular file path with a trailing escaped quote returns <c>3</c> instead of being treated as a directory.</summary>
  [Fact]
  public void Main_RegularFileWithTrailingQuote_ReturnsThree()
  {
    if (!OperatingSystem.IsWindows()) return;

    var filePath = Path.Combine(_tempDir, "not_a_dir.txt");
    File.WriteAllText(filePath, "file payload");

    Assert.Equal(3, XPNG.Main(["-b", filePath + "\""]));
  }

  /// <summary>Verifies <c>foo.*</c> includes extensionless <c>foo</c> (without matching <c>foobar.txt</c>), while infix <c>.*</c> patterns like <c>a.*.txt</c> match normally without Win32 8.3 mode.</summary>
  [Fact]
  public void Main_TrailingDotStarIncludesExtensionless_WhileInfixDotStarMatchesNormally()
  {
    var dir = Path.Combine(_tempDir, "dotstar");
    Directory.CreateDirectory(dir);
    File.WriteAllText(Path.Combine(dir, "foo"), "extless");
    File.WriteAllText(Path.Combine(dir, "foo.txt"), "withex");
    File.WriteAllText(Path.Combine(dir, "foobar.txt"), "other");
    File.WriteAllText(Path.Combine(dir, "a.mid.txt"), "infix");
    File.WriteAllText(Path.Combine(dir, ".env"), "dotfile");

    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "foo.*")]));
    Assert.True(File.Exists(Path.Combine(dir, "foo.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "foo (1).x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "foobar.x.png")));

    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "a.*.txt")]));
    Assert.True(File.Exists(Path.Combine(dir, "a.mid.x.png")));

    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, ".*")]));
    Assert.True(File.Exists(Path.Combine(dir, ".env.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "foobar.x.png")));
  }

  /// <summary>Verifies a path containing a null character returns exit code <c>3</c> instead of <c>4</c>.</summary>
  [Fact]
  public void Main_PathWithNullChar_ReturnsThree()
  {
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "bad\0name.txt")]));
  }

  /// <summary>Verifies <c>-e</c>/<c>-d</c> filter wildcard scans (returning <c>3</c> when nothing remains) and case-different duplicate arguments run once on Windows.</summary>
  [Fact]
  public void Main_ModeFlagsOnWildcardAndCaseInsensitiveDeduplication()
  {
    var dir = Path.Combine(_tempDir, "wc_modes");
    Directory.CreateDirectory(dir);
    var rawPath = Path.Combine(dir, "note.txt");
    File.WriteAllText(rawPath, "note payload");

    // Wildcard -d matching only non-.x.png files returns 3 after filtering.
    Assert.Equal(3, XPNG.Main(["-b", "-d", Path.Combine(dir, "*.*")]));

    // Wildcard -e encodes note.txt, and subsequent wildcard -e returns 3 when only .x.png remains.
    Assert.Equal(0, XPNG.Main(["-b", "-e", Path.Combine(dir, "*.*")]));
    Assert.True(File.Exists(Path.Combine(dir, "note.x.png")));
    File.Delete(rawPath);
    Assert.Equal(3, XPNG.Main(["-b", "-e", Path.Combine(dir, "*.*")]));

    // Wildcard -d decodes note.x.png cleanly.
    Assert.Equal(0, XPNG.Main(["-b", "-d", Path.Combine(dir, "*.*")]));
    Assert.Equal("note payload", File.ReadAllText(rawPath));

    if (OperatingSystem.IsWindows())
    {
      var upperDir = Path.Combine(_tempDir, "dedup_case");
      Directory.CreateDirectory(upperDir);
      var lowerPath = Path.Combine(upperDir, "same.txt");
      var upperPath = Path.Combine(upperDir, "SAME.TXT");
      File.WriteAllText(lowerPath, "once");

      RecordingProgressReporter reporter = new();
      Assert.Equal(0, XPNG.Run([lowerPath, upperPath], true, null, () => reporter));
      Assert.Single(reporter.Begun);
    }
  }

  /// <summary>Verifies trailing <c>.</c> and <c>?</c> wildcards match expected long names without including dotted or wrong-length siblings.</summary>
  [Fact]
  public void Main_TrailingDotAndQuestionWildcards_MatchExpectedLongNames()
  {
    var dir = Path.Combine(_tempDir, "trail_wild");
    Directory.CreateDirectory(dir);
    File.WriteAllText(Path.Combine(dir, "foo"), "a");
    File.WriteAllText(Path.Combine(dir, "foobar"), "b");
    File.WriteAllText(Path.Combine(dir, "foo.txt"), "c");
    File.WriteAllText(Path.Combine(dir, "foobar.txt"), "d");
    File.WriteAllText(Path.Combine(dir, "baz1"), "e");
    File.WriteAllText(Path.Combine(dir, "baz1.txt"), "f");
    File.WriteAllText(Path.Combine(dir, "baz12"), "g");
    File.WriteAllText(Path.Combine(dir, "baz12.txt"), "h");

    // foo*. matches extensionless foo and foobar only.
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "foo*.")]));
    Assert.True(File.Exists(Path.Combine(dir, "foo.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "foobar.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "foo (1).x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "foobar (1).x.png")));

    // baz?.* matches baz1 and baz1.txt, excluding baz12 and baz12.txt.
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "baz?.*")]));
    Assert.True(File.Exists(Path.Combine(dir, "baz1.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "baz1 (1).x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "baz12.x.png")));

    // a??.* must not let '?' match '.' in "a.b" via the extensionless stem fallback.
    File.WriteAllText(Path.Combine(dir, "a.b"), "dot");
    File.WriteAllText(Path.Combine(dir, "abc"), "extless");
    File.WriteAllText(Path.Combine(dir, "abx.c"), "threebefore");
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dir, "a??.*")]));
    Assert.True(File.Exists(Path.Combine(dir, "abc.x.png")));
    Assert.True(File.Exists(Path.Combine(dir, "abx.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "a.x.png")));
  }

  /// <summary>Verifies a lone <c>-</c> argument is treated as a literal file name and round-trips cleanly.</summary>
  [Fact]
  public void Main_SingleDashLiteralFileName_EncodesAndDecodes()
  {
    var dashPath = Path.Combine(_tempDir, "-");
    var payload = Encoding.UTF8.GetBytes("single dash filename");
    File.WriteAllBytes(dashPath, payload);

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = _tempDir;
      Assert.Equal(0, XPNG.Main(["-b", "-"]));
      var pngPath = Path.Combine(_tempDir, "-.x.png");
      Assert.True(File.Exists(pngPath));

      File.Delete(dashPath);
      Assert.Equal(3, XPNG.Main(["-b", "-.x.png"]));
      Assert.Equal(0, XPNG.Main(["-b", "--", "-.x.png"]));
      Assert.Equal(payload, File.ReadAllBytes(dashPath));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }
  }

  /// <summary>Verifies nested parent segments ending in <c>.</c> or space (literal and wildcard) are rejected with exit code <c>3</c>, while relative <c>.</c>/<c>..</c> segments and trailing-dot wildcards still succeed.</summary>
  [Fact]
  public void Main_NestedParentTrailingDotOrSpace_Rejected_WhileRelativeDotSegmentsAndTrailingDotWildcardSucceed()
  {
    if (!OperatingSystem.IsWindows()) return;

    var nestedDir = Path.Combine(_tempDir, "nested");
    var innerDir = Path.Combine(nestedDir, "inner");
    Directory.CreateDirectory(innerDir);
    var filePath = Path.Combine(innerDir, "sample.txt");
    var noExtPath = Path.Combine(innerDir, "README");
    File.WriteAllText(filePath, "nested payload");
    File.WriteAllText(noExtPath, "extensionless payload");

    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "nested.", "inner", "sample.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "nested ", "inner", "sample.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "nested.", "inner", "*.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(_tempDir, "nested ", "inner", "*.txt")]));
    Assert.Empty(Directory.GetFiles(innerDir, "*.x.png"));

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = innerDir;
      Assert.Equal(0, XPNG.Main(["-b", @".\sample.txt"]));
      Assert.True(File.Exists(Path.Combine(innerDir, "sample.x.png")));

      File.Delete(Path.Combine(innerDir, "sample.x.png"));
      Assert.Equal(0, XPNG.Main(["-b", @"..\inner\." + Path.DirectorySeparatorChar]));
      Assert.True(File.Exists(Path.Combine(innerDir, "sample.x.png")));
      Assert.True(File.Exists(Path.Combine(innerDir, "README.x.png")));

      File.Delete(Path.Combine(innerDir, "README.x.png"));
      Assert.Equal(0, XPNG.Main(["-b", @"..\inner\*."]));
      Assert.True(File.Exists(Path.Combine(innerDir, "README.x.png")));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }
  }

  /// <summary>Verifies Windows extended-length (<c>\\?\</c>) file, wildcard, and directory paths work while invalid segments remain rejected.</summary>
  [Fact]
  public void Main_ExtendedLengthWindowsPaths_WorkForFilesWildcardsAndDirectories_AndRejectInvalidSegments()
  {
    if (!OperatingSystem.IsWindows()) return;

    var dir = Path.Combine(_tempDir, "ext_len");
    Directory.CreateDirectory(dir);
    var filePath = Path.Combine(dir, "sample.txt");
    var payload = Encoding.UTF8.GetBytes("extended length payload");
    File.WriteAllBytes(filePath, payload);

    var extDir = @"\\?\" + Path.GetFullPath(dir);
    var extFile = @"\\?\" + Path.GetFullPath(filePath);
    var extPng = @"\\?\" + Path.GetFullPath(Path.Combine(dir, "sample.x.png"));
    var extWildcard = Path.Combine(extDir, "*.x.png");

    // Literal file encode via \\?\ prefix.
    Assert.Equal(0, XPNG.Main(["-b", extFile]));
    Assert.True(File.Exists(extPng));
    File.Delete(filePath);

    // Wildcard decode via \\?\ prefix.
    Assert.Equal(0, XPNG.Main(["-b", extWildcard]));
    Assert.Equal(payload, File.ReadAllBytes(filePath));

    // Invalid trailing dot, non-root colon, and wildcard inside directory remain rejected with exit code 3.
    Assert.Equal(3, XPNG.Main(["-b", extFile + "."]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(extDir, "bad:dir", "sample.txt")]));
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(extDir, "bad*dir", "sample.txt")]));
  }

  /// <summary>Verifies <c>\\?\</c> directories (including escaped trailing quotes), trailing-space rejection, and explicit <c>-e</c>/<c>-d</c> mode conflicts.</summary>
  [Fact]
  public void Main_ExtendedLengthWindowsPaths_DirectoryTrailingQuoteSpaceAndModeConflicts()
  {
    if (!OperatingSystem.IsWindows()) return;

    var dir = Path.Combine(_tempDir, "ext_dir");
    Directory.CreateDirectory(dir);
    var txtPath = Path.Combine(dir, "doc.txt");
    File.WriteAllText(txtPath, "extended dir payload");

    var extDir = @"\\?\" + Path.GetFullPath(dir);
    var extTxt = @"\\?\" + Path.GetFullPath(txtPath);
    var extPng = @"\\?\" + Path.GetFullPath(Path.Combine(dir, "doc.x.png"));

    // Directory scan with \\?\ prefix encodes direct files; trailing '"' recovers like standard paths.
    Assert.Equal(0, XPNG.Main(["-b", extDir]));
    Assert.True(File.Exists(extPng));
    Assert.Equal(0, XPNG.Main(["-b", "-e", "-f", extDir + "\""]));

    // Trailing space and explicit mode conflicts on \\?\ paths return exit code 3.
    Assert.Equal(3, XPNG.Main(["-b", extTxt + " "]));
    Assert.Equal(3, XPNG.Main(["-b", "-e", extPng]));
    Assert.Equal(3, XPNG.Main(["-b", "-d", extTxt]));
  }

  /// <summary>Verifies an unknown option placed before <c>-b</c> still enables batch mode (no error dialog) and returns exit code <c>3</c>.</summary>
  [Fact]
  public void Main_UnknownOptionBeforeBatch_KeepsBatchModeAndReturnsThree()
  {
    var args = XPNG.ParseArguments(["-z", "-b", "ignored.txt"], out var batch, out var showHelp, out _, out _, out _, out _, out _, out _, out _, out _, out var unknown);
    Assert.True(batch);
    Assert.False(showHelp);
    Assert.Equal("-z", unknown);
    Assert.Empty(args);
    Assert.Equal(3, XPNG.Main(["-z", "-b"]));
  }

  /// <summary>Verifies equivalent standard and <c>\\?\</c> paths (including <c>/</c>) are deduplicated, <c>\\?\.</c>/<c>\\?\..</c> segments fail with <c>3</c>, <c>a.b.*</c> matches <c>a.b</c> while <c>a.b.</c> remains extensionless-only, and invalid <c>-k</c> values (including unpaired surrogates on <c>-k</c>/<c>-r -k</c>) return <c>3</c> even with <c>-h</c>.</summary>
  [Fact]
  public void Main_DeduplicatesExtendedLengthPaths_DottedStemWildcard_AndKeyErrorPrecedenceOverHelp()
  {
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-k"]));
    Assert.Equal(3, XPNG.Main(["-b", "-h", "-k", ""]));

    var dotDir = Path.Combine(_tempDir, "dotted_stem");
    Directory.CreateDirectory(dotDir);
    File.WriteAllText(Path.Combine(dotDir, "a.b"), "dotted base");
    File.WriteAllText(Path.Combine(dotDir, "a.b.txt"), "dotted with ext");
    File.WriteAllText(Path.Combine(dotDir, "a.x.y"), "wrong stem");
    // Trailing dot wildcard a.b. must remain extensionless-only and must not match dotted a.b.
    Assert.Equal(3, XPNG.Main(["-b", Path.Combine(dotDir, "a.b.")]));
    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(dotDir, "a.b.*")]));
    Assert.True(File.Exists(Path.Combine(dotDir, "a.x.png")));
    Assert.True(File.Exists(Path.Combine(dotDir, "a.b.x.png")));
    Assert.False(File.Exists(Path.Combine(dotDir, "a.x.x.png")));

    // Unpaired UTF-16 surrogate keys fail consistently with exit code 3 for both -k and -r -k.
    var surrogateTarget = Path.Combine(dotDir, "surrogate.txt");
    File.WriteAllText(surrogateTarget, "keep");
    Assert.Equal(3, XPNG.Main(["-b", "-k", "bad\uD800key", surrogateTarget]));
    Assert.Equal(3, XPNG.Main(["-b", "-r", "-k", "bad\uD800key"]));
    Assert.False(File.Exists(Path.Combine(dotDir, "surrogate.x.png")));

    if (OperatingSystem.IsWindows())
    {
      var stdPath = Path.Combine(_tempDir, "dedup_ext.txt");
      File.WriteAllText(stdPath, "once");
      var fullStd = Path.GetFullPath(stdPath);
      var extPath = @"\\?\" + fullStd;
      var extSlashPath = @"\\?\" + fullStd.Replace('\\', '/');

      RecordingProgressReporter reporter = new();
      Assert.Equal(0, XPNG.Run([stdPath, extPath, extSlashPath], true, null, () => reporter));
      Assert.Single(reporter.Begun);

      // Win32 disables '.'/'..' normalization for \\?\ paths, so reject them cleanly as invalid paths (exit code 3).
      var subDir = Path.Combine(_tempDir, "dedup_sub");
      Directory.CreateDirectory(subDir);
      var extDotDotPath = @"\\?\" + Path.Combine(subDir, "..", "dedup_ext.txt");
      var extDotPath = @"\\?\" + Path.Combine(_tempDir, ".", "dedup_ext.txt");
      Assert.Equal(3, XPNG.Main(["-b", extDotDotPath]));
      Assert.Equal(3, XPNG.Main(["-b", extDotPath]));
    }
  }

  /// <summary>Verifies <c>ParseArguments</c> edge cases for invalid bundles, unknown long flags before <c>-b</c>, bundled <c>-k</c> errors, <c>-k --</c>, and repeated <c>-k</c> values.</summary>
  [Fact]
  public void ParseArguments_EdgeCases_ShortFlagBundlesKeyValueAndLongUnknown()
  {
    // Invalid short bundle must not apply preceding valid flags (-b).
    Assert.Empty(XPNG.ParseArguments(["-bz", "a.txt"], out var bzBatch, out _, out _, out _, out _, out _, out _, out _, out _, out _, out var bzUnknown));
    Assert.False(bzBatch);
    Assert.Equal("-bz", bzUnknown);

    // Unknown long option before -b still enables batch mode.
    Assert.Empty(XPNG.ParseArguments(["--bogus", "-b", "a.txt"], out var longBatch, out _, out _, out _, out _, out _, out _, out _, out _, out _, out var longUnknown));
    Assert.True(longBatch);
    Assert.Equal("--bogus", longUnknown);

    // Bundled -k with missing/empty value and combined with -x report keyError.
    Assert.Empty(XPNG.ParseArguments(["-brk"], out var brkBatch, out _, out _, out _, out _, out var brkReg, out _, out _, out _, out var brkErr, out _));
    Assert.True(brkBatch);
    Assert.True(brkReg);
    Assert.NotNull(brkErr);

    Assert.Empty(XPNG.ParseArguments(["-brk", ""], out _, out _, out _, out _, out _, out _, out _, out _, out _, out var brkEmptyErr, out _));
    Assert.NotNull(brkEmptyErr);

    Assert.Empty(XPNG.ParseArguments(["-xk", "secret", "a.txt"], out _, out _, out _, out _, out _, out _, out _, out _, out _, out var xkErr, out _));
    Assert.NotNull(xkErr);

    // "-k --" consumes "--" as the key value rather than treating it as end-of-options.
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-k", "--", "a.txt"], out _, out _, out _, out _, out _, out _, out _, out var dashDashKey, out _, out var dashDashErr, out var dashDashUnk));
    Assert.Equal("--", dashDashKey);
    Assert.Null(dashDashErr);
    Assert.Null(dashDashUnk);

    // Repeated -k uses the last valid value, while an earlier empty -k error is preserved.
    Assert.Equal(["a.txt"], XPNG.ParseArguments(["-k", "first", "-k", "second", "a.txt"], out _, out _, out _, out _, out _, out _, out _, out var lastKey, out _, out var lastKeyErr, out _));
    Assert.Equal("second", lastKey);
    Assert.Null(lastKeyErr);

    Assert.Empty(XPNG.ParseArguments(["-k", "", "-k", "second", "a.txt"], out _, out _, out _, out _, out _, out _, out _, out _, out _, out var stickyKeyErr, out _));
    Assert.NotNull(stickyKeyErr);
  }

  /// <summary>Verifies relative/absolute deduplication, empty directory skipped alongside a valid file, and infix wildcard <c>a*b.*</c> dot matching.</summary>
  [Fact]
  public void Run_RelativeAbsoluteDeduplication_EmptyDirWithFile_AndInfixWildcardDotStar()
  {
    var emptyDir = Path.Combine(_tempDir, "empty_sub");
    Directory.CreateDirectory(emptyDir);
    var filePath = Path.Combine(_tempDir, "rel_abs.txt");
    File.WriteAllText(filePath, "dedup");

    var previousCwd = Environment.CurrentDirectory;
    try
    {
      Environment.CurrentDirectory = _tempDir;
      RecordingProgressReporter reporter = new();
      Assert.Equal(0, XPNG.Run([emptyDir, "rel_abs.txt", filePath], true, null, () => reporter));
      Assert.Single(reporter.Begun);
      Assert.True(File.Exists(Path.Combine(_tempDir, "rel_abs.x.png")));
    }
    finally
    {
      Environment.CurrentDirectory = previousCwd;
    }

    var wcDir = Path.Combine(_tempDir, "infix_dotstar");
    Directory.CreateDirectory(wcDir);
    File.WriteAllText(Path.Combine(wcDir, "axb"), "noext");
    File.WriteAllText(Path.Combine(wcDir, "axb.txt"), "withext");
    File.WriteAllText(Path.Combine(wcDir, "a.1.b"), "should_not_match");

    Assert.Equal(0, XPNG.Main(["-b", Path.Combine(wcDir, "a*b.*")]));
    Assert.True(File.Exists(Path.Combine(wcDir, "axb.x.png")));
    Assert.True(File.Exists(Path.Combine(wcDir, "axb (1).x.png")));
    Assert.False(File.Exists(Path.Combine(wcDir, "a.1.x.png")));
  }
}

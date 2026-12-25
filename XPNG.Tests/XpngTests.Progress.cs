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
  /// <summary>Verifies <c>ProgressFormatting</c> computes single-file and batch fractions and formats GUI labels cleanly.</summary>
  [Fact]
  public void ProgressFormatting_ComputesFractionsAndFormatsLabels()
  {
    Assert.Equal(0.0, ProgressFormatting.ComputeFileFraction(0, null));
    Assert.Equal(1.0, ProgressFormatting.ComputeFileFraction(0, 0));
    Assert.Equal(0.5, ProgressFormatting.ComputeFileFraction(50, 100));
    Assert.Equal(1.0, ProgressFormatting.ComputeFileFraction(150, 100));
    Assert.Equal(0.5, ProgressFormatting.ComputeOverallFraction(1, 2, 0, null));
    Assert.Equal(0.75, ProgressFormatting.ComputeOverallFraction(1, 2, 50, 100));

    Assert.Equal("0 B", ProgressFormatting.FormatBytes(0));
    Assert.Equal("1.5 KB", ProgressFormatting.FormatBytes(1536));
    Assert.Equal("2.0 MB", ProgressFormatting.FormatBytes(2 * 1024 * 1024));

    ProgressUpdate preparing = new(0, 1, "big.bin", ProgressStage.Encoding, 0, null);
    Assert.Equal("0%", ProgressFormatting.FormatGuiDetail(preparing));

    ProgressUpdate single = new(0, 1, "big.bin", ProgressStage.Encoding, 50, 100);
    Assert.Equal("Encoding 'big.bin'...", ProgressFormatting.FormatGuiStatus(single));
    Assert.Equal("50%  -  50 B / 100 B", ProgressFormatting.FormatGuiDetail(single));

    ProgressUpdate batch = new(1, 4, "archive.x.png", ProgressStage.Decoding, 50, 100);
    Assert.Equal("Decoding 'archive.x.png' (2/4)...", ProgressFormatting.FormatGuiStatus(batch));
    Assert.Equal("Overall 38%  -  50 B / 100 B (50%)", ProgressFormatting.FormatGuiDetail(batch));

    // Near-complete fractions (< 1.0) never round up to 100% prematurely (single file or batch).
    ProgressUpdate almostDone = new(0, 1, "big.bin", ProgressStage.Encoding, 999, 1000);
    Assert.Equal("99%  -  999 B / 1000 B", ProgressFormatting.FormatGuiDetail(almostDone));
    ProgressUpdate done = new(0, 1, "big.bin", ProgressStage.Encoding, 1000, 1000);
    Assert.Equal("100%  -  1000 B / 1000 B", ProgressFormatting.FormatGuiDetail(done));

    ProgressUpdate batchAlmostDone = new(1, 2, "big.bin", ProgressStage.Encoding, 999, 1000);
    Assert.Equal("Overall 99%  -  999 B / 1000 B (99%)", ProgressFormatting.FormatGuiDetail(batchAlmostDone));
    ProgressUpdate batchDone = new(1, 2, "big.bin", ProgressStage.Encoding, 1000, 1000);
    Assert.Equal("Overall 100%  -  1000 B / 1000 B (100%)", ProgressFormatting.FormatGuiDetail(batchDone));
  }

  /// <summary>Verifies <see cref="XPNG.Run"/> reports monotonic encode/decode progress and avoids creating a reporter on immediate usage or path errors.</summary>
  [Fact]
  public void Run_ReportsEncodeAndDecodeProgress_AndSkipsFactoryOnEarlyErrors()
  {
    var factoryCalled = false;
    Assert.Equal(1, XPNG.Run([], false, (_, _, _) => { }, () =>
    {
      factoryCalled = true;
      return new RecordingProgressReporter();
    }));
    Assert.Equal(3, XPNG.Run([Path.Combine(_tempDir, "*.none")], false, (_, _, _) => { }, () =>
    {
      factoryCalled = true;
      return new RecordingProgressReporter();
    }));
    Assert.False(factoryCalled);

    var sourcePath = Path.Combine(_tempDir, "progress.bin");
    var data = new byte[600_000]; // Spans multiple CopyBufferSize (256 KiB) chunks.
    new Random(55).NextBytes(data);
    File.WriteAllBytes(sourcePath, data);

    RecordingProgressReporter encodeReporter = new();
    Assert.Equal(0, XPNG.Run([sourcePath], true, null, () => encodeReporter));
    Assert.Equal(ProgressStage.Encoding, Assert.Single(encodeReporter.Begun).Stage);
    Assert.Equal(0UL, encodeReporter.Reports[0].Processed);
    Assert.Equal((ulong)data.Length, encodeReporter.Reports[^1].Processed);
    Assert.True(encodeReporter.Reports.Count >= 3);
    Assert.Equal(1, encodeReporter.EndCount);
    Assert.True(encodeReporter.Disposed);

    File.Delete(sourcePath);
    var pngPath = Path.Combine(_tempDir, "progress.x.png");
    RecordingProgressReporter decodeReporter = new();
    Assert.Equal(0, XPNG.Run([pngPath], true, null, () => decodeReporter));
    Assert.Equal(ProgressStage.Decoding, Assert.Single(decodeReporter.Begun).Stage);
    Assert.Equal(0UL, decodeReporter.Reports[0].Processed);
    Assert.Equal((ulong)data.Length, decodeReporter.Reports[^1].Processed);
    Assert.True(decodeReporter.Reports.Count >= 3);
    Assert.Equal(1, decodeReporter.EndCount);
    Assert.True(decodeReporter.Disposed);
    Assert.Equal(data, File.ReadAllBytes(sourcePath));
  }

  /// <summary>Verifies <see cref="XPNG.Run"/> reports <c>EndFile(succeeded: false)</c> and disposes the progress reporter before showing an error dialog on batch failure.</summary>
  [Fact]
  public void Run_DisposesProgressReporterBeforeShowingErrorDialog()
  {
    var badPng = Path.Combine(_tempDir, "broken.x.png");
    File.WriteAllBytes(badPng, [1, 2, 3]);

    RecordingProgressReporter reporter = new();
    var disposedBeforeDialog = false;
    var exitCode = XPNG.Run(
      [badPng],
      false,
      (_, _, _) => disposedBeforeDialog = reporter.Disposed,
      () => reporter);

    Assert.Equal(5, exitCode);
    Assert.True(reporter.Disposed);
    Assert.True(disposedBeforeDialog);
    Assert.Equal([false], reporter.EndResults);
  }

  /// <summary>Verifies <c>ProgressFormatting</c> handles out-of-range batch inputs and GB formatting.</summary>
  [Fact]
  public void ProgressFormatting_HandlesBoundaryAndZeroByteCases()
  {
    Assert.Equal(1.0, ProgressFormatting.ComputeOverallFraction(0, 0, 0, 100));
    Assert.Equal(0.5, ProgressFormatting.ComputeOverallFraction(-5, 2, 100, 100));
    Assert.Equal(1.0, ProgressFormatting.ComputeOverallFraction(99, 2, 100, 100));
    Assert.Equal("1.0 GB", ProgressFormatting.FormatBytes(1024UL * 1024 * 1024));
  }

  /// <summary>Verifies zero-byte files emit <c>Report(0, 0)</c> and round-trip cleanly.</summary>
  [Fact]
  public void Run_ZeroByteFile_ReportsZeroTotalAndRoundTrips()
  {
    var emptyPath = Path.Combine(_tempDir, "zero.bin");
    var pngPath = Path.Combine(_tempDir, "zero.x.png");
    File.WriteAllBytes(emptyPath, []);

    RecordingProgressReporter encodeReporter = new();
    Assert.Equal(0, XPNG.Run([emptyPath], true, null, () => encodeReporter));
    Assert.Equal((0UL, 0UL), Assert.Single(encodeReporter.Reports));
    Assert.Equal(1, encodeReporter.EndCount);

    File.Delete(emptyPath);
    RecordingProgressReporter decodeReporter = new();
    Assert.Equal(0, XPNG.Run([pngPath], true, null, () => decodeReporter));
    Assert.Equal((0UL, 0UL), Assert.Single(decodeReporter.Reports));
    Assert.Equal(1, decodeReporter.EndCount);
    Assert.Empty(File.ReadAllBytes(emptyPath));
  }

  /// <summary>Verifies <c>XpngProcessor.ProcessFile</c> rejects missing files without starting progress reporting.</summary>
  [Fact]
  public void ProcessFile_MissingFile_ReturnsFalseWithoutStartingProgress()
  {
    var missingPath = Path.Combine(_tempDir, "does_not_exist.txt");
    RecordingProgressReporter reporter = new();

    var ok = XpngProcessor.ProcessFile(missingPath, out var errorMessage, reporter);

    Assert.False(ok);
    Assert.Contains("Invalid file", errorMessage);
    Assert.Empty(reporter.Begun);
    Assert.Empty(reporter.Reports);
    Assert.Equal(0, reporter.EndCount);
  }

  /// <summary>Verifies pre-cancelled and mid-file cancellations clean up temporary files, skip error dialogs, preserve finished files, and return exit code <c>2</c>.</summary>
  [Fact]
  public void Run_Cancellation_CleansUpTempFileSkipsErrorDialogAndReturnsTwo()
  {
    var dir = Path.Combine(_tempDir, "cancel_batch");
    Directory.CreateDirectory(dir);
    var file1 = Path.Combine(dir, "01_first.bin");
    var file2 = Path.Combine(dir, "02_second.bin");
    var bigData = new byte[600_000];
    new Random(123).NextBytes(bigData);
    File.WriteAllBytes(file1, bigData);
    File.WriteAllBytes(file2, bigData);

    // 1. Pre-cancelled token stops immediately without processing, creating a progress reporter, or showing an error dialog.
    using (CancellationTokenSource preCancelled = new())
    {
      preCancelled.Cancel();
      List<(string Message, string Title, uint Type)> dialogs = [];
      var factoryCalled = false;
      var code = XPNG.Run(
        [file1],
        false,
        (m, t, u) => dialogs.Add((m, t, u)),
        () =>
        {
          factoryCalled = true;
          return new RecordingProgressReporter();
        },
        cancellationToken: preCancelled.Token);
      Assert.Equal(2, code);
      Assert.False(factoryCalled);
      Assert.Empty(dialogs);
      Assert.False(File.Exists(Path.Combine(dir, "01_first.x.png")));
      Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
    }

    // 2. Mid-file cancellation during encoding of the second file keeps the first output and removes the temp file.
    using (CancellationTokenSource encodeCts = new())
    {
      List<(string Message, string Title, uint Type)> dialogs = [];
      CancellingProgressReporter reporter = new(encodeCts, 1, 1);
      var code = XPNG.Run(
        [file1, file2],
        false,
        (m, t, u) => dialogs.Add((m, t, u)),
        () => reporter,
        cancellationToken: encodeCts.Token);
      Assert.Equal(2, code);
      Assert.Empty(dialogs);
      Assert.True(File.Exists(Path.Combine(dir, "01_first.x.png")));
      Assert.False(File.Exists(Path.Combine(dir, "02_second.x.png")));
      Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
    }

    // 3. Mid-file cancellation during decoding cleans up the temp file and does not restore the target.
    File.Delete(file1);
    using (CancellationTokenSource decodeCts = new())
    {
      List<(string Message, string Title, uint Type)> dialogs = [];
      CancellingProgressReporter reporter = new(decodeCts, 0, 1);
      var code = XPNG.Run(
        [Path.Combine(dir, "01_first.x.png")],
        false,
        (m, t, u) => dialogs.Add((m, t, u)),
        () => reporter,
        cancellationToken: decodeCts.Token);
      Assert.Equal(2, code);
      Assert.Empty(dialogs);
      Assert.False(File.Exists(file1));
      Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
    }

    // 4. Token cancelled only after the last file finished (during EndFile) must not mask success (0).
    using (CancellationTokenSource lateCts = new())
    {
      List<(string Message, string Title, uint Type)> dialogs = [];
      LateCancellingProgressReporter reporter = new(lateCts);
      var code = XPNG.Run(
        [Path.Combine(dir, "01_first.x.png")],
        false,
        (m, t, u) => dialogs.Add((m, t, u)),
        () => reporter,
        cancellationToken: lateCts.Token);
      Assert.Equal(0, code);
      Assert.Empty(dialogs);
      Assert.True(File.Exists(file1));
    }
  }

  /// <summary>Verifies <c>GuiProgressReporter</c> triggers cancellation on Cancel button click and <c>WM_CLOSE</c>, closes immediately when cancelled or failed, and allows <c>WM_CLOSE</c> dismissal during the 1 s completion hold.</summary>
  [Fact]
  public void GuiProgressReporter_CancelButtonAndWmClose_WorkAsExpected()
  {
    if (!OperatingSystem.IsWindows()) return;

    const uint wmClose = 0x0010;
    const uint wmCommand = 0x0111;
    const uint wmAppClose = 0x8001;
    const int cancelButtonId = 1001;

    static IntPtr WaitForHandle(GuiProgressReporter reporter)
    {
      var sw = Stopwatch.StartNew();
      while (sw.ElapsedMilliseconds < 2000)
      {
        var handle = reporter.WindowHandle;
        if (handle != IntPtr.Zero) return handle;
        Thread.Sleep(5);
      }

      return IntPtr.Zero;
    }

    // 1. Clicking Cancel invokes callback and Dispose exits immediately without the 1 s completion hold.
    using (ManualResetEventSlim cancelled = new(false))
    {
      Stopwatch disposeWatch;
      using (GuiProgressReporter reporter = new(cancelled.Set))
      {
        reporter.BeginFile(0, 1, "cancel_btn.bin", ProgressStage.Encoding);
        reporter.Report(50, 100);
        var hwnd = WaitForHandle(reporter);
        Assert.NotEqual(IntPtr.Zero, hwnd);
        Assert.True(PostMessageW(hwnd, wmCommand, new IntPtr(cancelButtonId), IntPtr.Zero));
        Assert.True(cancelled.Wait(TimeSpan.FromSeconds(2)));
        disposeWatch = Stopwatch.StartNew();
      }

      disposeWatch.Stop();
      Assert.True(disposeWatch.ElapsedMilliseconds < 600, $"Expected fast cancel close, took {disposeWatch.ElapsedMilliseconds} ms.");
    }

    // 2. WM_CLOSE during active work invokes callback.
    using (ManualResetEventSlim activeCancel = new(false))
    {
      using GuiProgressReporter reporter = new(activeCancel.Set);
      reporter.BeginFile(0, 1, "wm_close.bin", ProgressStage.Encoding);
      reporter.Report(50, 100);
      var hwnd = WaitForHandle(reporter);
      Assert.NotEqual(IntPtr.Zero, hwnd);
      Assert.True(PostMessageW(hwnd, wmClose, IntPtr.Zero, IntPtr.Zero));
      Assert.True(activeCancel.Wait(TimeSpan.FromSeconds(2)));
    }

    // 3. Failed file closes immediately without holding 100% on screen for 1 s.
    Stopwatch failedWatch;
    using (GuiProgressReporter reporter = new())
    {
      reporter.BeginFile(0, 1, "fail.bin", ProgressStage.Encoding);
      reporter.Report(100, 100);
      reporter.EndFile(false);
      Assert.NotEqual(IntPtr.Zero, WaitForHandle(reporter));
      failedWatch = Stopwatch.StartNew();
    }

    failedWatch.Stop();
    Assert.True(failedWatch.ElapsedMilliseconds < 600, $"Expected fast failure close, took {failedWatch.ElapsedMilliseconds} ms.");

    // 4. WM_CLOSE during the 1 s completion hold dismisses early without invoking callback.
    using (ManualResetEventSlim closingCancel = new(false))
    {
      using GuiProgressReporter reporter = new(closingCancel.Set);
      reporter.BeginFile(0, 1, "closing_close.bin", ProgressStage.Encoding);
      reporter.Report(100, 100);
      reporter.EndFile(true);
      var hwnd = WaitForHandle(reporter);
      Assert.NotEqual(IntPtr.Zero, hwnd);
      Assert.True(PostMessageW(hwnd, wmAppClose, IntPtr.Zero, IntPtr.Zero));
      Thread.Sleep(50);
      Assert.True(PostMessageW(hwnd, wmClose, IntPtr.Zero, IntPtr.Zero));
      Assert.False(closingCancel.Wait(TimeSpan.FromMilliseconds(150)));
    }
  }

  /// <summary>Verifies <c>GuiProgressReporter</c> handles immediate/repeated <c>Dispose</c> and out-of-order/repeated <c>EndFile</c> safely, and <c>ProgressFormatting</c> formats preparing and empty-file states without a bytes suffix.</summary>
  [Fact]
  public void GuiProgressReporter_NoFileAndRepeatedDispose_AndProgressFormattingEmptyStates()
  {
    ProgressUpdate preparing = new(0, 2, "queued.bin", ProgressStage.Preparing, 0, null);
    Assert.Equal("Processing 'queued.bin' (1/2)...", ProgressFormatting.FormatGuiStatus(preparing));
    Assert.Equal("Overall 0%", ProgressFormatting.FormatGuiDetail(preparing));

    ProgressUpdate emptySingle = new(0, 1, "empty.bin", ProgressStage.Encoding, 0, 0);
    Assert.Equal("100%", ProgressFormatting.FormatGuiDetail(emptySingle));

    ProgressUpdate emptyBatch = new(1, 2, "empty.bin", ProgressStage.Decoding, 0, 0);
    Assert.Equal("Overall 100%", ProgressFormatting.FormatGuiDetail(emptyBatch));

    if (!OperatingSystem.IsWindows()) return;

    var sw = Stopwatch.StartNew();
    GuiProgressReporter reporter = new();
    reporter.EndFile(true); // No BeginFile yet: must be a no-op.
    reporter.EndFile(false);
    reporter.Dispose();
    reporter.Dispose(); // Repeated Dispose must be safe.
    sw.Stop();
    Assert.True(sw.ElapsedMilliseconds < 600, $"Expected fast no-file close, took {sw.ElapsedMilliseconds} ms.");
  }

  /// <summary>Verifies <c>XpngProcessor.ProcessFile</c> throws <see cref="OperationCanceledException"/> immediately when given a pre-cancelled token without starting progress or creating temp files.</summary>
  [Fact]
  public void ProcessFile_PreCancelledToken_ThrowsWithoutStartingProgressOrCreatingTempFiles()
  {
    var src = Path.Combine(_tempDir, "precancel.txt");
    File.WriteAllText(src, "payload");

    using CancellationTokenSource cts = new();
    cts.Cancel();
    RecordingProgressReporter reporter = new();

    Assert.Throws<OperationCanceledException>(() =>
      XpngProcessor.ProcessFile(src, out _, reporter, cancellationToken: cts.Token));
    Assert.Empty(reporter.Begun);
    Assert.False(File.Exists(Path.Combine(_tempDir, "precancel.x.png")));
    Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));
  }

  /// <summary>Verifies <see cref="PngCodec.SkipAndVerifyChunkData"/> honors <see cref="CancellationToken"/> when skipping ancillary chunks.</summary>
  [Fact]
  public void SkipAndVerifyChunkData_HonorsCancellationToken()
  {
    var data = new byte[100];
    using MemoryStream ms = new(data);
    var crcInit = PngCrc32.Update(PngCrc32.Start(), "tEXt"u8);
    using CancellationTokenSource cts = new();
    cts.Cancel();

    Assert.Throws<OperationCanceledException>(() =>
      PngCodec.SkipAndVerifyChunkData(ms, (uint)data.Length, crcInit, "tEXt", cts.Token));
  }

  /// <summary>Verifies <see cref="PngCodec.PngPixelReadStream.DrainAndVerify"/> honors <see cref="CancellationToken"/>.</summary>
  [Fact]
  public void DrainAndVerify_HonorsCancellationToken()
  {
    byte[] scanline = [0, 1, 2, 3, 4];
    using MemoryStream raw = new(scanline);
    using PngCodec.PngPixelReadStream pixelStream = new(raw, 1, 1);
    using CancellationTokenSource cts = new();
    cts.Cancel();

    Assert.Throws<OperationCanceledException>(() => pixelStream.DrainAndVerify(cts.Token));
  }

  /// <summary>Verifies <c>PngIdatReadStream</c> propagates its <see cref="CancellationToken"/> mid-chunk while skipping a multi-buffer ancillary chunk.</summary>
  [Fact]
  public void PngIdatReadStream_CancelsMidAncillaryChunk()
  {
    // 16 KiB + 1 byte forces multiple 8 KiB iterations inside SkipAndVerifyChunkData.
    var payloadLength = (16 * 1024) + 1;
    using MemoryStream chunkStream = new();
    WriteChunk(chunkStream, "tEXt"u8, new byte[payloadLength]);
    var bytes = chunkStream.ToArray();

    using CancellationTokenSource cts = new();
    // Cancel after the first 8 KiB payload read (8-byte header + 8192-byte chunk body).
    using CancellingAfterBytesStream source = new(bytes, 8 + 8192, cts);
    using PngCodec.PngIdatReadStream idat = new(source, cts.Token);

    var buf = new byte[16];
    Assert.Throws<OperationCanceledException>(() => idat.Read(buf));
  }

  /// <summary>Verifies a resolved batch file that disappears before its turn reports a Preparing failure, stops before later files, returns <c>5</c>, and shows an error dialog.</summary>
  [Fact]
  public void Run_SecondFileDisappearsMidBatch_ReportsPreparingFailureStopsAndShowsDialog()
  {
    var dir = Path.Combine(_tempDir, "vanish_mid_batch");
    Directory.CreateDirectory(dir);
    var file1 = Path.Combine(dir, "01_first.txt");
    var file2 = Path.Combine(dir, "02_second.txt");
    var file3 = Path.Combine(dir, "03_third.txt");
    File.WriteAllText(file1, "one");
    File.WriteAllText(file2, "two");
    File.WriteAllText(file3, "three");

    List<(string Message, string Title, uint Type)> dialogs = [];
    DeleteOnEndProgressReporter reporter = new(file2);

    var exitCode = XPNG.Run(
      [file1, file2, file3],
      false,
      (m, t, u) => dialogs.Add((m, t, u)),
      () => reporter);

    Assert.Equal(5, exitCode);
    Assert.True(File.Exists(Path.Combine(dir, "01_first.x.png")));
    Assert.False(File.Exists(Path.Combine(dir, "03_third.x.png")));
    Assert.Equal(2, reporter.Stages.Count);
    Assert.Equal(ProgressStage.Encoding, reporter.Stages[0]);
    Assert.Equal(ProgressStage.Preparing, reporter.Stages[1]);
    Assert.Equal([true, false], reporter.Results);
    var (message, title, _) = Assert.Single(dialogs);
    Assert.Equal("XPNG - Error", title);
    Assert.Contains("02_second.txt", message);
  }
}

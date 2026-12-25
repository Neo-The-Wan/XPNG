using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;

namespace XPNG;

internal enum ProgressStage
{
  Preparing,
  Encoding,
  Decoding
}

/// <summary>Snapshot of progress for a single file within a batch; <c>TotalBytes</c> is <c>null</c> while preparing and <c>0</c> for known empty files.</summary>
internal readonly record struct ProgressUpdate(
  int FileIndex,
  int FileCount,
  string FileName,
  ProgressStage Stage,
  ulong ProcessedBytes,
  ulong? TotalBytes);

/// <summary>Reports per-file progress (<c>BeginFile</c>, zero or more <c>Report</c> calls, then an idempotent <c>EndFile(succeeded)</c>).</summary>
internal interface IProgressReporter : IDisposable
{
  void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage);
  void Report(ulong processedBytes, ulong totalBytes);
  void EndFile(bool succeeded = true);
}

/// <summary>Shared fraction calculations and text formatting for the Win32 GUI progress dialog.</summary>
internal static class ProgressFormatting
{
  /// <summary>Returns <c>0.0</c> while <paramref name="totalBytes"/> is unknown (<c>null</c>), <c>1.0</c> for known empty files (<c>0</c>), or clamped ratio otherwise.</summary>
  public static double ComputeFileFraction(ulong processedBytes, ulong? totalBytes)
  {
    return totalBytes switch
    {
      null => 0.0,
      0 => 1.0,
      ulong total when processedBytes >= total => 1.0,
      ulong total => (double)processedBytes / total
    };
  }

  public static double ComputeOverallFraction(int fileIndex, int fileCount, ulong processedBytes, ulong? totalBytes)
  {
    if (fileCount <= 0) return 1.0;
    double clampedIndex = Math.Clamp(fileIndex, 0, fileCount - 1);
    var fileFraction = ComputeFileFraction(processedBytes, totalBytes);
    return Math.Clamp((clampedIndex + fileFraction) / fileCount, 0.0, 1.0);
  }

  public static string FormatBytes(ulong bytes)
  {
    const double kb = 1024.0;
    const double mb = kb * 1024.0;
    const double gb = mb * 1024.0;

    if (bytes >= gb) return string.Create(CultureInfo.InvariantCulture, $"{bytes / gb:0.0} GB");
    if (bytes >= mb) return string.Create(CultureInfo.InvariantCulture, $"{bytes / mb:0.0} MB");
    if (bytes >= kb) return string.Create(CultureInfo.InvariantCulture, $"{bytes / kb:0.0} KB");
    return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
  }

  public static string FormatGuiStatus(ProgressUpdate update)
  {
    var verb = update.Stage switch
    {
      ProgressStage.Encoding => "Encoding",
      ProgressStage.Decoding => "Decoding",
      _ => "Processing"
    };
    return update.FileCount > 1
      ? $"{verb} '{update.FileName}' ({update.FileIndex + 1}/{update.FileCount})..."
      : $"{verb} '{update.FileName}'...";
  }

  private static int ToPercent(double fraction)
  {
    return fraction >= 1.0 ? 100 : Math.Min(99, (int)Math.Round(fraction * 100.0));
  }

  /// <summary>Formats the GUI detail line: file percentage and bytes for single files, or overall percentage plus current file bytes and percentage in batches. Caps fractions below <c>1.0</c> at <c>99%</c>.</summary>
  public static string FormatGuiDetail(ProgressUpdate update)
  {
    var fileFraction = ComputeFileFraction(update.ProcessedBytes, update.TotalBytes);
    var filePercent = ToPercent(fileFraction);
    var bytesSuffix = update.TotalBytes is > 0
      ? $"  -  {FormatBytes(update.ProcessedBytes)} / {FormatBytes(update.TotalBytes.Value)}"
      : string.Empty;

    if (update.FileCount <= 1) return $"{filePercent}%{bytesSuffix}";

    var overallFraction = ComputeOverallFraction(update.FileIndex, update.FileCount, update.ProcessedBytes, update.TotalBytes);
    var overallPercent = ToPercent(overallFraction);
    return bytesSuffix.Length > 0
      ? $"Overall {overallPercent}%{bytesSuffix} ({filePercent}%)"
      : $"Overall {overallPercent}%";
  }
}

/// <summary>
/// Shows a lightweight native Win32 progress dialog (<c>msctls_progress32</c>) immediately on a dedicated UI thread
/// with a Cancel button and close button (<c>WM_CLOSE</c>) that trigger the supplied cancellation callback,
/// enforces a 100 ms minimum display per successful non-last file in batches, and holds the final state on screen for 1 second
/// before closing (closing immediately when cancelled or failed).
/// Stores instance state per window via <c>GWLP_USERDATA</c> and joins the UI thread on <see cref="Dispose"/> before any error dialog appears.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class GuiProgressReporter : IProgressReporter
{
  private const string WindowClassName = "XpngProgressDialogClass";
  private const int MinFileDisplayMs = 100;
  private const int CloseDelayMs = 1000;
  private const int RefreshTimerId = 1;
  private const int CloseTimerId = 2;
  private const uint RefreshIntervalMs = 25;
  private const int ProgressMax = 1000;
  private const int CancelButtonId = 1001;

  private const uint WsOverlapped = 0x00000000;
  private const uint WsSysMenu = 0x00080000;
  private const uint WsCaption = 0x00C00000;
  private const uint WsChild = 0x40000000;
  private const uint WsVisible = 0x10000000;
  private const uint WsClipChildren = 0x02000000;
  private const uint WsTabStop = 0x00010000;
  private const uint WsExDlgModalFrame = 0x00000001;
  private const uint WsExTopMost = 0x00000008;

  private const uint SsNoPrefix = 0x00000080;
  private const uint SsEndEllipsis = 0x00004000;
  private const uint BsPushButton = 0x00000000;
  private const uint PbsSmooth = 0x01;

  private const uint WmDestroy = 0x0002;
  private const uint WmClose = 0x0010;
  private const uint WmSetFont = 0x0030;
  private const uint WmCommand = 0x0111;
  private const uint WmTimer = 0x0113;
  private const uint WmCtlColorStatic = 0x0138;
  private const uint WmAppClose = 0x8001;
  private const uint WmAppRefresh = 0x8002;

  private const uint PbmSetRange32 = 0x0406;
  private const uint PbmSetPos = 0x0402;

  private const int ColorBtnFace = 15;
  private const int ColorWindowText = 8;
  private const int TransparentBkMode = 1;
  private const int SwShow = 5;
  private const int SmCxScreen = 0;
  private const int SmCyScreen = 1;
  private const int DefaultGuiFont = 17;
  private const int IdiApplication = 32512;
  private const int IdcArrow = 32512;
  private const uint IccProgressClass = 0x00000020;

  private const int ClientWidth = 420;
  private const int ClientHeight = 118;
  private const int MarginX = 18;
  private const int MarginY = 16;
  private const int ButtonWidth = 84;
  private const int ButtonHeight = 26;

  private const int GwlUserData = -21;
  private const int ErrorClassAlreadyExists = 1410;
  private const int ErrorInvalidWindowHandle = 1400;

  [UnmanagedFunctionPointer(CallingConvention.StdCall)]
  private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  private struct WndClassExW
  {
    public uint cbSize;
    public uint style;
    public WndProcDelegate lpfnWndProc;
    public int cbClsExtra;
    public int cbWndExtra;
    public IntPtr hInstance;
    public IntPtr hIcon;
    public IntPtr hCursor;
    public IntPtr hbrBackground;
    public string lpszMenuName;
    public string lpszClassName;
    public IntPtr hIconSm;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Point
  {
    public int X;
    public int Y;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Msg
  {
    public IntPtr hwnd;
    public uint message;
    public IntPtr wParam;
    public IntPtr lParam;
    public uint time;
    public Point pt;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Rect
  {
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct InitCommonControlsExStruct
  {
    public uint dwSize;
    public uint dwICC;
  }

  [DllImport("comctl32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool InitCommonControlsEx(ref InitCommonControlsExStruct lpInitCtrls);

  [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr GetModuleHandleW(string lpModuleName);

  [DllImport("user32.dll", EntryPoint = "RegisterClassExW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern ushort RegisterClassExW(ref WndClassExW lpwcx);

  [DllImport("user32.dll", EntryPoint = "CreateWindowExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr CreateWindowExW(
    uint dwExStyle,
    string lpClassName,
    string lpWindowName,
    uint dwStyle,
    int x,
    int y,
    int nWidth,
    int nHeight,
    IntPtr hWndParent,
    IntPtr hMenu,
    IntPtr hInstance,
    IntPtr lpParam);

  [DllImport("user32.dll", EntryPoint = "DefWindowProcW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

  [DllImport("user32.dll", EntryPoint = "DestroyWindow", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool DestroyWindow(IntPtr hWnd);

  [DllImport("user32.dll", EntryPoint = "PostQuitMessage", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern void PostQuitMessage(int nExitCode);

  [DllImport("user32.dll", EntryPoint = "ShowWindow", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

  [DllImport("user32.dll", EntryPoint = "UpdateWindow", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool UpdateWindow(IntPtr hWnd);

  [DllImport("user32.dll", EntryPoint = "GetMessageW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern int GetMessageW(out Msg lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool TranslateMessage(ref Msg lpMsg);

  [DllImport("user32.dll", EntryPoint = "DispatchMessageW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr DispatchMessageW(ref Msg lpMsg);

  [DllImport("user32.dll", EntryPoint = "PostMessageW", ExactSpelling = true, SetLastError = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

  [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr SendMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

  [DllImport("user32.dll", EntryPoint = "SetWindowTextW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool SetWindowTextW(IntPtr hWnd, string lpString);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern nuint SetTimer(IntPtr hWnd, nuint nIDEvent, uint uElapse, IntPtr lpTimerFunc);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool KillTimer(IntPtr hWnd, nuint uIDEvent);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool AdjustWindowRectEx(ref Rect lpRect, uint dwStyle, [MarshalAs(UnmanagedType.Bool)] bool bMenu, uint dwExStyle);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern int GetSystemMetrics(int nIndex);

  [DllImport("user32.dll", EntryPoint = "LoadIconW", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr LoadIconW(IntPtr hInstance, IntPtr lpIconName);

  [DllImport("user32.dll", EntryPoint = "LoadCursorW", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr LoadCursorW(IntPtr hInstance, IntPtr lpCursorName);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr GetSysColorBrush(int nIndex);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern uint GetSysColor(int nIndex);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool EnableWindow(IntPtr hWnd, [MarshalAs(UnmanagedType.Bool)] bool bEnable);

  [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr SetWindowLongPtrW(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

  [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr GetWindowLongPtrW(IntPtr hWnd, int nIndex);

  [DllImport("user32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern uint GetDpiForSystem();

  [DllImport("gdi32.dll", EntryPoint = "CreateFontW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr CreateFontW(
    int cHeight,
    int cWidth,
    int cEscapement,
    int cOrientation,
    int cWeight,
    uint bItalic,
    uint bUnderline,
    uint bStrikeOut,
    uint iCharSet,
    uint iOutPrecision,
    uint iClipPrecision,
    uint iQuality,
    uint iPitchAndFamily,
    string pszFaceName);

  [DllImport("gdi32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern IntPtr GetStockObject(int i);

  [DllImport("gdi32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  [return: MarshalAs(UnmanagedType.Bool)]
  private static extern bool DeleteObject(IntPtr ho);

  [DllImport("gdi32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern int SetBkMode(IntPtr hdc, int mode);

  [DllImport("gdi32.dll", ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern uint SetTextColor(IntPtr hdc, uint color);

  private static readonly WndProcDelegate s_wndProc = WndProc;
  private static readonly object s_classLock = new();
  private static bool s_classRegistered;

  private readonly object _sync = new();
  private readonly Action _onCancel;
  private readonly ManualResetEventSlim _cancelEvent = new(false);
  private readonly Thread _uiThread;

  private ProgressUpdate _currentUpdate;
  private long _fileStartTicks;
  private bool _hasUpdate;
  private bool _fileEnded;
  private bool _failed;
  private bool _cancelled;
  private bool _disposed;
  private bool _closing;

  private GCHandle _selfHandle;
  private IntPtr _hwnd;
  private IntPtr _statusLabel;
  private IntPtr _progressBar;
  private IntPtr _detailLabel;
  private IntPtr _cancelButton;
  private IntPtr _font;
  private bool _ownsFont;

  private string _lastStatus = string.Empty;
  private string _lastDetail = string.Empty;
  private int _lastBarPos = -1;

  public GuiProgressReporter(Action onCancel = null)
  {
    _onCancel = onCancel;
    _uiThread = new Thread(RunMessageLoop)
    {
      IsBackground = true,
      Name = "XPNG.GuiProgress"
    };
    _uiThread.Start();
  }

  internal IntPtr WindowHandle
  {
    get
    {
      lock (_sync)
      {
        return _hwnd;
      }
    }
  }

  public void BeginFile(int fileIndex, int fileCount, string fileName, ProgressStage stage)
  {
    IntPtr hwndToRefresh;
    lock (_sync)
    {
      _currentUpdate = new ProgressUpdate(fileIndex, fileCount, fileName, stage, 0, null);
      _fileStartTicks = Environment.TickCount64;
      _hasUpdate = true;
      _fileEnded = false;
      _failed = false;
      hwndToRefresh = _hwnd;
    }

    if (hwndToRefresh != IntPtr.Zero) PostMessageW(hwndToRefresh, WmAppRefresh, IntPtr.Zero, IntPtr.Zero);
  }

  public void Report(ulong processedBytes, ulong totalBytes)
  {
    lock (_sync)
    {
      _currentUpdate = _currentUpdate with
      {
        ProcessedBytes = processedBytes,
        TotalBytes = totalBytes
      };
      _hasUpdate = true;
    }
  }

  public void EndFile(bool succeeded = true)
  {
    var remainingMs = 0;
    var hwndToRefresh = IntPtr.Zero;
    lock (_sync)
    {
      if (!_hasUpdate || _fileEnded) return;
      _fileEnded = true;

      if (succeeded)
      {
        var total = _currentUpdate.TotalBytes ?? 0;
        _currentUpdate = _currentUpdate with
        {
          ProcessedBytes = total,
          TotalBytes = total
        };
      }
      else
      {
        _failed = true;
      }

      // Only hold successful non-last batch files here; the last file uses Dispose/HandleAppClose's 1 s hold instead.
      if (succeeded && !_cancelled && ((_currentUpdate.FileIndex + 1) < _currentUpdate.FileCount))
      {
        var elapsedMs = Environment.TickCount64 - _fileStartTicks;
        var remaining = MinFileDisplayMs - elapsedMs;
        if (remaining > 0) remainingMs = (int)remaining;
        hwndToRefresh = _hwnd;
      }
    }

    if (hwndToRefresh != IntPtr.Zero) PostMessageW(hwndToRefresh, WmAppRefresh, IntPtr.Zero, IntPtr.Zero);

    if (remainingMs > 0) _cancelEvent.Wait(remainingMs);
  }

  // Idempotent: posts WmAppClose (falling back to synchronous SendMessageW on a live window if posting fails, and RefreshTimer polling IsDisposed) and joins the UI thread before disposing _cancelEvent so cancel callbacks cannot race disposal.
  public void Dispose()
  {
    IntPtr hwndToClose;
    lock (_sync)
    {
      if (_disposed) return;
      _disposed = true;
      hwndToClose = _hwnd;
    }

    // Fall back to synchronous SendMessageW if PostMessageW fails on a live window (e.g., full queue when RefreshTimer is absent).
    if ((hwndToClose != IntPtr.Zero) &&
        !PostMessageW(hwndToClose, WmAppClose, IntPtr.Zero, IntPtr.Zero) &&
        (Marshal.GetLastWin32Error() != ErrorInvalidWindowHandle))
      SendMessageW(hwndToClose, WmAppClose, IntPtr.Zero, IntPtr.Zero);

    _uiThread.Join();
    _cancelEvent.Dispose();
  }

  private void RequestCancel()
  {
    IntPtr cancelButton;
    IntPtr statusLabel;
    lock (_sync)
    {
      if (_cancelled || _closing || _disposed) return;
      _cancelled = true;
      cancelButton = _cancelButton;
      statusLabel = _statusLabel;
    }

    _onCancel?.Invoke();
    if (cancelButton != IntPtr.Zero) EnableWindow(cancelButton, false);
    if (statusLabel != IntPtr.Zero) UpdateLabel(statusLabel, "Cancelling...", ref _lastStatus);
    _cancelEvent.Set();
  }

  private void RunMessageLoop()
  {
    try
    {
      var hInstance = GetModuleHandleW(null);
      EnsureWindowClass(hInstance);

      InitCommonControlsExStruct icc = new()
      {
        dwSize = (uint)Marshal.SizeOf<InitCommonControlsExStruct>(),
        dwICC = IccProgressClass
      };
      InitCommonControlsEx(ref icc);

      // Required when app.manifest enables system dpiAware=true; falls back to 96 DPI (1:1) if GetDpiForSystem returns 0.
      var dpi = GetDpiForSystem();
      if (dpi == 0) dpi = 96;

      int Scale(int value)
      {
        return (int)Math.Round(value * (dpi / 96.0));
      }

      var clientWidth = Scale(ClientWidth);
      var clientHeight = Scale(ClientHeight);
      var marginX = Scale(MarginX);
      var marginY = Scale(MarginY);
      var buttonWidth = Scale(ButtonWidth);
      var buttonHeight = Scale(ButtonHeight);

      const uint windowStyle = WsOverlapped | WsCaption | WsSysMenu | WsClipChildren;
      const uint windowExStyle = WsExDlgModalFrame | WsExTopMost;
      Rect rect = new() { Left = 0, Top = 0, Right = clientWidth, Bottom = clientHeight };
      AdjustWindowRectEx(ref rect, windowStyle, false, windowExStyle);
      var windowWidth = rect.Right - rect.Left;
      var windowHeight = rect.Bottom - rect.Top;
      var x = Math.Max(0, (GetSystemMetrics(SmCxScreen) - windowWidth) / 2);
      var y = Math.Max(0, (GetSystemMetrics(SmCyScreen) - windowHeight) / 2);

      var hwnd = CreateWindowExW(
        windowExStyle,
        WindowClassName,
        "XPNG",
        windowStyle,
        x,
        y,
        windowWidth,
        windowHeight,
        IntPtr.Zero,
        IntPtr.Zero,
        hInstance,
        IntPtr.Zero);
      if (hwnd == IntPtr.Zero) return;

      _selfHandle = GCHandle.Alloc(this);
      SetWindowLongPtrW(hwnd, GwlUserData, GCHandle.ToIntPtr(_selfHandle));

      var font = CreateFontW(-Scale(12), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, "Segoe UI");
      var ownsFont = font != IntPtr.Zero;
      if (!ownsFont) font = GetStockObject(DefaultGuiFont);

      var controlWidth = clientWidth - (marginX * 2);

      IntPtr CreateChild(string className, string text, uint style, int xPos, int yPos, int width, int height, IntPtr menu = default)
      {
        return CreateWindowExW(
          0, className, text, WsChild | WsVisible | style,
          xPos, yPos, width, height, hwnd, menu, hInstance, IntPtr.Zero);
      }

      var statusLabel = CreateChild("STATIC", "Processing...", SsNoPrefix | SsEndEllipsis, marginX, marginY, controlWidth, Scale(20));
      var progressBar = CreateChild("msctls_progress32", string.Empty, PbsSmooth, marginX, marginY + Scale(28), controlWidth, Scale(22));
      var detailWidth = controlWidth - buttonWidth - Scale(10);
      var detailLabel = CreateChild("STATIC", "0%", SsNoPrefix, marginX, marginY + Scale(65), detailWidth, Scale(18));
      var cancelButton = CreateChild(
        "BUTTON",
        "Cancel",
        WsTabStop | BsPushButton,
        (marginX + controlWidth) - buttonWidth,
        marginY + Scale(61),
        buttonWidth,
        buttonHeight,
        new IntPtr(CancelButtonId));

      SendMessageW(statusLabel, WmSetFont, font, new IntPtr(1));
      SendMessageW(detailLabel, WmSetFont, font, new IntPtr(1));
      SendMessageW(cancelButton, WmSetFont, font, new IntPtr(1));
      SendMessageW(progressBar, PbmSetRange32, IntPtr.Zero, new IntPtr(ProgressMax));

      bool disposed;
      bool cancelled;
      bool failed;
      lock (_sync)
      {
        _hwnd = hwnd;
        _statusLabel = statusLabel;
        _progressBar = progressBar;
        _detailLabel = detailLabel;
        _cancelButton = cancelButton;
        _font = font;
        _ownsFont = ownsFont;
        disposed = _disposed;
        cancelled = _cancelled;
        failed = _failed;
        if (disposed && (!_hasUpdate || cancelled || failed))
        {
          DestroyWindow(hwnd);
          return;
        }
      }

      ApplyLatestProgress();
      ShowWindow(hwnd, SwShow);
      UpdateWindow(hwnd);
      if (disposed)
        StartCloseTimer(hwnd);
      // If creating RefreshTimer fails after Dispose() raced in, close directly rather than relying on the missing timer poll.
      else if ((SetTimer(hwnd, RefreshTimerId, RefreshIntervalMs, IntPtr.Zero) == 0) && IsDisposed)
        StartCloseTimer(hwnd);

      while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
      {
        TranslateMessage(ref msg);
        DispatchMessageW(ref msg);
      }
    }
    finally
    {
      CleanupResources();
    }
  }

  private void ApplyLatestProgress()
  {
    ProgressUpdate update;
    bool hasUpdate;
    bool cancelled;
    lock (_sync)
    {
      update = _currentUpdate;
      hasUpdate = _hasUpdate;
      cancelled = _cancelled;
    }

    if (!hasUpdate || (_hwnd == IntPtr.Zero)) return;

    var statusText = cancelled ? "Cancelling..." : ProgressFormatting.FormatGuiStatus(update);
    UpdateLabel(_statusLabel, statusText, ref _lastStatus);

    var overallFraction = ProgressFormatting.ComputeOverallFraction(
      update.FileIndex,
      update.FileCount,
      update.ProcessedBytes,
      update.TotalBytes);
    var pos = overallFraction >= 1.0
      ? ProgressMax
      : Math.Clamp((int)Math.Round(overallFraction * ProgressMax), 0, ProgressMax - 1);
    if (pos != _lastBarPos) SetProgressBarPos(pos);

    UpdateLabel(_detailLabel, ProgressFormatting.FormatGuiDetail(update), ref _lastDetail);
  }

  private void SetProgressBarPos(int pos)
  {
    if ((pos <= _lastBarPos) || (pos <= 0))
    {
      SendMessageW(_progressBar, PbmSetPos, new IntPtr(pos), IntPtr.Zero);
      _lastBarPos = pos;
      return;
    }

    // ComCtl32 v6 animates forward PBM_SETPOS changes lazily; stepping down from pos + 1 (briefly extending range to ProgressMax + 1 at 100%) snaps the bar immediately to match the label.
    if (pos >= ProgressMax)
    {
      SendMessageW(_progressBar, PbmSetRange32, IntPtr.Zero, new IntPtr(ProgressMax + 1));
      SendMessageW(_progressBar, PbmSetPos, new IntPtr(ProgressMax + 1), IntPtr.Zero);
      SendMessageW(_progressBar, PbmSetPos, new IntPtr(ProgressMax), IntPtr.Zero);
      SendMessageW(_progressBar, PbmSetRange32, IntPtr.Zero, new IntPtr(ProgressMax));
    }
    else
    {
      SendMessageW(_progressBar, PbmSetPos, new IntPtr(pos + 1), IntPtr.Zero);
      SendMessageW(_progressBar, PbmSetPos, new IntPtr(pos), IntPtr.Zero);
    }

    _lastBarPos = pos;
  }

  private static void UpdateLabel(IntPtr handle, string text, ref string cached)
  {
    if (string.Equals(text, cached, StringComparison.Ordinal)) return;

    SetWindowTextW(handle, text);
    cached = text;
  }

  private void CleanupResources()
  {
    IntPtr hwnd;
    lock (_sync)
    {
      hwnd = _hwnd;
      _hwnd = IntPtr.Zero;
      _statusLabel = IntPtr.Zero;
      _progressBar = IntPtr.Zero;
      _detailLabel = IntPtr.Zero;
      _cancelButton = IntPtr.Zero;
      if (_ownsFont && (_font != IntPtr.Zero)) DeleteObject(_font);
      _font = IntPtr.Zero;
      _ownsFont = false;
    }

    if (hwnd != IntPtr.Zero) SetWindowLongPtrW(hwnd, GwlUserData, IntPtr.Zero);

    if (_selfHandle.IsAllocated) _selfHandle.Free();
  }

  private static void EnsureWindowClass(IntPtr hInstance)
  {
    lock (s_classLock)
    {
      if (s_classRegistered) return;

      var appIcon = LoadIconW(hInstance, new IntPtr(IdiApplication));
      if (appIcon == IntPtr.Zero) appIcon = LoadIconW(IntPtr.Zero, new IntPtr(IdiApplication));

      WndClassExW wc = new()
      {
        cbSize = (uint)Marshal.SizeOf<WndClassExW>(),
        lpfnWndProc = s_wndProc,
        hInstance = hInstance,
        hIcon = appIcon,
        hIconSm = appIcon,
        hCursor = LoadCursorW(IntPtr.Zero, new IntPtr(IdcArrow)),
        hbrBackground = new IntPtr(ColorBtnFace + 1),
        lpszClassName = WindowClassName
      };

      var atom = RegisterClassExW(ref wc);
      if ((atom != 0) || (Marshal.GetLastWin32Error() == ErrorClassAlreadyExists)) s_classRegistered = true;
    }
  }

  private void StartCloseTimer(IntPtr hWnd)
  {
    IntPtr cancelButton;
    lock (_sync)
    {
      if (_closing) return;
      _closing = true;
      cancelButton = _cancelButton;
    }

    if (cancelButton != IntPtr.Zero) EnableWindow(cancelButton, false);
    KillTimer(hWnd, RefreshTimerId);
    if (SetTimer(hWnd, CloseTimerId, CloseDelayMs, IntPtr.Zero) == 0) DestroyWindow(hWnd);
  }

  private void HandleUserClose(IntPtr hWnd)
  {
    bool closing;
    lock (_sync)
    {
      closing = _closing;
    }

    if (closing)
    {
      DestroyWindow(hWnd);
      return;
    }

    RequestCancel();
  }

  // Skips the 1 s close hold when no file ever started, when the user cancelled, or when processing failed.
  private void HandleAppClose(IntPtr hWnd)
  {
    bool hasUpdate;
    bool cancelled;
    bool failed;
    lock (_sync)
    {
      hasUpdate = _hasUpdate;
      cancelled = _cancelled;
      failed = _failed;
    }

    if (!hasUpdate || cancelled || failed)
    {
      DestroyWindow(hWnd);
      return;
    }

    ApplyLatestProgress();
    UpdateWindow(hWnd);
    StartCloseTimer(hWnd);
  }

  private bool IsDisposed
  {
    get
    {
      lock (_sync)
      {
        return _disposed;
      }
    }
  }

  private static GuiProgressReporter TryGetInstance(IntPtr hWnd)
  {
    var userData = GetWindowLongPtrW(hWnd, GwlUserData);
    return userData != IntPtr.Zero ? GCHandle.FromIntPtr(userData).Target as GuiProgressReporter : null;
  }

  private static IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
  {
    switch (msg)
    {
      case WmTimer:
        if (wParam == new IntPtr(CloseTimerId))
        {
          KillTimer(hWnd, CloseTimerId);
          DestroyWindow(hWnd);
        }
        else if ((wParam == new IntPtr(RefreshTimerId)) && TryGetInstance(hWnd) is { } timerInstance)
        {
          // Fallback close path if PostMessageW(WmAppClose) failed (e.g. full message queue).
          if (timerInstance.IsDisposed) timerInstance.HandleAppClose(hWnd);
          else timerInstance.ApplyLatestProgress();
        }

        return IntPtr.Zero;

      case WmAppRefresh:
        if (TryGetInstance(hWnd) is { } refreshInstance)
        {
          refreshInstance.ApplyLatestProgress();
          UpdateWindow(hWnd);
        }

        return IntPtr.Zero;

      case WmCtlColorStatic:
        SetBkMode(wParam, TransparentBkMode);
        SetTextColor(wParam, GetSysColor(ColorWindowText));
        return GetSysColorBrush(ColorBtnFace);

      case WmCommand:
        if ((wParam.ToInt64() & 0xFFFF) == CancelButtonId) TryGetInstance(hWnd)?.RequestCancel();
        return IntPtr.Zero;

      case WmClose:
        TryGetInstance(hWnd)?.HandleUserClose(hWnd);
        return IntPtr.Zero;

      case WmAppClose:
        if (TryGetInstance(hWnd) is { } appInstance)
          appInstance.HandleAppClose(hWnd);
        else
          DestroyWindow(hWnd);
        return IntPtr.Zero;

      case WmDestroy:
        KillTimer(hWnd, RefreshTimerId);
        KillTimer(hWnd, CloseTimerId);
        SetWindowLongPtrW(hWnd, GwlUserData, IntPtr.Zero);
        PostQuitMessage(0);
        return IntPtr.Zero;

      default:
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
  }
}
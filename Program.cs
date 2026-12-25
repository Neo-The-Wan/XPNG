using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Threading;

namespace XPNG;

/// <summary>
/// Packs any file into an RGBA PNG (*.x.png) using chunked AES-256-GCM authenticated encryption and decodes it.
/// Without a static key (<c>-k</c>/<c>--key</c>), a random per-file key is embedded in the preamble (obfuscation, not confidentiality).
/// With <c>-k</c>/<c>--key</c>, a key derived with PBKDF2-HMAC-SHA256 and a random per-file salt is used and never stored in the PNG.
/// </summary>
internal class XPNG
{
  internal enum ProcessingMode
  {
    Both,
    EncodeOnly,
    DecodeOnly
  }

  private const uint MbIconError = 0x00000010;
  private const uint MbIconInformation = 0x00000040;
  private const uint MbSystemModal = 0x00001000;
  private const uint MbSetForeground = 0x00010000;
  private const uint MbTopMost = 0x00040000;

  [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode, ExactSpelling = true)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

  [SupportedOSPlatform("windows")]
  private static void ShowNativeMessageBox(string message, string title, uint type)
  {
    // Include MB_SYSTEMMODAL when topmost is requested: after GuiProgressReporter closes, Windows can drop WS_EX_TOPMOST from MB_TOPMOST-only dialogs.
    var nativeType = (type & MbTopMost) != 0 ? type | MbSystemModal : type;
    _ = MessageBoxW(IntPtr.Zero, message, title, nativeType);
  }

  /// <summary>
  /// Parses <c>-b</c>/<c>--batch</c>, <c>-d</c>/<c>--decode</c>, <c>-e</c>/<c>--encode</c>, <c>-f</c>/<c>--force</c>,
  /// <c>-h</c>/<c>--help</c>, <c>-k</c>/<c>--key &lt;Key&gt;</c>, <c>-r</c>/<c>--register</c>, <c>-u</c>/<c>--unregister</c>, <c>-x</c>/<c>--xxx</c>,
  /// bundled short flags (such as <c>-bf</c> or <c>-brk &lt;Key&gt;</c>), and the <c>--</c> end-of-options separator while preserving input order.
  /// Passing both <c>-d</c> and <c>-e</c> sets <paramref name="mode"/> to <see cref="ProcessingMode.Both"/> with <paramref name="modeSpecified"/> <c>true</c>
  /// so <see cref="Main"/> rejects the conflicting combination with exit code <c>3</c> (even alongside <c>-h</c>).
  /// Preserves positional inputs when <paramref name="showHelp"/> is <c>true</c> so <see cref="Main"/> can reject invalid <c>-r</c>/<c>-u</c> combinations with paths before clearing them for usage output.
  /// Records the first unrecognized option starting with <c>-</c> (before <c>--</c>) in <paramref name="unknownOption"/>
  /// and validates <c>-k</c>/<c>--key</c> values (non-empty, strict UTF-8 without unpaired surrogates, not combined with <c>-x</c>) in <paramref name="keyError"/>,
  /// while continuing to scan for <c>-b</c>/<c>--batch</c> so batch callers never receive an error dialog.
  /// </summary>
  internal static string[] ParseArguments(
    string[] args,
    out bool batch,
    out bool showHelp,
    out ProcessingMode mode,
    out bool modeSpecified,
    out bool force,
    out bool register,
    out bool unregister,
    out string key,
    out bool useRegisteredKey,
    out string keyError,
    out string unknownOption)
  {
    batch = false;
    showHelp = false;
    var decode = false;
    var encode = false;
    force = false;
    register = false;
    unregister = false;
    string parsedKey = null;
    useRegisteredKey = false;
    string parsedKeyError = null;
    unknownOption = null;
    var optionsEnded = false;
    List<string> inputs = new(args.Length);

    void ConsumeKeyValue(ref int index)
    {
      if ((index + 1) >= args.Length)
      {
        parsedKeyError ??= "Missing value for -k/--key.";
        return;
      }

      var value = args[++index];
      if (value.Length == 0)
      {
        parsedKeyError ??= "Key cannot be empty.";
      }
      else
      {
        try
        {
          _ = XpngCrypto.StrictUtf8.GetByteCount(value);
          parsedKey = value;
        }
        catch (EncoderFallbackException)
        {
          parsedKeyError ??= "Key contains invalid Unicode surrogate characters.";
        }
      }
    }

    for (var i = 0; i < args.Length; i++)
    {
      var arg = args[i];
      if (optionsEnded || (arg.Length <= 1) || (arg[0] != '-'))
      {
        inputs.Add(arg);
        continue;
      }

      switch (arg)
      {
        case "--":
          optionsEnded = true;
          break;
        case "--batch":
          batch = true;
          break;
        case "--decode":
          decode = true;
          break;
        case "--encode":
          encode = true;
          break;
        case "--force":
          force = true;
          break;
        case "--help":
          showHelp = true;
          break;
        case "--key":
          ConsumeKeyValue(ref i);
          break;
        case "--register":
          register = true;
          break;
        case "--unregister":
          unregister = true;
          break;
        case "--xxx":
          useRegisteredKey = true;
          break;
        default:
          if ((arg[1] != '-') && IsValidShortFlagBundle(arg.AsSpan(1)))
            foreach (var flag in arg.AsSpan(1))
              switch (flag)
              {
                case 'b': batch = true; break;
                case 'd': decode = true; break;
                case 'e': encode = true; break;
                case 'f': force = true; break;
                case 'h': showHelp = true; break;
                case 'k': ConsumeKeyValue(ref i); break;
                case 'r': register = true; break;
                case 'u': unregister = true; break;
                case 'x': useRegisteredKey = true; break;
              }
          else
            unknownOption ??= arg;
          break;
      }
    }

    if (useRegisteredKey && (parsedKey != null))
      parsedKeyError ??= "Cannot combine -k/--key with -x/--xxx.";

    key = parsedKey;
    keyError = parsedKeyError;
    modeSpecified = encode || decode;
    mode = encode == decode
      ? ProcessingMode.Both
      : encode
        ? ProcessingMode.EncodeOnly
        : ProcessingMode.DecodeOnly;
    return (unknownOption == null) && (keyError == null) ? inputs.ToArray() : [];
  }

  // Rejects bundles with unknown flags or with 'k' before the final position so callers can validate side-effect-free before applying flags.
  private static bool IsValidShortFlagBundle(ReadOnlySpan<char> flags)
  {
    for (var i = 0; i < flags.Length; i++)
    {
      var isValid = flags[i] is 'b' or 'd' or 'e' or 'f' or 'h' or 'r' or 'u' or 'x' ||
                    ((flags[i] == 'k') && (i == (flags.Length - 1)));
      if (!isValid) return false;
    }

    return true;
  }

  private static int ReportError(string message, int exitCode, bool batch, TextWriter errLog, Action<string, string, uint> showDialog)
  {
    errLog.WriteLine($"Error: {message}");
    if (!batch) showDialog?.Invoke(message, "XPNG - Error", MbIconError | MbSetForeground | MbTopMost);
    return exitCode;
  }

  /// <summary>
  /// Entry point encoding matching input files to <c>.x.png</c> or decoding <c>.x.png</c> files to their original names.
  /// Stops on the first processing error.
  /// </summary>
  /// <param name="args">Optional <c>-b</c>/<c>--batch</c>, <c>-d</c>/<c>--decode</c>, <c>-e</c>/<c>--encode</c>, <c>-f</c>/<c>--force</c>, <c>-h</c>/<c>--help</c>, <c>-k</c>/<c>--key &lt;Key&gt;</c>, <c>-r</c>/<c>--register</c>, <c>-u</c>/<c>--unregister</c>, and <c>-x</c>/<c>--xxx</c> flags followed by one or more file paths, directory paths, or wildcard patterns.</param>
  /// <returns>
  /// <c>0</c> on full success (or when only existing directories with no matching direct files were given), <c>1</c> when help/usage is shown (no arguments or <c>-h</c>/<c>--help</c>),
  /// <c>2</c> when cancelled via the GUI progress dialog, <c>3</c> when an option is unknown or invalid/conflicting, a registered key (<c>-x</c>/<c>--xxx</c>) is missing or invalid, an explicit path conflicts with <c>-d</c>/<c>-e</c>, or a path is missing/matches no files,
  /// <c>4</c> when input resolution fails unexpectedly, or <c>5</c> when a file fails during processing, context-menu registration fails, or registered key lookup fails with a registry error.
  /// </returns>
  [STAThread]
  public static int Main(string[] args)
  {
    var inputs = ParseArguments(args, out var batch, out var showHelp, out var mode, out var modeSpecified, out var force, out var register, out var unregister, out var key, out var useRegisteredKey, out var keyError, out var unknownOption);
    Action<string, string, uint> showDialog = OperatingSystem.IsWindows() ? ShowNativeMessageBox : null;
    var errLog = batch ? Console.Error : TextWriter.Null;

    if (unknownOption != null) return ReportError($"Unknown option '{unknownOption}'.", 3, batch, errLog, showDialog);
    if (keyError != null) return ReportError(keyError, 3, batch, errLog, showDialog);
    if (register || unregister)
    {
      var regError = ValidateRegistrationArguments(register, unregister, inputs, modeSpecified, force, key, useRegisteredKey);
      if (regError != null) return ReportError(regError, 3, batch, errLog, showDialog);
    }

    if (modeSpecified && (mode == ProcessingMode.Both)) return ReportError("Cannot use -d/--decode and -e/--encode together.", 3, batch, errLog, showDialog);

    if (showHelp)
    {
      inputs = [];
    }
    else
    {
      if (register || unregister) return RunRegistration(register, unregister, inputs, modeSpecified, force, batch, showDialog, key: key, useRegisteredKey: useRegisteredKey);
      if ((inputs.Length == 0) && (modeSpecified || force || (key != null) || useRegisteredKey)) return ReportError("Missing file or directory path.", 3, batch, errLog, showDialog);

      if (useRegisteredKey)
      {
        if (!OperatingSystem.IsWindows())
          return ReportError("Registered key lookup is only supported on Windows.", 5, batch, errLog, showDialog);

        try
        {
          using var classesKey = Registry.CurrentUser.OpenSubKey(ShellRegistration.ClassesKeyPath, false);
          if (!ShellRegistration.TryReadRegisteredKey(classesKey, out key, out var readError))
            return ReportError(readError, 3, batch, errLog, showDialog);
        }
        catch (Exception exception)
        {
          return ReportError(exception.Message, 5, batch, errLog, showDialog);
        }
      }
    }

    using CancellationTokenSource cts = new();
    Action cancel = cts.Cancel;
    return Run(
      inputs,
      batch,
      showDialog,
      () => !batch && OperatingSystem.IsWindows() ? new GuiProgressReporter(cancel) : null,
      cancellationToken: cts.Token,
      mode: mode,
      force: force,
      key: key);
  }

  private static string ValidateRegistrationArguments(
    bool register,
    bool unregister,
    string[] inputs,
    bool modeSpecified,
    bool force,
    string key,
    bool useRegisteredKey)
  {
    if (register && unregister) return "Cannot use -r/--register and -u/--unregister together.";
    if ((inputs.Length > 0) || modeSpecified || force || useRegisteredKey || (unregister && (key != null)))
    {
      var flag = register ? "-r/--register" : "-u/--unregister";
      return $"Cannot combine {flag} with file paths or processing options.";
    }

    return null;
  }

  /// <summary>
  /// Registers or unregisters the current-user Explorer context menu. Rejects <c>-r</c>+<c>-u</c>, <c>-x</c>/<c>--xxx</c>,
  /// invalid keys (<see cref="ArgumentException"/> for empty or unpaired-surrogate values),
  /// and any combination with inputs, <c>-d</c>/<c>-e</c> (<paramref name="modeSpecified"/>), <c>-f</c>, or <c>-u</c>+<c>-k</c> (exit code <c>3</c>).
  /// Returns <c>5</c> on non-Windows platforms or registry failures, and disposes the registry key only when opened by this method.
  /// </summary>
  internal static int RunRegistration(
    bool register,
    bool unregister,
    string[] inputs,
    bool modeSpecified,
    bool force,
    bool batch,
    Action<string, string, uint> showDialog,
    TextWriter outputLog = null,
    TextWriter errorLog = null,
    RegistryKey classesKey = null,
    string executablePath = null,
    string key = null,
    bool useRegisteredKey = false)
  {
    var outLog = batch ? outputLog ?? Console.Out : TextWriter.Null;
    var errLog = batch ? errorLog ?? Console.Error : TextWriter.Null;

    var validationError = ValidateRegistrationArguments(register, unregister, inputs, modeSpecified, force, key, useRegisteredKey);
    if (validationError != null) return ReportError(validationError, 3, batch, errLog, showDialog);

    if (!OperatingSystem.IsWindows()) return ReportError("Explorer context menu registration is only supported on Windows.", 5, batch, errLog, showDialog);

    try
    {
      using var ownedKey = classesKey != null
        ? null
        : register
          ? Registry.CurrentUser.CreateSubKey(ShellRegistration.ClassesKeyPath, true)
          : Registry.CurrentUser.OpenSubKey(ShellRegistration.ClassesKeyPath, true);
      var targetClassesKey = classesKey ?? ownedKey;

      if (register)
        ShellRegistration.Register(targetClassesKey, executablePath ?? Environment.ProcessPath, key);
      else if (targetClassesKey != null) ShellRegistration.Unregister(targetClassesKey);

      var successMessage = register
        ? "Explorer context menu registered."
        : "Explorer context menu unregistered.";
      outLog.WriteLine(successMessage);
      if (!batch) showDialog?.Invoke(successMessage, "XPNG", MbIconInformation | MbSetForeground | MbTopMost);
      return 0;
    }
    catch (ArgumentException exception)
    {
      return ReportError(exception.Message, 3, batch, errLog, showDialog);
    }
    catch (Exception exception)
    {
      return ReportError(exception.Message, 5, batch, errLog, showDialog);
    }
  }

  /// <summary>
  /// Resolves all input arguments and processes each file in order, stopping on the first processing error.
  /// In GUI mode (<c>!batch</c>), suppresses console output and shows topmost native dialogs for usage, info, and errors.
  /// In batch mode (<c>batch</c>), suppresses GUI progress/dialogs and writes logs to <paramref name="outputLog"/>/<paramref name="errorLog"/>
  /// (defaulting to <see cref="Console.Out"/> and <see cref="Console.Error"/>).
  /// Also reports and advances progress if a resolved file disappears before its turn.
  /// </summary>
  internal static int Run(
    string[] args,
    bool batch,
    Action<string, string, uint> showDialog,
    Func<IProgressReporter> progressReporterFactory = null,
    TextWriter outputLog = null,
    TextWriter errorLog = null,
    CancellationToken cancellationToken = default,
    ProcessingMode mode = ProcessingMode.Both,
    bool force = false,
    string key = null)
  {
    var outLog = batch ? outputLog ?? Console.Out : TextWriter.Null;
    var errLog = batch ? errorLog ?? Console.Error : TextWriter.Null;

    outLog.WriteLine("\nXPNG v0.0.0 - FILE <==> PNG\n");

    if (args.Length == 0)
    {
      const string usage =
        "Usage:\r\n" +
        "  XPNG [-b|--batch] [-d|--decode|-e|--encode] [-f|--force] [-k|--key <Key>|-x|--xxx] [--] <FileOrDirectoryPath> [...]\r\n" +
        "  XPNG [-b|--batch] (-r|--register [-k|--key <Key>] | -u|--unregister)\r\n" +
        "  XPNG [-b|--batch] [-h|--help]\r\n" +
        "  <Name>.<Ext> ==> <Name>.x.png\r\n" +
        "  <Name>.x.png ==> <Name>.<Ext>\r\n" +
        "  -b, --batch       Batch mode (no GUI; redirect stdout/stderr to capture logs)\r\n" +
        "  -d, --decode      Decode only (skip non-.x.png on directory/wildcard scans; error if passed explicitly)\r\n" +
        "  -e, --encode      Encode only (skip .x.png on directory/wildcard scans; error if passed explicitly)\r\n" +
        "  -f, --force       Overwrite existing target files (including ReadOnly)\r\n" +
        "  -h, --help        Show this help message\r\n" +
        "  -k, --key <Key>   Encrypt/decrypt with a static key (AES-256-GCM + PBKDF2-SHA256); with -r, stored as Base64\r\n" +
        "  -r, --register    Register Explorer context menu for files and directories (current user)\r\n" +
        "  -u, --unregister  Unregister Explorer context menu for files and directories (current user)\r\n" +
        "  -x, --xxx         Use the static key registered in the registry with -r -k";
      outLog.WriteLine(usage);
      if (!batch) showDialog?.Invoke(usage, "XPNG", MbIconInformation | MbSetForeground | MbTopMost);
      return 1;
    }

    string[] fileNames;
    try
    {
      fileNames = InputResolver.ResolveAllInputs(args, mode, out var error);
      if (error != null) return ReportError(error, 3, batch, errLog, showDialog);
    }
    catch (DirectoryNotFoundException exception)
    {
      return ReportError(exception.Message, 3, batch, errLog, showDialog);
    }
    catch (Exception exception)
    {
      return ReportError(exception.Message, 4, batch, errLog, showDialog);
    }

    if (fileNames.Length == 0)
    {
      const string noFilesMessage = "No files found to process.";
      outLog.WriteLine(noFilesMessage);
      if (!batch) showDialog?.Invoke(noFilesMessage, "XPNG", MbIconInformation | MbSetForeground | MbTopMost);
      return 0;
    }

    if (cancellationToken.IsCancellationRequested)
    {
      outLog.WriteLine("Operation cancelled.");
      return 2;
    }

    string firstError = null;
    var cancelled = false;
    using (var progressReporter = progressReporterFactory?.Invoke())
    {
      for (var i = 0; i < fileNames.Length; i++)
      {
        if (cancellationToken.IsCancellationRequested)
        {
          cancelled = true;
          break;
        }

        var filePath = fileNames[i];
        if (!File.Exists(filePath))
        {
          var displayName = Path.GetFileName(filePath);
          var shownName = string.IsNullOrEmpty(displayName) ? filePath : displayName;
          errLog.WriteLine($"Error: Invalid file '{filePath}'.");
          firstError = $"{shownName}: Invalid file.";
          progressReporter?.BeginFile(i, fileNames.Length, shownName, ProgressStage.Preparing);
          progressReporter?.EndFile(false);
          break;
        }

        try
        {
          if (!XpngProcessor.ProcessFile(
                filePath,
                out var errorMessage,
                progressReporter,
                i,
                fileNames.Length,
                outLog,
                errLog,
                cancellationToken,
                force,
                key))
          {
            firstError = errorMessage;
            break;
          }
        }
        catch (OperationCanceledException)
        {
          cancelled = true;
          break;
        }
      }
    }

    if (cancelled)
    {
      outLog.WriteLine("Operation cancelled.");
      return 2;
    }

    if (firstError != null)
    {
      if (!batch) showDialog?.Invoke(firstError, "XPNG - Error", MbIconError | MbSetForeground | MbTopMost);
      return 5;
    }

    return 0;
  }
}
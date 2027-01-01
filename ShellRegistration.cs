using Microsoft.Win32;
using System;
using System.IO;
using System.Runtime.Versioning;
using System.Text;

namespace XPNG;

/// <summary>
/// Manages per-user Windows Explorer context-menu entries under <c>*\shell\XPNG</c> and
/// <c>Directory\shell\XPNG</c>, with snapshot-based rollback on partial registration failure.
/// </summary>
internal static class ShellRegistration
{
  internal const string ClassesKeyPath = @"Software\Classes";
  internal const string FileShellKeyPath = @"*\shell\XPNG";
  internal const string DirectoryShellKeyPath = @"Directory\shell\XPNG";
  internal const string KeyValueName = "Key";
  private const string MenuLabel = "XPNG";

  /// <summary>
  /// Writes file and directory context-menu verbs, rolling back prior state (including value kinds
  /// and unexpanded strings) on failure. When <paramref name="key"/> is non-null, stores it as
  /// Base64 UTF-8 (not encrypted) and registers the command with <c>-x</c>.
  /// </summary>
  /// <exception cref="ArgumentNullException"><paramref name="classesKey"/> is <c>null</c>.</exception>
  /// <exception cref="InvalidOperationException"><paramref name="executablePath"/> is null, empty, or whitespace.</exception>
  /// <exception cref="ArgumentException"><paramref name="key"/> is empty or contains invalid UTF-16 surrogates.</exception>
  [SupportedOSPlatform("windows")]
  public static void Register(RegistryKey classesKey, string executablePath, string key = null)
  {
    ArgumentNullException.ThrowIfNull(classesKey);
    if (string.IsNullOrWhiteSpace(executablePath)) throw new InvalidOperationException("Could not determine the executable path.");

    var fullExePath = Path.GetFullPath(executablePath);
    var iconValue = $"\"{fullExePath}\",0";
    var hasKey = key != null;
    var keyBase64 = hasKey ? Convert.ToBase64String(XpngCrypto.GetStrictUtf8KeyBytes(key, nameof(key))) : null;
    var commandValue = hasKey
      ? $"\"{fullExePath}\" -x -- \"%1\""
      : $"\"{fullExePath}\" -- \"%1\"";

    var hadFileKey = TryCaptureVerb(classesKey, FileShellKeyPath, out var previousFileVerb);
    var hadDirKey = TryCaptureVerb(classesKey, DirectoryShellKeyPath, out var previousDirVerb);
    var dirTouched = false;
    try
    {
      RegisterVerb(classesKey, FileShellKeyPath, iconValue, commandValue, keyBase64);
      dirTouched = true;
      RegisterVerb(classesKey, DirectoryShellKeyPath, iconValue, commandValue, keyBase64);
    }
    catch
    {
      if (dirTouched) RollbackVerb(classesKey, DirectoryShellKeyPath, hadDirKey, previousDirVerb);
      RollbackVerb(classesKey, FileShellKeyPath, hadFileKey, previousFileVerb);
      throw;
    }
  }

  /// <summary>
  /// Reads the Base64-encoded static key from <c>*\shell\XPNG</c>, falling back to
  /// <c>Directory\shell\XPNG</c> only when the primary value is absent (not when empty or non-string).
  /// </summary>
  [SupportedOSPlatform("windows")]
  public static bool TryReadRegisteredKey(RegistryKey classesKey, out string key, out string error)
  {
    key = null;
    if (classesKey == null)
    {
      error = "No registered key found. Re-run XPNG -r -k <Key>.";
      return false;
    }

    object rawValue = null;
    foreach (var keyPath in (ReadOnlySpan<string>)[FileShellKeyPath, DirectoryShellKeyPath])
    {
      using var verbKey = classesKey.OpenSubKey(keyPath, false);
      rawValue = verbKey?.GetValue(KeyValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
      if (rawValue != null) break;
    }

    if (rawValue is not string base64 || (base64.Length == 0))
    {
      error = "No registered key found. Re-run XPNG -r -k <Key>.";
      return false;
    }

    try
    {
      var bytes = Convert.FromBase64String(base64);
      var decoded = XpngCrypto.StrictUtf8.GetString(bytes);
      if (decoded.Length == 0)
      {
        error = "Registered key is empty. Re-run XPNG -r -k <Key>.";
        return false;
      }

      key = decoded;
      error = null;
      return true;
    }
    catch (Exception exception) when (exception is FormatException or DecoderFallbackException)
    {
      error = "Registered key in registry is invalid Base64.";
      return false;
    }
  }

  [SupportedOSPlatform("windows")]
  private static void RollbackVerb(RegistryKey classesKey, string keyPath, bool existed, VerbSnapshot snapshot)
  {
    try
    {
      if (existed)
        RestoreVerb(classesKey, keyPath, snapshot);
      else
        classesKey.DeleteSubKeyTree(keyPath, false);
    }
    catch
    {
      // Best-effort rollback: never mask the original registration failure.
    }
  }

  private readonly record struct ValueSnapshot(object Value, RegistryValueKind Kind);

  private readonly record struct VerbSnapshot(ValueSnapshot Label, ValueSnapshot Icon, ValueSnapshot Key, bool HadCommandKey, ValueSnapshot Command);

  [SupportedOSPlatform("windows")]
  private static bool TryCaptureVerb(RegistryKey classesKey, string keyPath, out VerbSnapshot snapshot)
  {
    using var verbKey = classesKey.OpenSubKey(keyPath);
    if (verbKey == null)
    {
      snapshot = default;
      return false;
    }

    using var commandKey = verbKey.OpenSubKey("command");
    snapshot = new VerbSnapshot(
      CaptureValue(verbKey, null),
      CaptureValue(verbKey, "Icon"),
      CaptureValue(verbKey, KeyValueName),
      commandKey != null,
      commandKey != null ? CaptureValue(commandKey, null) : default);
    return true;
  }

  [SupportedOSPlatform("windows")]
  private static ValueSnapshot CaptureValue(RegistryKey key, string name)
  {
    var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    return value == null ? default : new ValueSnapshot(value, key.GetValueKind(name));
  }

  [SupportedOSPlatform("windows")]
  private static void RestoreVerb(RegistryKey classesKey, string keyPath, VerbSnapshot snapshot)
  {
    using var verbKey = classesKey.CreateSubKey(keyPath, true);
    if (verbKey == null) return;

    RestoreValue(verbKey, null, snapshot.Label);
    RestoreValue(verbKey, "Icon", snapshot.Icon);
    RestoreValue(verbKey, KeyValueName, snapshot.Key);

    if (!snapshot.HadCommandKey)
    {
      verbKey.DeleteSubKeyTree("command", false);
      return;
    }

    using var commandKey = verbKey.CreateSubKey("command", true);
    if (commandKey != null) RestoreValue(commandKey, null, snapshot.Command);
  }

  [SupportedOSPlatform("windows")]
  private static void RestoreValue(RegistryKey key, string name, ValueSnapshot snapshot)
  {
    if (snapshot.Value == null)
      key.DeleteValue(name, false);
    else
      key.SetValue(name, snapshot.Value, snapshot.Kind);
  }

  [SupportedOSPlatform("windows")]
  public static void Unregister(RegistryKey classesKey)
  {
    ArgumentNullException.ThrowIfNull(classesKey);
    classesKey.DeleteSubKeyTree(FileShellKeyPath, false);
    classesKey.DeleteSubKeyTree(DirectoryShellKeyPath, false);
  }

  [SupportedOSPlatform("windows")]
  private static void RegisterVerb(RegistryKey classesKey, string keyPath, string iconValue, string commandValue, string keyBase64)
  {
    using var verbKey = classesKey.CreateSubKey(keyPath, true)
                        ?? throw new IOException($"Could not create registry key '{keyPath}'.");
    verbKey.SetValue(null, MenuLabel, RegistryValueKind.String);
    verbKey.SetValue("Icon", iconValue, RegistryValueKind.String);
    if (keyBase64 != null)
      verbKey.SetValue(KeyValueName, keyBase64, RegistryValueKind.String);
    else
      verbKey.DeleteValue(KeyValueName, false);

    using var commandKey = verbKey.CreateSubKey("command", true)
                           ?? throw new IOException($"Could not create registry key '{keyPath}\\command'.");
    commandKey.SetValue(null, commandValue, RegistryValueKind.String);
  }
}

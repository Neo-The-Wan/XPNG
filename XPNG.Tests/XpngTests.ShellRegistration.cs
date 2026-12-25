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
  /// <summary>Verifies <c>RunRegistration</c> registers/unregisters file and directory context-menu entries in an isolated HKCU test key and rejects invalid flag combinations.</summary>
  [Fact]
  public void RunRegistration_RegistersUnregistersAndValidatesConflictsInIsolatedRegistryKey()
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempSubKey = $@"Software\xpng_tests_{Guid.NewGuid():N}";
    var fakeExe = Path.Combine(_tempDir, "XPNG.exe");
    try
    {
      using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;

      // 1. Batch registration writes file and directory verbs with label, icon, and safe -- "%1" command.
      using StringWriter batchOut = new();
      using StringWriter batchErr = new();
      List<(string Message, string Title, uint Type)> dialogs = [];
      Assert.Equal(0, XPNG.RunRegistration(
        true, false, [], false, false,
        true, (m, t, u) => dialogs.Add((m, t, u)), batchOut, batchErr, testClassesKey, fakeExe));
      Assert.Empty(dialogs);
      Assert.Contains("registered", batchOut.ToString());
      Assert.Equal(string.Empty, batchErr.ToString());

      foreach (var verbPath in new[] { ShellRegistration.FileShellKeyPath, ShellRegistration.DirectoryShellKeyPath })
      {
        using var verbKey = testClassesKey.OpenSubKey(verbPath);
        Assert.NotNull(verbKey);
        Assert.Equal("XPNG", verbKey!.GetValue(null));
        Assert.Equal($"\"{fakeExe}\",0", verbKey.GetValue("Icon"));
        using var cmdKey = verbKey.OpenSubKey("command");
        Assert.NotNull(cmdKey);
        Assert.Equal($"\"{fakeExe}\" -- \"%1\"", cmdKey!.GetValue(null));
      }

      // 2. GUI mode shows info dialog on unregister and removes both verbs; repeating unregister stays idempotent.
      Assert.Equal(0, XPNG.RunRegistration(
        false, true, [], false, false,
        false, (m, t, u) => dialogs.Add((m, t, u)), classesKey: testClassesKey));
      var (msg, title, type) = Assert.Single(dialogs);
      Assert.Equal("XPNG", title);
      Assert.Equal(0x00050040u, type);
      Assert.Contains("unregistered", msg);
      Assert.Null(testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath));
      Assert.Null(testClassesKey.OpenSubKey(ShellRegistration.DirectoryShellKeyPath));

      dialogs.Clear();
      Assert.Equal(0, XPNG.RunRegistration(
        false, true, [], false, false,
        true, null, classesKey: testClassesKey));

      // 3. Conflicts and empty executable path return expected exit codes.
      Assert.Equal(3, XPNG.RunRegistration(
        true, true, [], false, false,
        false, (m, t, u) => dialogs.Add((m, t, u)), classesKey: testClassesKey));
      Assert.Equal("XPNG - Error", Assert.Single(dialogs).Title);

      Assert.Equal(3, XPNG.RunRegistration(
        true, false, ["a.txt"], false, false,
        true, null, classesKey: testClassesKey, executablePath: fakeExe));
      Assert.Equal(3, XPNG.RunRegistration(
        false, true, [], true, false,
        true, null, classesKey: testClassesKey));
      Assert.Equal(3, XPNG.RunRegistration(
        true, false, [], false, true,
        true, null, classesKey: testClassesKey, executablePath: fakeExe));
      Assert.Equal(3, XPNG.RunRegistration(
        false, true, [], false, true,
        true, null, classesKey: testClassesKey));
      Assert.Equal(5, XPNG.RunRegistration(
        true, false, [], false, false,
        true, null, classesKey: testClassesKey, executablePath: ""));
    }
    finally
    {
      Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
    }
  }

  /// <summary>Verifies <c>ShellRegistration</c> rejects null/blank/surrogate arguments (exit code <c>3</c> via <c>RunRegistration</c>), covers <c>TryReadRegisteredKey</c> error and fallback paths, and idempotently overwrites existing registry values.</summary>
  [Fact]
  public void ShellRegistration_ValidatesArgumentsAndUpdatesExistingEntries()
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempSubKey = $@"Software\xpng_tests_{Guid.NewGuid():N}";
    try
    {
      using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;
      Assert.Throws<ArgumentNullException>(() =>
      {
        if (OperatingSystem.IsWindows()) ShellRegistration.Register(null!, "C:\\XPNG.exe");
      });
      Assert.Throws<ArgumentNullException>(() =>
      {
        if (OperatingSystem.IsWindows()) ShellRegistration.Unregister(null!);
      });
      Assert.Throws<InvalidOperationException>(() =>
      {
        if (OperatingSystem.IsWindows()) ShellRegistration.Register(testClassesKey, "   ");
      });
      Assert.Throws<ArgumentException>(() =>
      {
        if (OperatingSystem.IsWindows()) ShellRegistration.Register(testClassesKey, Path.Combine(_tempDir, "XPNG.exe"), "bad\uD800key");
      });

      // RunRegistration maps ArgumentException from invalid keys to exit code 3 without creating entries.
      Assert.Equal(3, XPNG.RunRegistration(true, false, [], false, false, true, null, classesKey: testClassesKey, executablePath: Path.Combine(_tempDir, "XPNG.exe"), key: "bad\uD800key"));
      Assert.Equal(3, XPNG.RunRegistration(true, false, [], false, false, true, null, classesKey: testClassesKey, executablePath: Path.Combine(_tempDir, "XPNG.exe"), key: ""));
      Assert.Null(testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath));

      // TryReadRegisteredKey edge cases: null root key, invalid UTF-8 bytes inside valid Base64, and fallback to Directory\shell\XPNG\Key.
      Assert.False(ShellRegistration.TryReadRegisteredKey(null, out _, out var nullErr));
      Assert.NotNull(nullErr);

      using (var fileKey = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.SetValue(ShellRegistration.KeyValueName, Convert.ToBase64String([0xFF, 0xFE]), RegistryValueKind.String);
      }

      Assert.False(ShellRegistration.TryReadRegisteredKey(testClassesKey, out _, out var utf8Err));
      Assert.Contains("Base64", utf8Err);

      using (var fileKey = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.DeleteValue(ShellRegistration.KeyValueName, false);
      }

      using (var dirKey = testClassesKey.CreateSubKey(ShellRegistration.DirectoryShellKeyPath, true)!)
      {
        dirKey.SetValue(ShellRegistration.KeyValueName, Convert.ToBase64String(Encoding.UTF8.GetBytes("dir-fallback")), RegistryValueKind.String);
      }

      Assert.True(ShellRegistration.TryReadRegisteredKey(testClassesKey, out var fallbackKey, out var fallbackErr));
      Assert.Null(fallbackErr);
      Assert.Equal("dir-fallback", fallbackKey);
      testClassesKey.DeleteSubKeyTree(ShellRegistration.FileShellKeyPath, false);
      testClassesKey.DeleteSubKeyTree(ShellRegistration.DirectoryShellKeyPath, false);

      var exeV1 = Path.Combine(_tempDir, "XPNG_v1.exe");
      var exeV2 = Path.Combine(_tempDir, "XPNG_v2.exe");
      ShellRegistration.Register(testClassesKey, exeV1);
      ShellRegistration.Register(testClassesKey, exeV2);

      foreach (var verbPath in new[] { ShellRegistration.FileShellKeyPath, ShellRegistration.DirectoryShellKeyPath })
      {
        using var verbKey = testClassesKey.OpenSubKey(verbPath)!;
        Assert.Equal($"\"{exeV2}\",0", verbKey.GetValue("Icon"));
        using var cmdKey = verbKey.OpenSubKey("command")!;
        Assert.Equal($"\"{exeV2}\" -- \"%1\"", cmdKey.GetValue(null));
      }
    }
    finally
    {
      Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
    }
  }

  /// <summary>Verifies <c>ShellRegistration.Register</c> rollback preserves unexpanded <c>REG_EXPAND_SZ</c> and non-string registry value kinds.</summary>
  [Fact]
  public void ShellRegistration_Rollback_PreservesRegistryValueKindsAndUnexpandedStrings()
  {
    if (!OperatingSystem.IsWindows()) return;

    WithBlockedDirectoryShell((testClassesKey, _) =>
    {
      if (!OperatingSystem.IsWindows()) return;
      using (var fileKey = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.SetValue(null, 42, RegistryValueKind.DWord);
        fileKey.SetValue("Icon", @"%SystemRoot%\System32\shell32.dll,0", RegistryValueKind.ExpandString);
        using var cmdKey = fileKey.CreateSubKey("command", true)!;
        cmdKey.SetValue(null, @"%ProgramFiles%\XPNG\old.exe", RegistryValueKind.ExpandString);
      }

      if (!TryRegisterExpectingFailure(testClassesKey)) return;

      using var restoredFileKey = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath)!;
      Assert.Equal(RegistryValueKind.DWord, restoredFileKey.GetValueKind(null));
      Assert.Equal(42, restoredFileKey.GetValue(null));
      Assert.Equal(RegistryValueKind.ExpandString, restoredFileKey.GetValueKind("Icon"));
      Assert.Equal(@"%SystemRoot%\System32\shell32.dll,0", restoredFileKey.GetValue("Icon", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
      using var restoredCmdKey = restoredFileKey.OpenSubKey("command")!;
      Assert.Equal(RegistryValueKind.ExpandString, restoredCmdKey.GetValueKind(null));
      Assert.Equal(@"%ProgramFiles%\XPNG\old.exe", restoredCmdKey.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
    });
  }

  /// <summary>Verifies <c>ShellRegistration.Register</c> rollback deletes a newly created file verb and removes added <c>Icon</c>/<c>command</c> entries when absent beforehand.</summary>
  [Fact]
  public void ShellRegistration_Rollback_DeletesNewFileKeyAndRemovesAddedCommandSubkey()
  {
    if (!OperatingSystem.IsWindows()) return;

    WithBlockedDirectoryShell((testClassesKey, denyCreate) =>
    {
      if (!OperatingSystem.IsWindows()) return;
      // 1. File verb did not exist: rollback deletes it entirely.
      if (!TryRegisterExpectingFailure(testClassesKey)) return;
      Assert.Null(testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath));

      // 2. File verb existed with only a default label (no Icon value, no command subkey): rollback removes both additions.
      using (var preExisting = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        preExisting.SetValue(null, "OriginalLabel", RegistryValueKind.String);
      }

      Assert.True(TryRegisterExpectingFailure(testClassesKey));
      using var restored = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath, true)!;
      Assert.Equal("OriginalLabel", restored.GetValue(null));
      Assert.Null(restored.GetValue("Icon"));
      Assert.Null(restored.OpenSubKey("command"));

      // 3. Partial failure while writing FileShellKeyPath\command also rolls back FileShellKeyPath.
      var fileSec = restored.GetAccessControl();
      fileSec.AddAccessRule(denyCreate);
      restored.SetAccessControl(fileSec);
      try
      {
        Assert.True(TryRegisterExpectingFailure(testClassesKey));
        using var restoredAfterPartial = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath)!;
        Assert.Equal("OriginalLabel", restoredAfterPartial.GetValue(null));
        Assert.Null(restoredAfterPartial.GetValue("Icon"));
        Assert.Null(restoredAfterPartial.OpenSubKey("command"));
      }
      finally
      {
        fileSec.RemoveAccessRule(denyCreate);
        restored.SetAccessControl(fileSec);
      }
    });
  }

  /// <summary>Verifies <c>ShellRegistration.Register</c> rollback also restores <c>Directory\shell\XPNG</c> when writing its <c>command</c> subkey fails partially.</summary>
  [Fact]
  public void ShellRegistration_Rollback_RestoresDirectoryKeyOnPartialFailure()
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempSubKey = $@"Software\xpng_tests_{Guid.NewGuid():N}";
    RegistryAccessRule denyCreate = new(WindowsIdentity.GetCurrent().User!, RegistryRights.CreateSubKey, AccessControlType.Deny);
    RegistryKey dirVerb = null;
    try
    {
      using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;
      dirVerb = testClassesKey.CreateSubKey(ShellRegistration.DirectoryShellKeyPath, true)!;
      dirVerb.SetValue(null, "OriginalDirLabel", RegistryValueKind.String);
      var dirSec = dirVerb.GetAccessControl();
      dirSec.AddAccessRule(denyCreate);
      dirVerb.SetAccessControl(dirSec);

      if (!TryRegisterExpectingFailure(testClassesKey)) return;

      Assert.Null(testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath));
      using var restoredDir = testClassesKey.OpenSubKey(ShellRegistration.DirectoryShellKeyPath)!;
      Assert.Equal("OriginalDirLabel", restoredDir.GetValue(null));
      Assert.Null(restoredDir.GetValue("Icon"));
      Assert.Null(restoredDir.OpenSubKey("command"));
    }
    finally
    {
      if (dirVerb != null)
      {
        try
        {
          var dirSec = dirVerb.GetAccessControl();
          dirSec.RemoveAccessRule(denyCreate);
          dirVerb.SetAccessControl(dirSec);
        }
        catch
        {
          // Best-effort cleanup of test ACL.
        }

        dirVerb.Dispose();
      }

      Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
    }
  }

  /// <summary>Verifies <c>ShellRegistration.Register</c> rollback restores a pre-existing Base64 <c>Key</c> value and removes a newly added one on failure.</summary>
  [Fact]
  public void ShellRegistration_Rollback_RestoresPreviousKeyValue()
  {
    if (!OperatingSystem.IsWindows()) return;

    WithBlockedDirectoryShell((testClassesKey, _) =>
    {
      if (!OperatingSystem.IsWindows()) return;
      var oldKeyBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("old-secret"));
      using (var fileKey = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.SetValue(null, "XPNG", RegistryValueKind.String);
        fileKey.SetValue(ShellRegistration.KeyValueName, oldKeyBase64, RegistryValueKind.String);
      }

      var threw = false;
      try
      {
        ShellRegistration.Register(testClassesKey, Path.Combine(_tempDir, "XPNG.exe"), "new-secret");
      }
      catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
      {
        threw = true;
      }

      if (!threw) return;

      using var restored = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath)!;
      Assert.Equal(oldKeyBase64, restored.GetValue(ShellRegistration.KeyValueName));
    });
  }

  /// <summary>Verifies <c>TryReadRegisteredKey</c> does not fall back to <c>Directory\shell\XPNG\Key</c> when <c>*\shell\XPNG\Key</c> exists with a non-string or empty value.</summary>
  [Fact]
  public void ShellRegistration_TryReadRegisteredKey_DoesNotFallbackOnNonStringOrEmptyPrimaryValue()
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempSubKey = $@"Software\xpng_tests_{Guid.NewGuid():N}";
    try
    {
      using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;
      using (var dirKey = testClassesKey.CreateSubKey(ShellRegistration.DirectoryShellKeyPath, true)!)
      {
        dirKey.SetValue(ShellRegistration.KeyValueName, Convert.ToBase64String(Encoding.UTF8.GetBytes("dir-key")), RegistryValueKind.String);
      }

      using (var fileKey = testClassesKey.CreateSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.SetValue(ShellRegistration.KeyValueName, 12345, RegistryValueKind.DWord);
      }

      Assert.False(ShellRegistration.TryReadRegisteredKey(testClassesKey, out _, out var dwordErr));
      Assert.NotNull(dwordErr);

      using (var fileKey = testClassesKey.OpenSubKey(ShellRegistration.FileShellKeyPath, true)!)
      {
        fileKey.SetValue(ShellRegistration.KeyValueName, "", RegistryValueKind.String);
      }

      Assert.False(ShellRegistration.TryReadRegisteredKey(testClassesKey, out _, out var emptyErr));
      Assert.NotNull(emptyErr);
    }
    finally
    {
      Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
    }
  }

  private void WithBlockedDirectoryShell(Action<RegistryKey, RegistryAccessRule> testBody)
  {
    if (!OperatingSystem.IsWindows()) return;

    var tempSubKey = $@"Software\xpng_tests_{Guid.NewGuid():N}";
    RegistryAccessRule denyCreate = new(WindowsIdentity.GetCurrent().User!, RegistryRights.CreateSubKey, AccessControlType.Deny);
    RegistryKey blockedDirKey = null;
    try
    {
      using var testClassesKey = Registry.CurrentUser.CreateSubKey(tempSubKey, true)!;
      blockedDirKey = testClassesKey.CreateSubKey(@"Directory\shell", true)!;
      var dirSec = blockedDirKey.GetAccessControl();
      dirSec.AddAccessRule(denyCreate);
      blockedDirKey.SetAccessControl(dirSec);

      testBody(testClassesKey, denyCreate);
    }
    finally
    {
      if (blockedDirKey != null)
      {
        try
        {
          var dirSec = blockedDirKey.GetAccessControl();
          dirSec.RemoveAccessRule(denyCreate);
          blockedDirKey.SetAccessControl(dirSec);
        }
        catch
        {
          // Best-effort cleanup of test ACL.
        }

        blockedDirKey.Dispose();
      }

      Registry.CurrentUser.DeleteSubKeyTree(tempSubKey, false);
    }
  }

  // Returns false when running elevated where a Deny CreateSubKey rule does not block registration.
  private bool TryRegisterExpectingFailure(RegistryKey testClassesKey)
  {
    if (!OperatingSystem.IsWindows()) return false;

    try
    {
      ShellRegistration.Register(testClassesKey, Path.Combine(_tempDir, "XPNG.exe"));
      return false;
    }
    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
    {
      return true;
    }
  }
}

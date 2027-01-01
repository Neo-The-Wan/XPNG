using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.IO.Enumeration;

namespace XPNG;

/// <summary>
/// Resolves CLI file, directory (non-recursive), and wildcard inputs into deduplicated paths,
/// skipping hidden/system entries and leftover <c>.xpng.tmp</c> files on scans.
/// </summary>
internal static class InputResolver
{
  private static readonly SearchValues<char> InvalidWindowsDirChars = SearchValues.Create([.. Path.GetInvalidPathChars(), '*', '?', '<', '>', '"']);

  private static readonly SearchValues<char> InvalidWindowsPatternChars = SearchValues.Create([.. Path.GetInvalidPathChars(), '<', '>', '"', ':']);

  private static readonly EnumerationOptions ScanSimpleEnumerationOptions = new()
  {
    AttributesToSkip = FileAttributes.Hidden | FileAttributes.System,
    MatchType = MatchType.Simple
  };

  private static readonly EnumerationOptions LiteralEnumerationOptions = new()
  {
    AttributesToSkip = FileAttributes.None,
    MatchType = MatchType.Simple
  };

  /// <summary>
  /// Resolves all <paramref name="args"/> into deduplicated paths while preserving input order.
  /// Fails fast: returns an empty array and sets <paramref name="error"/> on invalid paths,
  /// unmatched patterns, or explicit <c>-e</c>/<c>-d</c> conflicts; empty existing directories are skipped.
  /// </summary>
  public static string[] ResolveAllInputs(string[] args, XPNG.ProcessingMode mode, out string error)
  {
    var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    HashSet<string> seen = new(comparer);
    List<string> results = [];

    foreach (var arg in args)
    {
      var matches = ResolveInputFiles(arg, mode, out var isExistingDirectory, out var conflictError);
      if (conflictError != null)
      {
        error = conflictError;
        return [];
      }

      if (matches.Length == 0)
      {
        if (isExistingDirectory) continue;

        error = $"Invalid path '{arg}'.";
        return [];
      }

      foreach (var match in matches)
      {
        var fullPath = NormalizeForDeduplication(Path.GetFullPath(match));
        if (seen.Add(fullPath)) results.Add(match);
      }
    }

    error = null;
    return results.ToArray();
  }

  private static string[] ResolveInputFiles(string input, XPNG.ProcessingMode mode, out bool isExistingDirectory, out string conflictError)
  {
    isExistingDirectory = false;
    conflictError = null;
    if (string.IsNullOrWhiteSpace(input) || input.Contains('\0')) return [];

    if (OperatingSystem.IsWindows())
    {
      if (input.EndsWith('"'))
      {
        // Windows command-line parsing turns a quoted trailing backslash (e.g. "C:\dir\") into a literal quote.
        if (input.Length == 1) return [];
        input = input[..^1] + Path.DirectorySeparatorChar;
        if (HasInvalidSegment(input) || !Directory.Exists(input)) return [];
      }
      else
      {
        var rootLen = (Path.GetPathRoot(input) ?? string.Empty).Length;
        var pathToValidate = input.AsSpan(rootLen).IndexOfAny(['*', '?']) < 0 ? input : Path.GetDirectoryName(input) ?? string.Empty;
        if (HasInvalidSegment(pathToValidate)) return [];
      }
    }

    if (Directory.Exists(input))
    {
      isExistingDirectory = true;
      return FilterScanFiles(Directory.GetFiles(input, "*", ScanSimpleEnumerationOptions), mode);
    }

    var dir = Path.GetDirectoryName(input);
    var pattern = Path.GetFileName(input);
    var effectivePattern = string.IsNullOrEmpty(pattern) ? "*" : pattern;
    var targetDir = string.IsNullOrEmpty(dir) ? "." : dir;
    if (string.IsNullOrEmpty(pattern) && File.Exists(targetDir)) return [];
    if (OperatingSystem.IsWindows())
    {
      var targetDirRemainder = targetDir.AsSpan((Path.GetPathRoot(targetDir) ?? string.Empty).Length);
      if (targetDirRemainder.ContainsAny(InvalidWindowsDirChars) ||
          effectivePattern.AsSpan().ContainsAny(InvalidWindowsPatternChars) ||
          targetDirRemainder.Contains(':'))
        return [];
    }

    if (effectivePattern.IndexOfAny(['*', '?']) >= 0)
    {
      var matches = effectivePattern.EndsWith(".*", StringComparison.Ordinal) || effectivePattern.EndsWith('.')
        ? MatchTrailingDotWildcard(targetDir, effectivePattern)
        : Directory.GetFiles(targetDir, effectivePattern, ScanSimpleEnumerationOptions);
      return FilterScanFiles(matches, mode);
    }

    var files = Directory.GetFiles(targetDir, effectivePattern, LiteralEnumerationOptions);
    if ((files.Length == 0) || (mode == XPNG.ProcessingMode.Both)) return files;

    var isXpng = files[0].EndsWith(XpngProcessor.XpngExtension, StringComparison.OrdinalIgnoreCase);
    if ((mode == XPNG.ProcessingMode.EncodeOnly) && isXpng)
      conflictError = $"Cannot encode '{input}' with -e/--encode.";
    else if ((mode == XPNG.ProcessingMode.DecodeOnly) && !isXpng)
      conflictError = $"Cannot decode '{input}' with -d/--decode.";
    return conflictError == null ? files : [];
  }

  /// <summary>
  /// Emulates DOS-style <c>stem.*</c> / <c>stem.</c> matching so extensionless files match
  /// while preserving the exact dot count in <paramref name="pattern"/>'s stem.
  /// </summary>
  private static string[] MatchTrailingDotWildcard(string targetDir, string pattern)
  {
    var ignoreCase = OperatingSystem.IsWindows();
    var dotStar = pattern.EndsWith(".*", StringComparison.Ordinal);
    var stemPattern = dotStar ? pattern[..^2] : pattern[..^1];
    var stemDotCount = dotStar ? stemPattern.AsSpan().Count('.') : 0;

    return Array.FindAll(Directory.GetFiles(targetDir, "*", ScanSimpleEnumerationOptions), file =>
    {
      var name = Path.GetFileName(file);
      if (dotStar && FileSystemName.MatchesSimpleExpression(pattern, name, ignoreCase)) return true;
      if (stemPattern.Length == 0) return false;
      var dotMatches = dotStar ? name.AsSpan().Count('.') == stemDotCount : !name.Contains('.');
      return dotMatches && FileSystemName.MatchesSimpleExpression(stemPattern, name, ignoreCase);
    });
  }

  /// <summary>
  /// Strips Windows <c>\\?\</c> and <c>\\?\UNC\</c> prefixes before <see cref="Path.GetFullPath(string)"/>
  /// so equivalent standard and extended-length paths deduplicate.
  /// </summary>
  private static string NormalizeForDeduplication(string fullPath)
  {
    if (!OperatingSystem.IsWindows()) return fullPath;

    string stripped = null;
    if (fullPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
      stripped = @"\\" + fullPath[8..];
    else if ((fullPath.Length >= 6) &&
             fullPath.StartsWith(@"\\?\", StringComparison.Ordinal) &&
             char.IsAsciiLetter(fullPath[4]) &&
             (fullPath[5] == ':'))
      stripped = fullPath[4..];

    if (stripped == null) return fullPath;

    try
    {
      return Path.GetFullPath(stripped);
    }
    catch
    {
      return stripped;
    }
  }

  /// <summary>
  /// Rejects Windows segments ending in <c>.</c> or space (silently stripped by Win32),
  /// and rejects <c>.</c>/<c>..</c> segments under <c>\\?\</c> verbatim paths.
  /// </summary>
  private static bool HasInvalidSegment(string path)
  {
    if (string.IsNullOrEmpty(path)) return false;

    var rejectDotSegments = path.StartsWith(@"\\?\", StringComparison.Ordinal);
    var root = Path.GetPathRoot(path) ?? string.Empty;
    var remainder = path.AsSpan(root.Length);
    while (!remainder.IsEmpty)
    {
      var sep = remainder.IndexOfAny(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
      var segment = sep >= 0 ? remainder[..sep] : remainder;
      if (segment is "." or "..")
      {
        if (rejectDotSegments) return true;
      }
      else if ((segment.Length > 0) && ((segment[^1] == '.') || (segment[^1] == ' ')))
      {
        return true;
      }

      if (sep < 0) break;
      remainder = remainder[(sep + 1)..];
    }

    return false;
  }

  private static string[] FilterScanFiles(string[] files, XPNG.ProcessingMode mode)
  {
    return Array.FindAll(files, file =>
    {
      if (file.EndsWith(XpngProcessor.TempExtension, StringComparison.OrdinalIgnoreCase)) return false;
      if (mode == XPNG.ProcessingMode.Both) return true;

      var isXpng = file.EndsWith(XpngProcessor.XpngExtension, StringComparison.OrdinalIgnoreCase);
      return mode == XPNG.ProcessingMode.DecodeOnly ? isXpng : !isXpng;
    });
  }
}

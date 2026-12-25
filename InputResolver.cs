using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Enumeration;

namespace XPNG;

/// <summary>Resolves CLI file paths, directory scans, and wildcard patterns while applying processing mode filtering and Windows path safety checks.</summary>
internal static class InputResolver
{
  // Rejects invalid Windows directory characters (including wildcards, '<', '>', '"', '|', and control chars) before calling Directory.GetFiles; ':' is checked separately after the path root so drive roots remain valid.
  private static readonly char[] InvalidWindowsDirChars = [.. Path.GetInvalidPathChars(), '*', '?', '<', '>', '"'];

  // Rejects invalid Windows filename characters (allowing '*' and '?' for wildcards, while rejecting ':', '<', '>', '"', '|', and control chars).
  private static readonly char[] InvalidWindowsPatternChars = [.. Path.GetInvalidPathChars(), '<', '>', '"', ':'];

  // Use Simple matching for directory scans and extension-specific wildcards to skip hidden/system entries without matching DOS 8.3 aliases.
  private static readonly EnumerationOptions ScanSimpleEnumerationOptions = new()
  {
    AttributesToSkip = FileAttributes.Hidden | FileAttributes.System,
    MatchType = MatchType.Simple
  };

  // Use Simple matching for literal paths so trailing dots and DOS 8.3 aliases cannot match unrelated files while keeping hidden/system files accessible.
  private static readonly EnumerationOptions LiteralEnumerationOptions = new()
  {
    AttributesToSkip = FileAttributes.None,
    MatchType = MatchType.Simple
  };

  /// <summary>
  /// Fails fast on the first invalid/conflicting argument; deduplicates resolved full paths (case-insensitive on Windows,
  /// stripping <c>\\?\</c> / <c>\\?\UNC\</c> and normalizing <c>/</c> only for the comparison key) while preserving original argument order and format.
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

  // Skips leftover .xpng.tmp, hidden/system, and mode-filtered files on directory/wildcard scans, rejects explicit mode conflicts,
  // supports Windows extended-length prefixes (\\?\), and treats embedded '\0' or '.'/'..' segments inside \\?\ paths as invalid (exit code 3 instead of 4).
  private static string[] ResolveInputFiles(string input, XPNG.ProcessingMode mode, out bool isExistingDirectory, out string conflictError)
  {
    isExistingDirectory = false;
    conflictError = null;
    if (string.IsNullOrWhiteSpace(input) || input.Contains('\0')) return [];

    if (OperatingSystem.IsWindows())
    {
      // Recover from CommandLineToArgvW turning a quoted trailing backslash ("C:\dir\") into a trailing '"'.
      // Reject a lone '"' so it never expands to the current drive root "\".
      if (input.EndsWith('"'))
      {
        if (input.Length == 1) return [];
        input = input[..^1] + Path.DirectorySeparatorChar;
        if (HasInvalidSegment(input) || !Directory.Exists(input)) return [];
      }
      else
      {
        // For wildcard patterns, validate only the directory portion so patterns like "dir\*." remain allowed while "sub.\*.txt" is rejected.
        // Scan past the path root so extended-length prefixes like "\\?\" are not mistaken for wildcards.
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
    // Treat trailing separators on existing files and invalid characters/wildcards in non-root directory segments (preserving \\?\) as invalid paths (exit code 3) instead of throwing IOException (exit code 4).
    if (string.IsNullOrEmpty(pattern) && File.Exists(targetDir)) return [];
    if (OperatingSystem.IsWindows())
    {
      var targetDirRemainder = targetDir.AsSpan((Path.GetPathRoot(targetDir) ?? string.Empty).Length);
      if ((targetDirRemainder.IndexOfAny(InvalidWindowsDirChars) >= 0) ||
          (effectivePattern.IndexOfAny(InvalidWindowsPatternChars) >= 0) ||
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

  // Matches trailing .* (including extensionless files and dotted stems like a.b.*) and trailing . (extensionless only) against long names to avoid DOS 8.3 alias matches.
  // Checking stem dot count on .* prevents '?' from matching an extra dot (e.g. a??.* must not match a.b) while keeping a.b.* matching a.b.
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

  // Strips Windows extended-length prefixes (\\?\ and \\?\UNC\) and normalizes relative/alt separators only for deduplication keys so equivalent standard and \\?\ paths are processed once.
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

  // Rejects Win32-normalized trailing dots/spaces on any path segment (and '.' / '..' segments inside \\?\ paths where Win32 disables normalization).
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

/// Zero-dependency pre-package linter for static web ZIP archives embedded in
/// offline Android WebView containers.
///
/// Online references:
/// - https://wrapmyweb.com/website-to-apk
/// - https://wrapmyweb.com/zip-to-apk
module webview_zip_lint;

import std.algorithm : canFind, endsWith, startsWith;
import std.array : split;
import std.format : format;
import std.string : indexOf, toLower;

/// Default maximum compressed ZIP archive size (15 MiB).
enum ulong DEFAULT_MAX_ARCHIVE_BYTES = 15UL * 1024UL * 1024UL;

/// Default maximum single uncompressed asset size (5 MiB).
enum ulong DEFAULT_MAX_SINGLE_FILE_BYTES = 5UL * 1024UL * 1024UL;

private immutable string[] EXTERNAL_CDN_HOSTS = [
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
];

/// Severity level for a lint diagnostic.
enum Severity
{
    error,
    warning,
}

/// A single diagnostic emitted by the archive or HTML linter.
struct Diagnostic
{
    Severity severity;
    string code;
    string message;
}

/// Metadata for a single file entry inside a ZIP archive.
struct ZipEntrySpec
{
    string path;
    ulong uncompressedBytes;
    ulong compressedBytes;
}

/// Configurable thresholds and hygiene rules for archive linting.
struct LintPolicy
{
    ulong maxArchiveBytes = DEFAULT_MAX_ARCHIVE_BYTES;
    ulong maxSingleFileBytes = DEFAULT_MAX_SINGLE_FILE_BYTES;
    bool allowSourceMaps = false;
    bool allowMacosMetadata = false;
}

/// Summary report returned by `lintArchiveEntries`.
struct LintReport
{
    Diagnostic[] diagnostics;
    ulong totalCompressedBytes;
    ulong totalUncompressedBytes;
    size_t entryCount;
    string detectedWrapperDir;

    /// Returns true when no error-level diagnostics were recorded.
    bool isValid() const pure nothrow @safe
    {
        foreach (d; diagnostics)
        {
            if (d.severity == Severity.error)
                return false;
        }
        return true;
    }

    /// Returns the number of error-level diagnostics.
    size_t errorCount() const pure nothrow @safe
    {
        size_t count = 0;
        foreach (d; diagnostics)
        {
            if (d.severity == Severity.error)
                count++;
        }
        return count;
    }

    /// Returns the number of warning-level diagnostics.
    size_t warningCount() const pure nothrow @safe
    {
        size_t count = 0;
        foreach (d; diagnostics)
        {
            if (d.severity == Severity.warning)
                count++;
        }
        return count;
    }
}

private string stripLeadingDotSlash(string raw) pure nothrow @safe
{
    string p = raw;
    while (p.startsWith("./"))
        p = p[2 .. $];
    return p;
}

/// Detects whether all non-metadata entries sit inside a single top-level wrapper
/// directory (for example `dist/index.html` and `dist/assets/app.js`).
string detectSingleNestedPrefix(const string[] paths) pure @safe
{
    string sharedPrefix = "";
    foreach (raw; paths)
    {
        const p = stripLeadingDotSlash(raw);
        if (p.length == 0 || p.startsWith("__MACOSX/") || p.endsWith(".DS_Store"))
            continue;
        const slashIdx = p.indexOf('/');
        if (slashIdx <= 0 || slashIdx + 1 >= p.length)
            return "";
        const first = p[0 .. slashIdx];
        if (sharedPrefix.length == 0)
            sharedPrefix = first;
        else if (sharedPrefix != first)
            return "";
    }
    return sharedPrefix;
}

/// Validates ZIP archive entries against offline Android WebView packaging rules.
LintReport lintArchiveEntries(const ZipEntrySpec[] entries, LintPolicy policy = LintPolicy.init) pure @safe
{
    Diagnostic[] diagnostics;
    if (entries.length == 0)
    {
        diagnostics ~= Diagnostic(Severity.error, "EMPTY_ARCHIVE", "Archive contains zero entries.");
        return LintReport(diagnostics, 0, 0, 0, "");
    }

    ulong totalCompressed = 0;
    ulong totalUncompressed = 0;
    bool hasRootIndex = false;
    string nestedIndexPath = "";
    string[string] lowerSeen;
    string[] allPaths;
    allPaths.reserve(entries.length);

    foreach (entry; entries)
    {
        const p = entry.path;
        allPaths ~= p;
        totalCompressed += entry.compressedBytes;
        totalUncompressed += entry.uncompressedBytes;

        bool hasTraversal = false;
        foreach (seg; p.split('/'))
        {
            if (seg == "..")
            {
                hasTraversal = true;
                break;
            }
        }
        if (p.canFind('\\') || p.startsWith("/") || hasTraversal)
        {
            diagnostics ~= Diagnostic(
                Severity.error,
                "UNSAFE_ENTRY_PATH",
                format!"Unsafe archive entry path: %s"(p)
            );
        }

        const normalized = stripLeadingDotSlash(p);
        const lower = normalized.toLower();
        if (lower == "index.html")
        {
            hasRootIndex = true;
        }
        else if (lower.endsWith("/index.html") && nestedIndexPath.length == 0)
        {
            nestedIndexPath = normalized;
        }

        const isMacosJunk = normalized.startsWith("__MACOSX/")
            || normalized == ".DS_Store"
            || normalized.endsWith("/.DS_Store");
        if (isMacosJunk && !policy.allowMacosMetadata)
        {
            diagnostics ~= Diagnostic(
                Severity.warning,
                "MACOS_METADATA",
                format!"Strip macOS metadata file before packaging: %s"(p)
            );
        }

        if ((lower.endsWith(".js.map") || lower.endsWith(".css.map")) && !policy.allowSourceMaps)
        {
            diagnostics ~= Diagnostic(
                Severity.warning,
                "SOURCE_MAP_INCLUDED",
                format!"Exclude source map from release archive: %s"(p)
            );
        }

        if (entry.uncompressedBytes > policy.maxSingleFileBytes)
        {
            diagnostics ~= Diagnostic(
                Severity.warning,
                "SINGLE_FILE_TOO_LARGE",
                format!"Entry %s is %s bytes, exceeding single-file budget of %s bytes."(
                    p, entry.uncompressedBytes, policy.maxSingleFileBytes
                )
            );
        }

        if (auto prev = lower in lowerSeen)
        {
            if (*prev != normalized)
            {
                diagnostics ~= Diagnostic(
                    Severity.error,
                    "CASE_INSENSITIVE_COLLISION",
                    format!"Entries '%s' and '%s' collide case-insensitively."(*prev, normalized)
                );
            }
        }
        else
        {
            lowerSeen[lower] = normalized;
        }
    }

    const wrapperDir = detectSingleNestedPrefix(allPaths);

    if (!hasRootIndex)
    {
        if (nestedIndexPath.length > 0)
        {
            diagnostics ~= Diagnostic(
                Severity.error,
                "NESTED_ROOT_INDEX",
                format!"Found '%s' instead of root 'index.html'; zip from inside the build output folder."(
                    nestedIndexPath
                )
            );
        }
        else
        {
            diagnostics ~= Diagnostic(
                Severity.error,
                "MISSING_ROOT_INDEX",
                "Missing root 'index.html' at archive top level."
            );
        }
    }

    if (totalCompressed > policy.maxArchiveBytes)
    {
        diagnostics ~= Diagnostic(
            Severity.error,
            "ARCHIVE_SIZE_EXCEEDED",
            format!"Compressed archive size (%s bytes) exceeds policy limit (%s bytes)."(
                totalCompressed, policy.maxArchiveBytes
            )
        );
    }

    return LintReport(diagnostics, totalCompressed, totalUncompressed, entries.length, wrapperDir);
}

/// Scans an HTML entry document for root-relative asset paths, absolute `<base>`
/// tags, and external CDN hosts that break offline WebView rendering.
Diagnostic[] scanHtmlForOfflineIssues(string html) pure @safe
{
    Diagnostic[] result;
    const lower = html.toLower();

    if (lower.canFind(`<base href="/">`) || lower.canFind(`<base href='/'>`))
    {
        result ~= Diagnostic(
            Severity.error,
            "ABSOLUTE_BASE_HREF",
            `Found absolute <base href="/">; use relative paths or omit <base> for offline bundles.`
        );
    }

    immutable string[] attrs = [`src="/`, `src='/`, `href="/`, `href='/`];
    foreach (attr; attrs)
    {
        size_t searchFrom = 0;
        while (searchFrom < lower.length)
        {
            const relIdx = lower[searchFrom .. $].indexOf(attr);
            if (relIdx < 0)
                break;
            const start = searchFrom + cast(size_t) relIdx;
            const char quote = attr[$ - 2];
            const valStart = start + attr.length - 1;
            const rest = html[valStart .. $];
            const endRel = rest.indexOf(quote);
            const pathVal = endRel < 0 ? rest : rest[0 .. cast(size_t) endRel];
            if (!pathVal.startsWith("//") && pathVal.length > 1)
            {
                result ~= Diagnostic(
                    Severity.error,
                    "ROOT_RELATIVE_ASSET_PATH",
                    format!"Root-relative reference '%s' breaks under nested WebView asset mounts; use './...'."(
                        pathVal
                    )
                );
            }
            searchFrom = start + attr.length;
        }
    }

    foreach (host; EXTERNAL_CDN_HOSTS)
    {
        if (lower.canFind(host))
        {
            result ~= Diagnostic(
                Severity.warning,
                "EXTERNAL_CDN_DEPENDENCY",
                format!"Detected external host '%s'; bundle fonts/scripts locally for airplane-mode startup."(
                    host
                )
            );
        }
    }

    return result;
}

unittest
{
    const clean = [
        ZipEntrySpec("index.html", 2_048, 920),
        ZipEntrySpec("assets/index.js", 90_000, 28_000),
        ZipEntrySpec("assets/index.css", 12_000, 3_500),
    ];
    auto report = lintArchiveEntries(clean);
    assert(report.isValid);
    assert(report.errorCount == 0);
    assert(report.warningCount == 0);
    assert(report.detectedWrapperDir.length == 0);

    const nested = [
        ZipEntrySpec("dist/index.html", 2_048, 920),
        ZipEntrySpec("dist/assets/index.js", 40_000, 12_000),
    ];
    auto nestedReport = lintArchiveEntries(nested);
    assert(!nestedReport.isValid);
    assert(nestedReport.detectedWrapperDir == "dist");

    auto htmlDiags = scanHtmlForOfflineIssues(
        `<base href="/"><script src="/assets/app.js"></script><link href="https://fonts.googleapis.com/css2?family=Inter">`
    );
    assert(htmlDiags.length == 3);
}

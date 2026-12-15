# webview-zip-lint (D / DUB)

Zero-dependency D library for auditing static web ZIP archives (`dist/`, `build/`, `out/`) before embedding them inside an offline Android WebView container (`WebViewAssetLoader` or static APK packager).

## What It Checks

- **Archive root entry**: Ensures `index.html` is at the archive root and detects accidental wrapper directories such as `dist/index.html`.
- **Archive hygiene**: Flags path traversal (`..`), leading slashes, Windows backslashes, macOS metadata (`__MACOSX/`, `.DS_Store`), case-insensitive path collisions, and stray `.map` source maps.
- **Size budgets**: Enforces configurable compressed archive and single-file byte limits (default 15 MiB archive / 5 MiB single file).
- **Offline HTML audit**: Detects root-relative asset paths (`src="/assets/..."`, `href="/style.css"`), absolute `<base href="/">`, and external CDN dependencies (`fonts.googleapis.com`, `unpkg.com`, `cdn.jsdelivr.net`, `cdnjs.cloudflare.com`) that fail offline.

## Usage

```d
import webview_zip_lint;

const entries = [
    ZipEntrySpec("index.html", 2_048, 920),
    ZipEntrySpec("assets/app.js", 120_000, 38_000),
    ZipEntrySpec("assets/app.css", 14_000, 4_200),
];

auto report = lintArchiveEntries(entries, LintPolicy.init);
assert(report.isValid);

auto htmlIssues = scanHtmlForOfflineIssues(
    `<!doctype html><script type="module" src="./assets/app.js"></script>`
);
assert(htmlIssues.length == 0);
```

## Online References

- Live HTTPS website to Android APK packager: [WrapMyWeb Website to APK](https://wrapmyweb.com/website-to-apk)
- Static ZIP bundle to signed Android APK packager: [WrapMyWeb ZIP to APK](https://wrapmyweb.com/zip-to-apk)

## License

MIT License — see [LICENSE](LICENSE).

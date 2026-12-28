# Book Labels (Grade 1–10)

A simple, mobile-responsive web app for creating and printing clean **A4 (2-column)** school book labels for Sri Lankan Grade 4–10 students, with Sinhala/English subject switching and an optional PHP usage log dashboard.

- **Live Demo:** https://lahugala.infy.uk/books/
- **Sinhala Documentation:** [README_SI.md](README_SI.md)

---

## Features

- **Clean Label Layout:** Subject-only title with Student Name, Grade + Class Section (`A`–`M`), and School on separate lines (no redundant `Name:`/`Class:`/`School:` tags). Blank fields print as dotted lines for handwriting.
- **Multi-Select Subject Dropdown:** Filter by grade category, search by **Sinhala or English** name simultaneously, select multiple subjects across categories, and batch-add them (39 built-in subjects including **Japanese**, **Chinese**, and **French**).
- **Sinhala / English Switch:** Toggle subject names between `සිංහල` and `English` across the dropdown, labels, and JSON export.
- **Print Customization:** Choose label size (`Compact` / `Normal` / `Large`) and 5 border color presets (`Dark Slate`, `Teal`, `Blue`, `Rose`, `Purple`).
- **Editing Tools:** Per-subject copy count (`x1`–`x4`), remove, **Custom Label** input, **Load Checked Defaults**, **Copy JSON**, **Clear**, and **Reset Defaults** — all saved automatically in `localStorage`.
- **In-App Help Guide:** `? උදව්` menu with a Sinhala User Guide modal that opens automatically once on a user's first visit.
- **SweetAlert2 Notifications:** Styled confirmation dialogs and toast messages with native `confirm()` / status text fallbacks when offline.
- **Print-Ready A4 Output:** Hides toolbar, edit buttons, help UI, alerts, and footer when printing; suppresses browser headers/footers via CSS `@page` margin boxes while preserving the 2-column A4 grid (including when printing from mobile).
- **Optional PHP Usage Logging:** Tracks `page_open`, `print`, `copy_json`, and `custom_add` events on PHP hosting (e.g., InfinityFree) into a protected JSON Lines file with a password-protected report dashboard.

---

## Project Structure

```text
books/
├── index.html           # Main standalone Book Labels web app
├── config.example.php   # Sample config template (copy to config.php)
├── log.php              # POST JSON endpoint for logging usage events
├── report.php           # Password-protected usage log report & CSV/JSON export
├── logs/
│   └── .htaccess        # Blocks direct public HTTP access to logs/
├── README.md            # Repository overview (English)
├── README_SI.md         # Full user guide (Sinhala)
└── .gitignore           # Ignores config.php, runtime logs, OS metadata
```

---

## Usage

### Standalone (No Server)
Open `index.html` directly in any modern browser. All settings and labels save locally in `localStorage`. *(Usage logging is automatically skipped when opened via `file://`.)*

### Hosting with Usage Logging (PHP / InfinityFree)
1. Copy `config.example.php` to `config.php`.
2. Set a strong password in `config.php` (`admin_password`, or preferably a `password_hash()` value in `admin_password_hash`).
3. Upload `index.html`, `config.php`, `log.php`, `report.php`, and `logs/.htaccess` to your server directory (e.g., `/books/`).
4. Ensure the `logs/` directory is writable by PHP.
5. Visit `https://your-domain/books/report.php` to sign in, filter logs, or export **CSV** (UTF-8 BOM for Sinhala in Excel) / **JSON**.

---

## Security Notes

- `config.php` and `logs/*.php` are excluded from Git via [.gitignore](.gitignore).
- Log files (`logs/usage_log.jsonl.php`, `logs/.login_attempts.php`) start with a `<?php http_response_code(403); exit; ?>` guard line in addition to `logs/.htaccess`.
- `report.php` includes CSRF protection, XSS escaping, CSV formula-injection protection, login rate limiting (5 failed attempts / 10-minute lockout), and a reminder if `admin_password` is shorter than 8 characters.
- Client IP addresses are masked by default (`'ip_mode' => 'masked'`).

---

## Author & Usage Notice

- **Programmed by:** S M K G A Senarath Bandara
- **Contact:** [0729423232](tel:0729423232)
- **License:** Free to use — **not for commercial use**.

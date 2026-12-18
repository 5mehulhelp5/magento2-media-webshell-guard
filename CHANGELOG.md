# Changelog

## 1.0.1 - 2026-12-18
- Removed the `@` error suppression from file calls in the scanner, the image check and the quarantine. Each call now checks the file first and handles a failure in code, so a file that cannot be read or renamed is skipped or reported the same way as before. This clears the Magento coding standard check used by the Adobe Commerce Marketplace review.
- No change to what is scanned, flagged, emailed or quarantined.

## 1.0.0 - 2026-12-12
- First release.
- Cron scan every 15 minutes of `pub/media`, `pub/static`, `var/import`, `var/import_history`, `var/importexport` and `var/import_export` (configurable), with a time budget per run (default 50 seconds). The scan continues where it stopped on the next run.
- Flags PHP files (`.php`, `.php3` to `.php8`, `.phtml`, `.pht`, `.phar`, `.phps`), hidden PHP extensions such as `shell.php.png`, `.user.ini` files, `.htaccess` files that turn PHP or CGI on, and `.htaccess` files in places where Magento ships none.
- Searches image files (`jpg`, `png`, `gif`, `webp`, `svg` and others) for `<?php`, `<?=` followed by code, and `__halt_compiler`, up to 10 MB per file (configurable).
- After the first full pass, only files changed since the last pass are opened.
- Findings stored in `mconnect_webshell_finding`; scan runs in `mconnect_webshell_scan_run`.
- Admin page System > Tools > Media Webshell Guard: findings by status, Mark reviewed, Run scan batch now, Run web server self-test.
- Web server self-test: writes harmless probe files into `pub/media/custom_options/` and `pub/media/`, requests them through the store media URL, reports whether PHP ran, the file was shown or the request was refused, and deletes the probes.
- Optional quarantine (off by default): renames a flagged file to a name the web server does not run and sets its permissions to 000. Never deletes.
- Email alert with new findings after each scan run.
- CLI `bin/magento mconnect:webshell:scan` with `--full`, `--list`, `--self-test`, `--insecure` and `--format=json`.
- Daily cleanup of reviewed and removed findings and old scan runs (90 days by default).
- Log file `var/log/media_webshell_guard.log`.

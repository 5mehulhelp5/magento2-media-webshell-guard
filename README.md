# Magento 2 Media Webshell Guard

Free Magento 2 module from M-Connect Media. It scans `pub/media`, `pub/static` and the import folders for PHP webshells, including PHP code hidden inside GIF and PNG images, emails you when it finds one, and tests whether your web server would run a PHP file uploaded to `pub/media`.

- Product page: [mconnectmedia.com/magento-2-media-webshell-guard.html](https://www.mconnectmedia.com/magento-2-media-webshell-guard.html)
- Background and manual checks: [finding a webshell in Magento pub/media](https://www.mconnectmedia.com/blog/magento-webshell-pub-media/)

## The problem

Since March 2026 attackers use the PolyShell bug (CVE-2026-48356) to upload files through the guest cart REST API without signing in. Magento saves them in `pub/media/custom_options/quote/`. Some are plain PHP files such as `780index.php` or `c.php`. Others are real GIF or PNG images with PHP code appended, which pass Magento's image check. [Sansec's advisory](https://sansec.io/research/magento-polyshell) has the details.

Adobe fixed the upload in Magento 2.4.9 and in the APSB26-73 patches. A patch stops new uploads. It does not remove files that were uploaded before you patched, and Magento has no screen that shows what is in those folders. Whether an uploaded PHP file runs depends on your web server rules, and many servers do not use the rules Magento ships.

## What this module does

- **Scans files on a schedule.** A cron job every 15 minutes walks `pub/media`, `pub/static`, `var/import`, `var/import_history`, `var/importexport` and `var/import_export`. Each run stops after 50 seconds (configurable) and the next run continues from the same file. After the first full pass, only files changed since the last pass are opened, so later runs mostly just list files.
- **Flags these files:**
  - names ending in `.php`, `.php3` to `.php8`, `.phtml`, `.pht`, `.phar` or `.phps`
  - hidden PHP extensions, such as `shell.php.png`
  - any `.user.ini` file
  - `.htaccess` files with a directive that turns PHP or CGI on (`x-httpd-php`, `SetHandler`/`AddHandler`/`AddType` with php, `php_flag engine on`, `auto_prepend_file`, `+ExecCGI`, `proxy:fcgi`)
  - `.htaccess` files in folders where Magento ships none (lower severity)
  - images (`jpg`, `jpeg`, `jfif`, `png`, `gif`, `webp`, `bmp`, `ico`, `svg`, `avif`, `tif`, `tiff`) that contain `<?php`, `<?=` followed by code, or `__halt_compiler`, searched up to 10 MB per file
- **Keeps a list** in the table `mconnect_webshell_finding` with path, reason, detail (for images: the marker and its byte offset), size, SHA-256 and status. A finding is marked removed when the file disappears, and a reviewed finding opens again if the file changes.
- **Emails you** once per scan run that found something new, with up to 20 files listed. If Disable Email Communications is set to Yes (Stores > Configuration > Advanced > System), the email waits and goes out on the first scan after mail is switched back on.
- **Admin page** under **System > Tools > Media Webshell Guard**: findings filtered by status (open, reviewed, quarantined, removed), 50 per page, with buttons to mark a finding reviewed, run one scan batch now, and run the web server self-test.
- **Web server self-test.** On demand, it writes three harmless probe files: a `.php` and a `.txt` file in `pub/media/custom_options/`, and a `.php` file in `pub/media/`. It requests each one through your store's media URL and reports PASS (refused), WARN (folder readable or PHP source shown) or FAIL (PHP ran). The probe files are deleted at the end, also when the request fails.
- **Optional quarantine**, off by default. When switched on, each finding gets a Quarantine button. It renames the file in place to a name the web server does not run (`780index.php` becomes `780index_php.<time>.mcwg-quarantine`) and sets its permissions to 000. It never deletes a file, and the new path is shown so you can move it back.
- **CLI:** `bin/magento mconnect:webshell:scan`.

<!-- mcm-screenshots:start -->
## Video guide

[![Media Webshell Guard for Magento 2 video guide](docs/guide-poster.jpg)](docs/guide.mp4)

Click the image to watch the video guide (MP4).

## Screenshots

![Media Webshell Guard for Magento 2: Suspicious files found in media and import folders](docs/findings.png)
*Suspicious files found in media and import folders* PHP files, PHP code hidden inside images, .user.ini and unexpected .htaccess files, each with the path, the reason and the byte where the PHP tag starts.

![Media Webshell Guard for Magento 2: Web server self-test](docs/self-test.png)
*Web server self-test* The module drops harmless test files and requests them. PASS means your web server refuses or will not run PHP from pub/media, so an uploaded shell cannot execute.

![Media Webshell Guard for Magento 2: A quarantined file](docs/quarantined.png)
*A quarantined file* When you turn on Quarantine, a flagged file is renamed so the web server will not run it, and its permissions are removed. The new path is shown, and nothing is deleted.

![Media Webshell Guard for Magento 2: Settings](docs/settings.png)
*Settings* Pick the folders to scan, paths to skip, the time budget per cron run and who gets the alert email. Quarantine is off until you turn it on.

![Media Webshell Guard for Magento 2, step by step](docs/flow.gif)

<!-- mcm-screenshots:end -->

## What it does not do

- It does not block the PolyShell upload or any other upload. Update to Magento 2.4.9 or apply APSB26-73, and add the web server rules below.
- It never deletes files and never quarantines anything by itself.
- It does not scan `app/`, `vendor/`, `generated/` or the database by default. Sansec also found a second backdoor, `accesson.php`, in `assets/images/` folders such as `pub/assets/images/`; add any such folder to Folders to Scan. For scripts injected into CMS blocks and config, see our CMS Script Watch module.
- It cannot read media stored in S3 or other remote storage, only files on the local disk.
- It skips symlinks. In developer mode `pub/static` is mostly symlinks, so it is scanned properly only in production mode.
- The PHP search in images looks for the PHP open tag, the short echo tag and the phar marker. A shell that avoids all three, or PHP code in a file type it does not search, such as `.txt`, is not found by content.
- The self-test calls your own store's media URL. If a CDN sits in front of media, the CDN answers, and the result may be UNKNOWN.
- Cron runs as the shell user and the Quarantine button runs as the web server user. If the web server user does not own a file, quarantine fails with a message and changes nothing.
- It sends no data to any outside server. Email goes only to the addresses you set.

## Settings

Stores > Configuration > M-Connect Media > Media Webshell Guard. All settings are global (default scope).

| Setting | Config path | Default |
|---|---|---|
| Enabled | `mconnect_media_webshell_guard/general/enabled` | `1` |
| File Scan: Enabled | `mconnect_media_webshell_guard/scan/enabled` | `1` |
| Folders to Scan | `mconnect_media_webshell_guard/scan/directories` | `pub/media`, `pub/static`, `var/import`, `var/import_history`, `var/importexport`, `var/import_export` (one per line) |
| Skip These Paths | `mconnect_media_webshell_guard/scan/exclude` | empty |
| Time Budget per Cron Run (Seconds) | `mconnect_media_webshell_guard/scan/time_budget` | `50` (5 to 600) |
| Read Image Files Up To (MB) | `mconnect_media_webshell_guard/scan/max_image_mb` | `10` |
| Email Alert: Enabled | `mconnect_media_webshell_guard/alert/enabled` | `1` |
| Send Alerts To | `mconnect_media_webshell_guard/alert/recipients` | empty, uses the General Contact email |
| Email Sender | `mconnect_media_webshell_guard/alert/sender` | `general` |
| Quarantine: Enabled | `mconnect_media_webshell_guard/quarantine/enabled` | `0` |
| Keep History For (Days) | `mconnect_media_webshell_guard/log/retention_days` | `90` |

With Enabled set to No, both cron jobs do nothing, no email is sent and the admin buttons are hidden. The CLI command still scans when you run it by hand, without sending email. Changing the folder or skip list starts a new full pass.

Admin role resources: `Mconnect_MediaWebshellGuard::findings` (view the page), `::actions` (scan, self-test, mark reviewed), `::quarantine` (quarantine button), `::config` (settings).

## Requirements

| | |
|---|---|
| Magento | Open Source or Adobe Commerce 2.4.4 or later |
| Tested on | 2.4.8 and 2.4.9 |
| PHP | 7.4 or later (any version your Magento release supports) |
| Modules | `Magento_Backend`, `Magento_Config`, `Magento_Cron`, `Magento_Email`, `Magento_Store` |

Magento cron must run for the scheduled scan. The self-test needs PHP cURL and the server must be able to reach its own media URL.

## Install with Composer

```bash
composer config repositories.magento2-media-webshell-guard vcs https://github.com/mcsventures/magento2-media-webshell-guard
composer require mconnect/module-media-webshell-guard:^1.0
bin/magento module:enable Mconnect_MediaWebshellGuard
bin/magento setup:upgrade
bin/magento setup:di:compile        # production mode only
bin/magento cache:flush
```

## Install manually

Copy the repository contents to `app/code/Mconnect/MediaWebshellGuard`, then run the same `bin/magento` commands as above.

## Check that it works

1. Run a full scan from the shell. The first run on a large catalog can take a few minutes because it reads every image once.

```bash
bin/magento mconnect:webshell:scan --full
```

Exit code 0 means no open findings, 1 means there are findings to review. Add `--format=json` for scripts and monitoring.

2. Put a harmless test file in place and scan again:

```bash
printf '<?php echo 1;' > pub/media/wysiwyg/mcwg-test.php
bin/magento mconnect:webshell:scan
```

The table lists `pub/media/wysiwyg/mcwg-test.php` with reason `php_file`, and an alert email goes out. Delete the test file and scan again; the finding changes to Removed.

3. Test the web server:

```bash
bin/magento mconnect:webshell:scan --self-test
```

On a server that follows Magento's sample rules, the two `custom_options` probes return 403 or 404 (PASS) and the `pub/media` PHP probe is refused or shown as text (PASS). Add `--insecure` on a staging site with a self-signed certificate.

4. Open **System > Tools > Media Webshell Guard** to see the findings, the last scan and the last self-test.

Sent emails and errors are logged in `var/log/media_webshell_guard.log`.

## Web server rules that stop uploaded PHP from running

nginx: Magento's `nginx.conf.sample` already denies `/media/custom_options/`, but a plain prefix `location` loses to a `location ~ \.php$` regex block. The `^~` modifier below makes nginx stop at the prefix match, so the order no longer matters:

```nginx
location ^~ /media/custom_options/ { deny all; }
location ^~ /pub/media/custom_options/ { deny all; }
```

Apache: check that `pub/media/custom_options/.htaccess` exists with `Require all denied`, that `pub/media/.htaccess` contains `php_flag engine 0`, and that `AllowOverride All` is set for the Magento folder. Run the self-test again after any change.

## Uninstall

```bash
bin/magento module:disable Mconnect_MediaWebshellGuard
composer remove mconnect/module-media-webshell-guard
bin/magento setup:upgrade
bin/magento cache:flush
```

If the tables are still there afterwards and you do not need the history, drop them with `DROP TABLE mconnect_webshell_finding, mconnect_webshell_scan_run;` and remove the scan position with `DELETE FROM flag WHERE flag_code = 'mconnect_webshell_guard_scan_state';`. Quarantined files stay where they are, with names ending in `.mcwg-quarantine`.

## Need help with your store?

This module is free under the MIT license and comes without warranty. Report problems in [GitHub issues](https://github.com/mcsventures/magento2-media-webshell-guard/issues).

If the scan found a webshell, assume the store was entered and check more than the files. Our team can do a [Magento security audit](https://www.mconnectmedia.com/magento-security-audit), clean up and patch the store, or look after it month to month with our [Magento support services](https://www.mconnectmedia.com/magento-support-services). [Contact us](https://www.mconnectmedia.com/contact) for a quote.

Need the scan to cover more folders, send alerts to Slack or run your own signatures? Our [Magento module development](https://www.mconnectmedia.com/magento-module-development) team can build that.

## More free extensions from M-Connect Media

- Payflow Guard: [GitHub](https://github.com/mcsventures/magento2-payflow-guard), [product page](https://www.mconnectmedia.com/magento-2-payflow-guard.html)
- Store Health Check: [GitHub](https://github.com/mcsventures/magento2-store-health-check), [product page](https://www.mconnectmedia.com/magento-2-store-health-check.html)
- Admin Login Alert: [GitHub](https://github.com/mcsventures/magento2-admin-login-alert), [product page](https://www.mconnectmedia.com/magento-2-admin-login-alert.html)
- Security Headers: [GitHub](https://github.com/mcsventures/magento2-security-headers), [product page](https://www.mconnectmedia.com/magento-2-security-headers.html)
- CMS Script Watch: [GitHub](https://github.com/mcsventures/magento2-cms-script-watch), [product page](https://www.mconnectmedia.com/magento-2-cms-script-watch.html)
- Admin Account Alert: [GitHub](https://github.com/mcsventures/magento2-admin-account-alert), [product page](https://www.mconnectmedia.com/magento-2-admin-account-alert.html)

- CSP Report Collector: [GitHub](https://github.com/mcsventures/magento2-csp-report-collector) | [Product page](https://www.mconnectmedia.com/magento-2-csp-report-collector.html)

- Failed Payment Log: [GitHub](https://github.com/mcsventures/magento2-failed-payment-log) | [Product page](https://www.mconnectmedia.com/magento-2-failed-payment-log.html)

- Pending Order Cancel: [GitHub](https://github.com/mcsventures/magento2-pending-order-cancel) | [Product page](https://www.mconnectmedia.com/magento-2-pending-order-cancel.html)

- Email Log: [GitHub](https://github.com/mcsventures/magento2-email-log) | [Product page](https://www.mconnectmedia.com/magento-2-email-log.html)

- CMS Revision History: [GitHub](https://github.com/mcsventures/magento2-cms-revision-history) | [Product page](https://www.mconnectmedia.com/magento-2-cms-revision-history.html)

- Low Stock Digest: [GitHub](https://github.com/mcsventures/magento2-low-stock-digest) | [Product page](https://www.mconnectmedia.com/magento-2-low-stock-digest.html)

All our Magento 2 extensions: [https://www.mconnectmedia.com/magento-2-extensions.html](https://www.mconnectmedia.com/magento-2-extensions.html)

## License

MIT. See [LICENSE](LICENSE).

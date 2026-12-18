<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

/**
 * Decides whether one file looks like a webshell. Plain PHP, no Magento calls, so it is cheap to run per file.
 */
class FileInspector
{
    public const REASON_PHP_FILE = 'php_file';
    public const REASON_DOUBLE_EXTENSION = 'double_extension';
    public const REASON_USER_INI = 'user_ini';
    public const REASON_HTACCESS_PHP = 'htaccess_php';
    public const REASON_HTACCESS_UNKNOWN = 'htaccess_unknown';
    public const REASON_PHP_IN_IMAGE = 'php_in_image';

    public const SEVERITY_MEDIUM = 1;
    public const SEVERITY_HIGH = 2;

    private const CHUNK = 1048576;
    private const OVERLAP = 64;

    /** Extensions a web server may hand to PHP. */
    private const EXEC_EXTENSIONS = [
        'php', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps',
    ];

    private const IMAGE_EXTENSIONS = [
        'jpg', 'jpeg', 'jfif', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'avif', 'tif', 'tiff',
    ];

    /**
     * .htaccess files shipped by magento/magento2-base inside the default scan folders.
     * They are skipped unless someone added a directive that turns PHP on.
     */
    private const CORE_HTACCESS = [
        'pub/media/.htaccess',
        'pub/media/custom_options/.htaccess',
        'pub/media/customer/.htaccess',
        'pub/media/customer_address/.htaccess',
        'pub/media/downloadable/.htaccess',
        'pub/media/import/.htaccess',
        'pub/media/sitemap/.htaccess',
        'pub/media/theme_customization/.htaccess',
        'pub/static/.htaccess',
    ];

    /**
     * PHP open tag, short echo tag followed by code, or the phar stub marker.
     * "<?=" alone is three bytes and shows up by chance in binary image data, so it needs code after it.
     */
    private const CONTENT_PATTERN = '/<\?php|<\?=\s{0,8}(?:\$|[a-z_][a-z0-9_]{1,30}\s{0,4}\(|@|`)|__halt_compiler/i';

    private const HTACCESS_PATTERNS = [
        '/x-httpd-php/i',
        '/^\s*(?:AddHandler|SetHandler|AddType|ForceType)\s+\S*php/im',
        '/^\s*php_(?:flag|admin_flag)\s+engine\s+(?:on|1|true)\b/im',
        '/auto_(?:prepend|append)_file/i',
        '/^\s*Options\s[^\n]*\+ExecCGI/im',
        '/proxy:(?:fcgi|unix)/i',
    ];

    /**
     * @param string $absolutePath
     * @param string $relativePath path relative to the Magento root, forward slashes
     * @param int $size
     * @param int $maxImageBytes
     * @return array{reason: string, severity: int, detail: string}|null
     */
    public function inspect(string $absolutePath, string $relativePath, int $size, int $maxImageBytes): ?array
    {
        $name = strtolower(basename($relativePath));

        if ($name === '.user.ini') {
            $detail = '.user.ini can change PHP settings for this folder';
            $content = $this->readHead($absolutePath, 65536);
            if ($content !== null && preg_match('/auto_(?:prepend|append)_file/i', $content)) {
                $detail = '.user.ini sets auto_prepend_file or auto_append_file';
            }
            return $this->result(self::REASON_USER_INI, self::SEVERITY_HIGH, $detail);
        }

        if ($name === '.htaccess') {
            return $this->inspectHtaccess($absolutePath, $relativePath);
        }

        $parts = explode('.', $name);
        if (count($parts) < 2) {
            return null;
        }
        $extension = (string)array_pop($parts);
        array_shift($parts);

        if (in_array($extension, self::EXEC_EXTENSIONS, true)) {
            return $this->result(self::REASON_PHP_FILE, self::SEVERITY_HIGH, 'Executable extension .' . $extension);
        }
        foreach ($parts as $inner) {
            if (in_array($inner, self::EXEC_EXTENSIONS, true)) {
                return $this->result(
                    self::REASON_DOUBLE_EXTENSION,
                    self::SEVERITY_HIGH,
                    'Hidden extension .' . $inner . ' before .' . $extension
                );
            }
        }

        if ($size > 0 && in_array($extension, self::IMAGE_EXTENSIONS, true)) {
            $match = $this->searchContent($absolutePath, $maxImageBytes);
            if ($match !== null) {
                return $this->result(
                    self::REASON_PHP_IN_IMAGE,
                    self::SEVERITY_HIGH,
                    sprintf('PHP marker "%s" at byte %d of a .%s file', $match[0], $match[1], $extension)
                );
            }
        }
        return null;
    }

    /**
     * @return array{reason: string, severity: int, detail: string}|null
     */
    private function inspectHtaccess(string $absolutePath, string $relativePath): ?array
    {
        $content = $this->readHead($absolutePath, 262144);
        if ($content === null) {
            return $this->result(self::REASON_HTACCESS_UNKNOWN, self::SEVERITY_MEDIUM, '.htaccess could not be read');
        }
        foreach (self::HTACCESS_PATTERNS as $pattern) {
            if (preg_match($pattern, $content, $m)) {
                return $this->result(
                    self::REASON_HTACCESS_PHP,
                    self::SEVERITY_HIGH,
                    'Directive turns PHP or CGI on: ' . $this->clip(trim($m[0]), 120)
                );
            }
        }
        if (in_array($relativePath, self::CORE_HTACCESS, true)) {
            return null;
        }
        return $this->result(
            self::REASON_HTACCESS_UNKNOWN,
            self::SEVERITY_MEDIUM,
            '.htaccess that Magento does not ship in this folder'
        );
    }

    /**
     * @return array{0: string, 1: int}|null matched text and byte offset
     */
    private function searchContent(string $absolutePath, int $maxBytes): ?array
    {
        $handle = $this->openForRead($absolutePath);
        if ($handle === false) {
            return null;
        }
        try {
            $offset = 0;
            $tail = '';
            while ($offset < $maxBytes && !feof($handle)) {
                $length = (int)min(self::CHUNK, $maxBytes - $offset);
                $chunk = fread($handle, $length);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $buffer = $tail . $chunk;
                if (preg_match(self::CONTENT_PATTERN, $buffer, $m, PREG_OFFSET_CAPTURE)) {
                    $position = $offset - strlen($tail) + (int)$m[0][1];
                    $text = (string)preg_replace('/[^\x20-\x7e]/', '?', (string)$m[0][0]);
                    return [$this->clip($text, 40), $position];
                }
                $offset += strlen($chunk);
                $tail = substr($buffer, -self::OVERLAP);
            }
        } finally {
            fclose($handle);
        }
        return null;
    }

    private function readHead(string $absolutePath, int $bytes): ?string
    {
        $handle = $this->openForRead($absolutePath);
        if ($handle === false) {
            return null;
        }
        $content = fread($handle, $bytes);
        fclose($handle);
        return $content === false ? null : $content;
    }

    /**
     * @return resource|false
     */
    private function openForRead(string $absolutePath)
    {
        if (!is_readable($absolutePath)) {
            return false;
        }
        try {
            return fopen($absolutePath, 'rb');
        } catch (\Throwable $e) {
            return false;
        }
    }

    private function clip(string $value, int $length): string
    {
        return strlen($value) > $length ? substr($value, 0, $length) : $value;
    }

    /**
     * @return array{reason: string, severity: int, detail: string}
     */
    private function result(string $reason, int $severity, string $detail): array
    {
        return ['reason' => $reason, 'severity' => $severity, 'detail' => $detail];
    }
}

<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;

/**
 * Files on disk are not tied to a store view, so every value is read at default scope.
 */
class Config
{
    private const PREFIX = 'mconnect_media_webshell_guard/';
    private const XML_PATH_GENERAL_EMAIL = 'trans_email/ident_general/email';
    private const XML_PATH_SMTP_DISABLE = 'system/smtp/disable';
    private const DEFAULT_DIRECTORIES = [
        'pub/media',
        'pub/static',
        'var/import',
        'var/import_history',
        'var/importexport',
        'var/import_export',
    ];

    /** @var ScopeConfigInterface */
    private $scopeConfig;

    public function __construct(ScopeConfigInterface $scopeConfig)
    {
        $this->scopeConfig = $scopeConfig;
    }

    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'general/enabled');
    }

    public function isScanEnabled(): bool
    {
        return $this->isEnabled() && $this->scopeConfig->isSetFlag(self::PREFIX . 'scan/enabled');
    }

    public function isAlertEnabled(): bool
    {
        return $this->isEnabled() && $this->scopeConfig->isSetFlag(self::PREFIX . 'alert/enabled');
    }

    /**
     * Stores > Configuration > Advanced > System > Mail Sending Settings > Disable Email Communications.
     */
    public function isMailSendingDisabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_SMTP_DISABLE);
    }

    public function isQuarantineEnabled(): bool
    {
        return $this->isEnabled() && $this->scopeConfig->isSetFlag(self::PREFIX . 'quarantine/enabled');
    }

    /**
     * Root-relative folders, cleaned: forward slashes, no leading or trailing slash, no "..".
     *
     * @return string[]
     */
    public function getDirectories(): array
    {
        $list = $this->pathList('scan/directories');
        return $list ?: self::DEFAULT_DIRECTORIES;
    }

    /**
     * @return string[]
     */
    public function getExcludes(): array
    {
        return $this->pathList('scan/exclude');
    }

    public function getTimeBudget(): int
    {
        $value = (int)$this->value('scan/time_budget');
        if ($value < 5) {
            return 50;
        }
        return $value > 600 ? 600 : $value;
    }

    public function getMaxImageBytes(): int
    {
        $mb = (int)$this->value('scan/max_image_mb');
        if ($mb < 1) {
            $mb = 10;
        }
        return $mb * 1048576;
    }

    public function getRetentionDays(): int
    {
        $value = (int)$this->value('log/retention_days');
        return $value > 0 ? $value : 90;
    }

    public function getSenderIdentity(): string
    {
        $value = trim((string)$this->value('alert/sender'));
        return $value !== '' ? $value : 'general';
    }

    /**
     * @return string[]
     */
    public function getRecipients(): array
    {
        $result = [];
        foreach (explode(',', (string)$this->value('alert/recipients')) as $email) {
            $email = trim($email);
            if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $result[] = $email;
            }
        }
        if (!$result) {
            $fallback = trim((string)$this->scopeConfig->getValue(self::XML_PATH_GENERAL_EMAIL));
            if ($fallback !== '' && filter_var($fallback, FILTER_VALIDATE_EMAIL)) {
                $result[] = $fallback;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @return string[]
     */
    private function pathList(string $path): array
    {
        $result = [];
        $lines = preg_split('/[\r\n,]+/', (string)$this->value($path)) ?: [];
        foreach ($lines as $line) {
            $line = trim(str_replace('\\', '/', $line), " \t/");
            if ($line === '' || preg_match('#(^|/)\.\.(/|$)#', $line) || preg_match('#^[a-zA-Z]:#', $line)) {
                continue;
            }
            $line = (string)preg_replace('#/+#', '/', $line);
            $result[] = $line;
        }
        return array_values(array_unique($result));
    }

    /**
     * @return mixed
     */
    private function value(string $path)
    {
        return $this->scopeConfig->getValue(self::PREFIX . $path);
    }
}

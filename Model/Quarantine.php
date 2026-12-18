<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Framework\App\Filesystem\DirectoryList;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding as FindingResource;
use Psr\Log\LoggerInterface;

/**
 * Renames a flagged file in place to a name with no extension a web server maps to PHP, then chmod 000.
 * Never deletes anything.
 */
class Quarantine
{
    public const SUFFIX = '.mcwg-quarantine';

    /** @var Config */
    private $config;

    /** @var FindingResource */
    private $findingResource;

    /** @var DirectoryList */
    private $directoryList;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(
        Config $config,
        FindingResource $findingResource,
        DirectoryList $directoryList,
        LoggerInterface $logger
    ) {
        $this->config = $config;
        $this->findingResource = $findingResource;
        $this->directoryList = $directoryList;
        $this->logger = $logger;
    }

    /**
     * @return array{ok: bool, message: string}
     */
    public function quarantine(int $findingId): array
    {
        if (!$this->config->isQuarantineEnabled()) {
            return $this->fail('Quarantine is switched off in the module settings.');
        }
        $row = $this->findingResource->getById($findingId);
        if (!$row) {
            return $this->fail('Finding not found.');
        }
        $status = (int)$row['status'];
        if ($status !== FindingResource::STATUS_OPEN && $status !== FindingResource::STATUS_REVIEWED) {
            return $this->fail('Only open or reviewed findings can be quarantined.');
        }

        $relative = (string)$row['path'];
        if ($relative === '' || preg_match('#(^|/)\.\.(/|$)#', $relative) || !$this->isInsideScanFolder($relative)) {
            return $this->fail('The stored path is not inside a scanned folder.');
        }
        $root = rtrim(str_replace('\\', '/', (string)$this->directoryList->getRoot()), '/');
        $absolute = $root . '/' . $relative;
        if (is_link($absolute) || !is_file($absolute)) {
            $this->findingResource->setStatus([$findingId], FindingResource::STATUS_REMOVED);
            return $this->fail('The file is no longer there. The finding is now marked as removed.');
        }

        $safeName = str_replace('.', '_', basename($relative)) . '.' . time() . self::SUFFIX;
        $targetRelative = (dirname($relative) === '.' ? '' : dirname($relative) . '/') . $safeName;
        $target = $root . '/' . $targetRelative;
        if (file_exists($target)) {
            return $this->fail('A file with the quarantine name already exists. Try again in a second.');
        }
        try {
            $renamed = rename($absolute, $target);
        } catch (\Throwable $e) {
            $renamed = false;
        }
        if (!$renamed) {
            return $this->fail(
                'Could not rename the file. The web server user probably does not own it. Rename it from the shell instead.'
            );
        }
        try {
            $chmodOk = chmod($target, 0000);
        } catch (\Throwable $e) {
            $chmodOk = false;
        }

        $this->findingResource->updateRow($findingId, [
            'status' => FindingResource::STATUS_QUARANTINED,
            'quarantine_path' => substr($targetRelative, 0, 1024),
        ]);
        $this->logger->warning('File quarantined', ['from' => $relative, 'to' => $targetRelative, 'chmod' => $chmodOk]);

        $message = sprintf('Moved %s to %s.', $relative, $targetRelative);
        if (!$chmodOk) {
            $message .= ' The permissions could not be changed; run chmod 000 on it from the shell.';
        }
        return ['ok' => true, 'message' => $message];
    }

    private function isInsideScanFolder(string $relative): bool
    {
        foreach ($this->config->getDirectories() as $folder) {
            if (strpos($relative, $folder . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array{ok: bool, message: string}
     */
    private function fail(string $message): array
    {
        return ['ok' => false, 'message' => $message];
    }
}

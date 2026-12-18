<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\FlagManager;
use Magento\Framework\Lock\LockManagerInterface;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding as FindingResource;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun as ScanRunResource;
use Psr\Log\LoggerInterface;

/**
 * Walks the configured folders in a fixed order (byte order per folder, depth first) and inspects files.
 *
 * Incremental: only files whose change time (max of mtime and ctime) is newer than the start of the
 * last completed pass are opened. A run stops at its time budget and stores the last path it handled,
 * so the next run continues from there.
 */
class Scanner
{
    public const LOCK_NAME = 'mconnect_webshell_guard_scan';
    private const STATE_FLAG = 'mconnect_webshell_guard_scan_state';
    /** Seconds subtracted from the watermark, so files written while the last pass ran are not missed. */
    private const WATERMARK_SLACK = 600;
    private const RECHECK_LIMIT = 2000;
    private const ALERT_ROWS = 20;

    /** @var Config */
    private $config;

    /** @var FileInspector */
    private $inspector;

    /** @var FindingResource */
    private $findingResource;

    /** @var ScanRunResource */
    private $scanRunResource;

    /** @var AlertSender */
    private $alertSender;

    /** @var DirectoryList */
    private $directoryList;

    /** @var FlagManager */
    private $flagManager;

    /** @var LockManagerInterface */
    private $lockManager;

    /** @var LoggerInterface */
    private $logger;

    /** @var string */
    private $rootPath = '';

    /** @var string */
    private $cursor = '';

    /** @var string */
    private $lastPath = '';

    /** @var float */
    private $deadline = 0.0;

    /** @var int */
    private $watermark = 0;

    /** @var string[] */
    private $excludes = [];

    /** @var int */
    private $maxImageBytes = 0;

    /** @var array<string, int> */
    private $counters = [];

    public function __construct(
        Config $config,
        FileInspector $inspector,
        FindingResource $findingResource,
        ScanRunResource $scanRunResource,
        AlertSender $alertSender,
        DirectoryList $directoryList,
        FlagManager $flagManager,
        LockManagerInterface $lockManager,
        LoggerInterface $logger
    ) {
        $this->config = $config;
        $this->inspector = $inspector;
        $this->findingResource = $findingResource;
        $this->scanRunResource = $scanRunResource;
        $this->alertSender = $alertSender;
        $this->directoryList = $directoryList;
        $this->flagManager = $flagManager;
        $this->lockManager = $lockManager;
        $this->logger = $logger;
    }

    /**
     * @param string $runType one of the ScanRunResource::TYPE_* values
     * @param int $budgetSeconds 0 means no time limit
     * @param bool $full forget the watermark and open every file again
     * @return array{locked: bool, files_seen: int, files_checked: int, findings_new: int, removed: int,
     *     pass_completed: bool, message: string, run_id: int}
     */
    public function run(string $runType, int $budgetSeconds, bool $full = false): array
    {
        $summary = [
            'locked' => false,
            'files_seen' => 0,
            'files_checked' => 0,
            'findings_new' => 0,
            'removed' => 0,
            'pass_completed' => false,
            'message' => '',
            'run_id' => 0,
        ];
        $lock = self::acquireLock($this->lockManager, $this->logger);
        if ($lock === false) {
            $summary['locked'] = true;
            $summary['message'] = 'Another scan is running.';
            return $summary;
        }

        $runId = 0;
        try {
            $runId = $this->scanRunResource->start($runType);
            $summary['run_id'] = $runId;
            $summary = $this->doRun($summary, $budgetSeconds, $full);
            $this->sendAlert();
        } catch (\Throwable $e) {
            $summary['message'] = 'Scan failed: ' . $e->getMessage();
            $this->logger->error($summary['message']);
        } finally {
            if ($runId) {
                try {
                    $this->scanRunResource->finish($runId, [
                        'files_seen' => $summary['files_seen'],
                        'files_checked' => $summary['files_checked'],
                        'findings_new' => $summary['findings_new'],
                        'pass_completed' => $summary['pass_completed'] ? 1 : 0,
                        'message' => $summary['message'],
                    ]);
                } catch (\Throwable $e) {
                    $this->logger->error('Could not save the scan run: ' . $e->getMessage());
                }
            }
            if ($lock === true) {
                $this->lockManager->unlock(self::LOCK_NAME);
            }
        }
        return $summary;
    }

    /**
     * True when the lock was taken, false when another process holds it, null when the lock backend
     * refused to take a second lock on this connection (older releases did that during cron runs).
     */
    public static function acquireLock(LockManagerInterface $lockManager, LoggerInterface $logger): ?bool
    {
        try {
            return $lockManager->lock(self::LOCK_NAME, 0);
        } catch (\Throwable $e) {
            $logger->warning('Scan lock not available, running without it: ' . $e->getMessage());
            return null;
        }
    }

    /**
     * @param array<string, mixed> $summary
     * @return array<string, mixed>
     */
    private function doRun(array $summary, int $budgetSeconds, bool $full): array
    {
        $this->rootPath = rtrim(str_replace('\\', '/', (string)$this->directoryList->getRoot()), '/');
        $roots = $this->getRoots();
        $this->excludes = $this->config->getExcludes();
        $this->maxImageBytes = $this->config->getMaxImageBytes();
        $this->counters = ['files_seen' => 0, 'files_checked' => 0, 'findings_new' => 0];

        $rootsHash = hash('sha256', implode("\n", $roots) . '|' . implode("\n", $this->excludes));
        $state = $this->loadState();
        if ($full || $state['roots_hash'] !== $rootsHash) {
            $state = ['roots_hash' => $rootsHash, 'watermark' => 0, 'pass_start' => 0, 'root_index' => 0, 'cursor' => ''];
        }
        if ((int)$state['pass_start'] === 0) {
            $state['pass_start'] = time();
            $state['root_index'] = 0;
            $state['cursor'] = '';
        }

        $this->watermark = (int)$state['watermark'] > 0 ? (int)$state['watermark'] - self::WATERMARK_SLACK : 0;
        $this->deadline = $budgetSeconds > 0 ? microtime(true) + $budgetSeconds : 0.0;
        $this->cursor = (string)$state['cursor'];
        $this->lastPath = '';
        $missing = [];
        $finished = true;

        $count = count($roots);
        for ($i = (int)$state['root_index']; $i < $count; $i++) {
            $root = $roots[$i];
            $absolute = $this->rootPath . '/' . $root;
            if (!is_dir($absolute)) {
                $missing[] = $root;
                $this->cursor = '';
                continue;
            }
            if (!$this->walk($absolute, $root)) {
                $state['root_index'] = $i;
                $state['cursor'] = $this->lastPath !== '' ? $this->lastPath : $this->cursor;
                $finished = false;
                break;
            }
            $this->cursor = '';
        }

        if ($finished) {
            $state['watermark'] = (int)$state['pass_start'];
            $state['pass_start'] = 0;
            $state['root_index'] = 0;
            $state['cursor'] = '';
        }
        $this->saveState($state);

        $removed = $this->recheckOpenFindings();

        $summary['files_seen'] = $this->counters['files_seen'];
        $summary['files_checked'] = $this->counters['files_checked'];
        $summary['findings_new'] = $this->counters['findings_new'];
        $summary['removed'] = $removed;
        $summary['pass_completed'] = $finished;
        $message = $finished ? 'Full pass completed.' : 'Time budget reached; the next run continues from ' . $state['cursor'];
        if ($missing) {
            $message .= ' Folders not found: ' . implode(', ', $missing) . '.';
        }
        if ($removed) {
            $message .= ' ' . $removed . ' flagged file(s) no longer on disk.';
        }
        $summary['message'] = $message;
        return $summary;
    }

    /**
     * Returns false when the time budget ran out.
     */
    private function walk(string $absoluteDir, string $relativeDir): bool
    {
        $entries = false;
        if (is_readable($absoluteDir)) {
            try {
                $entries = scandir($absoluteDir, SCANDIR_SORT_NONE);
            } catch (\Throwable $e) {
                $entries = false;
            }
        }
        if ($entries === false) {
            $this->logger->warning('Folder not readable', ['path' => $relativeDir]);
            return true;
        }
        $entries = array_values(array_filter($entries, static function ($name) {
            return $name !== '.' && $name !== '..';
        }));
        sort($entries, SORT_STRING);

        foreach ($entries as $name) {
            $relative = $relativeDir . '/' . $name;
            $absolute = $absoluteDir . '/' . $name;

            if ($this->cursor !== '') {
                if ($relative === $this->cursor) {
                    $this->cursor = '';
                    continue;
                }
                $isAncestor = strpos($this->cursor, $relative . '/') === 0;
                if (!$isAncestor) {
                    if ($this->compareWalkOrder($relative, $this->cursor) < 0) {
                        continue;
                    }
                    $this->cursor = '';
                }
            }

            if ($this->isExcluded($relative)) {
                continue;
            }
            if (is_link($absolute) || !file_exists($absolute)) {
                continue;
            }
            try {
                $stat = lstat($absolute);
            } catch (\Throwable $e) {
                $stat = false;
            }
            if ($stat === false) {
                continue;
            }
            $mode = (int)$stat['mode'] & 0170000;
            if ($mode === 0040000) {
                if (!$this->walk($absolute, $relative)) {
                    return false;
                }
                continue;
            }
            if ($mode !== 0100000) {
                continue;
            }

            $this->counters['files_seen']++;
            $changed = max((int)$stat['mtime'], (int)$stat['ctime']);
            if ($changed >= $this->watermark) {
                $this->counters['files_checked']++;
                $this->checkFile($absolute, $relative, (int)$stat['size'], $changed);
            }
            $this->lastPath = $relative;

            if ($this->deadline > 0 && microtime(true) >= $this->deadline) {
                return false;
            }
        }
        return true;
    }

    private function checkFile(string $absolute, string $relative, int $size, int $changed): void
    {
        try {
            $result = $this->inspector->inspect($absolute, $relative, $size, $this->maxImageBytes);
            $pathHash = hash('sha256', $relative);
            if ($result === null) {
                $existing = $this->findingResource->getByPathHash($pathHash);
                if ($existing && (int)$existing['status'] === FindingResource::STATUS_OPEN) {
                    $this->findingResource->updateRow((int)$existing['finding_id'], [
                        'status' => FindingResource::STATUS_REMOVED,
                        'last_seen' => gmdate('Y-m-d H:i:s'),
                        'detail' => 'File changed and no longer matches',
                    ]);
                }
                return;
            }
            $this->recordFinding($absolute, $relative, $pathHash, $size, $changed, $result);
        } catch (\Throwable $e) {
            $this->logger->error('Could not check file: ' . $e->getMessage(), ['path' => $relative]);
        }
    }

    /**
     * @param array{reason: string, severity: int, detail: string} $result
     */
    private function recordFinding(
        string $absolute,
        string $relative,
        string $pathHash,
        int $size,
        int $changed,
        array $result
    ): void {
        $now = gmdate('Y-m-d H:i:s');
        $sha = '';
        if (is_readable($absolute)) {
            try {
                $sha = (string)hash_file('sha256', $absolute);
            } catch (\Throwable $e) {
                $sha = '';
            }
        }
        $data = [
            'path' => substr($relative, 0, 1024),
            'reason' => $result['reason'],
            'severity' => $result['severity'],
            'detail' => substr($result['detail'], 0, 255),
            'file_size' => $size,
            'file_mtime' => $changed,
            'sha256' => $sha,
            'last_seen' => $now,
        ];

        $existing = $this->findingResource->getByPathHash($pathHash);
        if (!$existing) {
            $data['path_hash'] = $pathHash;
            $data['status'] = FindingResource::STATUS_OPEN;
            $data['notified'] = 0;
            $data['first_seen'] = $now;
            $this->findingResource->insertRow($data);
            $this->counters['findings_new']++;
            $this->logger->warning('Suspicious file', ['path' => $relative, 'reason' => $result['reason']]);
            return;
        }

        $status = (int)$existing['status'];
        $reopen = $status === FindingResource::STATUS_REMOVED
            || $status === FindingResource::STATUS_QUARANTINED
            || ($status === FindingResource::STATUS_REVIEWED && (string)$existing['sha256'] !== $sha);
        if ($reopen) {
            $data['status'] = FindingResource::STATUS_OPEN;
            $data['notified'] = 0;
            $this->counters['findings_new']++;
            $this->logger->warning('Suspicious file is back or changed', ['path' => $relative]);
        }
        $this->findingResource->updateRow((int)$existing['finding_id'], $data);
    }

    /**
     * Marks open findings whose file is gone as removed.
     */
    private function recheckOpenFindings(): int
    {
        $removed = 0;
        $afterId = 0;
        $checked = 0;
        while ($checked < self::RECHECK_LIMIT) {
            $rows = $this->findingResource->fetchOpenAfter($afterId, 500);
            if (!$rows) {
                break;
            }
            $gone = [];
            foreach ($rows as $row) {
                $afterId = (int)$row['finding_id'];
                $checked++;
                if (!file_exists($this->rootPath . '/' . $row['path'])) {
                    $gone[] = $afterId;
                }
            }
            if ($gone) {
                $removed += $this->findingResource->setStatus($gone, FindingResource::STATUS_REMOVED);
            }
            if (count($rows) < 500) {
                break;
            }
        }
        return $removed;
    }

    private function sendAlert(): void
    {
        if (!$this->config->isAlertEnabled()) {
            return;
        }
        $total = $this->findingResource->countUnnotified();
        if ($total === 0) {
            return;
        }
        $rows = $this->findingResource->fetchUnnotified(self::ALERT_ROWS);
        if ($this->alertSender->sendFindings($rows, $total)) {
            $this->findingResource->markAllNotified();
        }
    }

    /**
     * Configured folders without duplicates and without folders that sit inside another listed folder.
     *
     * @return string[]
     */
    private function getRoots(): array
    {
        $roots = $this->config->getDirectories();
        $result = [];
        foreach ($roots as $root) {
            $nested = false;
            foreach ($roots as $other) {
                if ($other !== $root && strpos($root, $other . '/') === 0) {
                    $nested = true;
                    break;
                }
            }
            if (!$nested) {
                $result[] = $root;
            }
        }
        return array_values(array_unique($result));
    }

    private function isExcluded(string $relative): bool
    {
        foreach ($this->excludes as $exclude) {
            if ($relative === $exclude || strpos($relative, $exclude . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Depth-first order with byte-order sorting inside each folder, the same order walk() uses.
     */
    private function compareWalkOrder(string $a, string $b): int
    {
        $left = explode('/', $a);
        $right = explode('/', $b);
        $count = min(count($left), count($right));
        for ($i = 0; $i < $count; $i++) {
            $cmp = strcmp($left[$i], $right[$i]);
            if ($cmp !== 0) {
                return $cmp < 0 ? -1 : 1;
            }
        }
        return count($left) <=> count($right);
    }

    /**
     * @return array{roots_hash: string, watermark: int, pass_start: int, root_index: int, cursor: string}
     */
    private function loadState(): array
    {
        $default = ['roots_hash' => '', 'watermark' => 0, 'pass_start' => 0, 'root_index' => 0, 'cursor' => ''];
        $data = $this->flagManager->getFlagData(self::STATE_FLAG);
        if (!is_array($data)) {
            return $default;
        }
        return [
            'roots_hash' => (string)($data['roots_hash'] ?? ''),
            'watermark' => (int)($data['watermark'] ?? 0),
            'pass_start' => (int)($data['pass_start'] ?? 0),
            'root_index' => (int)($data['root_index'] ?? 0),
            'cursor' => (string)($data['cursor'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $state
     */
    private function saveState(array $state): void
    {
        $this->flagManager->saveFlag(self::STATE_FLAG, $state);
    }
}

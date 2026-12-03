<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Cron;

use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun;
use Psr\Log\LoggerInterface;

class Purge
{
    /** @var Config */
    private $config;

    /** @var Finding */
    private $findingResource;

    /** @var ScanRun */
    private $scanRunResource;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(Config $config, Finding $findingResource, ScanRun $scanRunResource, LoggerInterface $logger)
    {
        $this->config = $config;
        $this->findingResource = $findingResource;
        $this->scanRunResource = $scanRunResource;
        $this->logger = $logger;
    }

    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $beforeUtc = gmdate('Y-m-d H:i:s', time() - $this->config->getRetentionDays() * 86400);
            $findings = $this->findingResource->purge($beforeUtc);
            $runs = $this->scanRunResource->purge($beforeUtc);
            if ($findings || $runs) {
                $this->logger->info('Old history removed', ['findings' => $findings, 'runs' => $runs, 'before_utc' => $beforeUtc]);
            }
        } catch (\Throwable $e) {
            $this->logger->error('History cleanup failed: ' . $e->getMessage());
        }
    }
}

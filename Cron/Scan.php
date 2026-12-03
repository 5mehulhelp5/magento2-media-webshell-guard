<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Cron;

use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun;
use Mconnect\MediaWebshellGuard\Model\Scanner;
use Psr\Log\LoggerInterface;

class Scan
{
    /** @var Config */
    private $config;

    /** @var Scanner */
    private $scanner;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(Config $config, Scanner $scanner, LoggerInterface $logger)
    {
        $this->config = $config;
        $this->scanner = $scanner;
        $this->logger = $logger;
    }

    public function execute(): void
    {
        if (!$this->config->isScanEnabled()) {
            return;
        }
        try {
            $summary = $this->scanner->run(ScanRun::TYPE_CRON, $this->config->getTimeBudget());
            if ($summary['locked']) {
                $this->logger->info('Cron scan skipped: another scan is running');
            }
        } catch (\Throwable $e) {
            $this->logger->error('Cron scan failed: ' . $e->getMessage());
        }
    }
}

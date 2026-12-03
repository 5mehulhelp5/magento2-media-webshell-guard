<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

/**
 * All dates in mconnect_webshell_scan_run are UTC ("Y-m-d H:i:s"), written explicitly.
 */
class ScanRun extends AbstractDb
{
    public const TABLE = 'mconnect_webshell_scan_run';

    public const TYPE_CRON = 'cron';
    public const TYPE_CLI = 'cli';
    public const TYPE_ADMIN = 'admin';
    public const TYPE_SELFTEST = 'selftest';

    protected function _construct()
    {
        $this->_init(self::TABLE, 'run_id');
    }

    public function start(string $type): int
    {
        $connection = $this->getConnection();
        $connection->insert($this->getMainTable(), [
            'run_type' => $type,
            'started_at' => gmdate('Y-m-d H:i:s'),
        ]);
        return (int)$connection->lastInsertId($this->getMainTable());
    }

    /**
     * @param array<string, mixed> $data
     */
    public function finish(int $runId, array $data): void
    {
        $data['finished_at'] = gmdate('Y-m-d H:i:s');
        $this->getConnection()->update($this->getMainTable(), $data, ['run_id = ?' => $runId]);
    }

    /**
     * Latest run of the given types, or null.
     *
     * @param string[] $types
     * @return array<string, mixed>|null
     */
    public function getLatest(array $types): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()
                ->from($this->getMainTable())
                ->where('run_type IN (?)', $types)
                ->order('run_id DESC')
                ->limit(1)
        );
        return $row ?: null;
    }

    public function purge(string $beforeUtc, int $batchSize = 1000, int $maxBatches = 500): int
    {
        $connection = $this->getConnection();
        $table = $this->getMainTable();
        $deleted = 0;
        for ($i = 0; $i < $maxBatches; $i++) {
            $ids = $connection->fetchCol(
                $connection->select()
                    ->from($table, ['run_id'])
                    ->where('started_at < ?', $beforeUtc)
                    ->order('run_id ASC')
                    ->limit($batchSize)
            );
            if (!$ids) {
                break;
            }
            $deleted += (int)$connection->delete($table, ['run_id IN (?)' => $ids]);
            if (count($ids) < $batchSize) {
                break;
            }
        }
        return $deleted;
    }
}

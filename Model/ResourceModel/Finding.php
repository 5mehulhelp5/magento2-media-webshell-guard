<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model\ResourceModel;

use Magento\Framework\DB\Sql\Expression;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

/**
 * All dates in mconnect_webshell_finding are UTC ("Y-m-d H:i:s"), written explicitly.
 */
class Finding extends AbstractDb
{
    public const TABLE = 'mconnect_webshell_finding';

    public const STATUS_OPEN = 0;
    public const STATUS_REVIEWED = 1;
    public const STATUS_QUARANTINED = 2;
    public const STATUS_REMOVED = 3;

    protected function _construct()
    {
        $this->_init(self::TABLE, 'finding_id');
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getByPathHash(string $pathHash): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('path_hash = ?', $pathHash)->limit(1)
        );
        return $row ?: null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getById(int $findingId): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('finding_id = ?', $findingId)->limit(1)
        );
        return $row ?: null;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function insertRow(array $data): int
    {
        $this->getConnection()->insert($this->getMainTable(), $data);
        return (int)$this->getConnection()->lastInsertId($this->getMainTable());
    }

    /**
     * @param array<string, mixed> $data
     */
    public function updateRow(int $findingId, array $data): void
    {
        $this->getConnection()->update($this->getMainTable(), $data, ['finding_id = ?' => $findingId]);
    }

    /**
     * @param int[] $ids
     */
    public function setStatus(array $ids, int $status): int
    {
        if (!$ids) {
            return 0;
        }
        return (int)$this->getConnection()->update(
            $this->getMainTable(),
            ['status' => $status],
            ['finding_id IN (?)' => array_map('intval', $ids)]
        );
    }

    /**
     * Open findings not yet emailed, highest severity first.
     *
     * @return array<int, array<string, mixed>>
     */
    public function fetchUnnotified(int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable())
                ->where('notified = ?', 0)
                ->where('status = ?', self::STATUS_OPEN)
                ->order(['severity DESC', 'finding_id ASC'])
                ->limit($limit)
        );
    }

    public function countUnnotified(): int
    {
        $connection = $this->getConnection();
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), ['cnt' => new Expression('COUNT(*)')])
                ->where('notified = ?', 0)
                ->where('status = ?', self::STATUS_OPEN)
        );
    }

    public function markAllNotified(): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            ['notified' => 1],
            ['notified = ?' => 0, 'status = ?' => self::STATUS_OPEN]
        );
    }

    /**
     * Open findings with id greater than $afterId, for the "file still there?" check.
     *
     * @return array<int, array{finding_id: string, path: string}>
     */
    public function fetchOpenAfter(int $afterId, int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable(), ['finding_id', 'path'])
                ->where('status = ?', self::STATUS_OPEN)
                ->where('finding_id > ?', $afterId)
                ->order('finding_id ASC')
                ->limit($limit)
        );
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function fetchOpen(int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable())
                ->where('status = ?', self::STATUS_OPEN)
                ->order(['severity DESC', 'finding_id ASC'])
                ->limit($limit)
        );
    }

    public function countByStatus(int $status): int
    {
        $connection = $this->getConnection();
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), ['cnt' => new Expression('COUNT(*)')])
                ->where('status = ?', $status)
        );
    }

    /**
     * Delete reviewed and removed findings last seen before the cutoff, in batches.
     */
    public function purge(string $beforeUtc, int $batchSize = 1000, int $maxBatches = 500): int
    {
        $connection = $this->getConnection();
        $table = $this->getMainTable();
        $deleted = 0;
        for ($i = 0; $i < $maxBatches; $i++) {
            $ids = $connection->fetchCol(
                $connection->select()
                    ->from($table, ['finding_id'])
                    ->where('status IN (?)', [self::STATUS_REVIEWED, self::STATUS_REMOVED])
                    ->where('last_seen < ?', $beforeUtc)
                    ->order('finding_id ASC')
                    ->limit($batchSize)
            );
            if (!$ids) {
                break;
            }
            $deleted += (int)$connection->delete($table, ['finding_id IN (?)' => $ids]);
            if (count($ids) < $batchSize) {
                break;
            }
        }
        return $deleted;
    }
}

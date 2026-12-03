<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\ViewModel;

use Magento\Framework\App\RequestInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\FileInspector;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding\Collection;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding\CollectionFactory;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun;

class Findings implements ArgumentInterface
{
    public const PAGE_SIZE = 50;

    private const STATUS_FILTERS = [
        'open' => Finding::STATUS_OPEN,
        'reviewed' => Finding::STATUS_REVIEWED,
        'quarantined' => Finding::STATUS_QUARANTINED,
        'removed' => Finding::STATUS_REMOVED,
        'all' => null,
    ];

    private const REASON_LABELS = [
        FileInspector::REASON_PHP_FILE => 'PHP file',
        FileInspector::REASON_DOUBLE_EXTENSION => 'Hidden PHP extension',
        FileInspector::REASON_USER_INI => '.user.ini file',
        FileInspector::REASON_HTACCESS_PHP => '.htaccess turns PHP on',
        FileInspector::REASON_HTACCESS_UNKNOWN => 'Unexpected .htaccess',
        FileInspector::REASON_PHP_IN_IMAGE => 'PHP code inside image',
    ];

    /** @var CollectionFactory */
    private $collectionFactory;

    /** @var Finding */
    private $findingResource;

    /** @var ScanRun */
    private $scanRunResource;

    /** @var RequestInterface */
    private $request;

    /** @var UrlInterface */
    private $urlBuilder;

    /** @var TimezoneInterface */
    private $timezone;

    /** @var AuthorizationInterface */
    private $authorization;

    /** @var Config */
    private $config;

    /** @var Collection|null */
    private $collection;

    public function __construct(
        CollectionFactory $collectionFactory,
        Finding $findingResource,
        ScanRun $scanRunResource,
        RequestInterface $request,
        UrlInterface $urlBuilder,
        TimezoneInterface $timezone,
        AuthorizationInterface $authorization,
        Config $config
    ) {
        $this->collectionFactory = $collectionFactory;
        $this->findingResource = $findingResource;
        $this->scanRunResource = $scanRunResource;
        $this->request = $request;
        $this->urlBuilder = $urlBuilder;
        $this->timezone = $timezone;
        $this->authorization = $authorization;
        $this->config = $config;
    }

    public function isModuleEnabled(): bool
    {
        return $this->config->isEnabled();
    }

    public function isScanEnabled(): bool
    {
        return $this->config->isScanEnabled();
    }

    public function canRunActions(): bool
    {
        return $this->config->isEnabled() && $this->authorization->isAllowed('Mconnect_MediaWebshellGuard::actions');
    }

    public function canQuarantine(): bool
    {
        return $this->config->isQuarantineEnabled()
            && $this->authorization->isAllowed('Mconnect_MediaWebshellGuard::quarantine');
    }

    /**
     * @return array<string, string>
     */
    public function getStatusFilters(): array
    {
        return [
            'open' => (string)__('Open (%1)', $this->findingResource->countByStatus(Finding::STATUS_OPEN)),
            'reviewed' => (string)__('Reviewed'),
            'quarantined' => (string)__('Quarantined (%1)', $this->findingResource->countByStatus(Finding::STATUS_QUARANTINED)),
            'removed' => (string)__('Removed'),
            'all' => (string)__('All'),
        ];
    }

    public function getStatusFilter(): string
    {
        $value = (string)$this->request->getParam('status', 'open');
        return array_key_exists($value, self::STATUS_FILTERS) ? $value : 'open';
    }

    public function getCurrentPage(): int
    {
        $page = (int)$this->request->getParam('p', 1);
        $last = $this->getLastPage();
        if ($page < 1) {
            return 1;
        }
        return $page > $last ? $last : $page;
    }

    public function getTotal(): int
    {
        return (int)$this->getBaseCollection()->getSize();
    }

    public function getLastPage(): int
    {
        return max(1, (int)ceil($this->getTotal() / self::PAGE_SIZE));
    }

    public function getRows(): Collection
    {
        $collection = $this->getBaseCollection();
        $collection->setPageSize(self::PAGE_SIZE);
        $collection->setCurPage($this->getCurrentPage());
        return $collection;
    }

    public function getPageUrl(int $page, ?string $status = null): string
    {
        $status = $status === null ? $this->getStatusFilter() : $status;
        return $this->urlBuilder->getUrl('mconnect_webshell/findings/index', ['_query' => ['p' => $page, 'status' => $status]]);
    }

    public function getActionUrl(string $action): string
    {
        return $this->urlBuilder->getUrl('mconnect_webshell/findings/' . $action);
    }

    public function getConfigUrl(): string
    {
        return $this->urlBuilder->getUrl('adminhtml/system_config/edit', ['section' => 'mconnect_media_webshell_guard']);
    }

    public function getReasonLabel(string $reason): string
    {
        return isset(self::REASON_LABELS[$reason]) ? (string)__(self::REASON_LABELS[$reason]) : $reason;
    }

    public function getSeverityLabel(int $severity): string
    {
        return $severity === FileInspector::SEVERITY_HIGH ? (string)__('High') : (string)__('Medium');
    }

    public function getStatusLabel(int $status): string
    {
        switch ($status) {
            case Finding::STATUS_REVIEWED:
                return (string)__('Reviewed');
            case Finding::STATUS_QUARANTINED:
                return (string)__('Quarantined');
            case Finding::STATUS_REMOVED:
                return (string)__('Removed');
            default:
                return (string)__('Open');
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getLastScan(): ?array
    {
        return $this->scanRunResource->getLatest([ScanRun::TYPE_CRON, ScanRun::TYPE_CLI, ScanRun::TYPE_ADMIN]);
    }

    /**
     * @return array{time: string, probes: array<int, array<string, mixed>>}|null
     */
    public function getLastSelfTest(): ?array
    {
        $row = $this->scanRunResource->getLatest([ScanRun::TYPE_SELFTEST]);
        if (!$row) {
            return null;
        }
        $probes = json_decode((string)$row['message'], true);
        return [
            'time' => $this->formatDate((string)$row['started_at']),
            'probes' => is_array($probes) ? $probes : [],
        ];
    }

    public function formatDate(?string $utc): string
    {
        if (!$utc) {
            return '';
        }
        try {
            return (string)$this->timezone->formatDateTime(
                new \DateTime($utc, new \DateTimeZone('UTC')),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::MEDIUM
            );
        } catch (\Throwable $e) {
            return $utc . ' UTC';
        }
    }

    public function formatBytes(int $bytes): string
    {
        if ($bytes >= 1048576) {
            return sprintf('%.1f MB', $bytes / 1048576);
        }
        if ($bytes >= 1024) {
            return sprintf('%.1f KB', $bytes / 1024);
        }
        return $bytes . ' B';
    }

    private function getBaseCollection(): Collection
    {
        if ($this->collection === null) {
            $collection = $this->collectionFactory->create();
            $status = self::STATUS_FILTERS[$this->getStatusFilter()];
            if ($status !== null) {
                $collection->addFieldToFilter('status', $status);
            }
            $collection->setOrder('severity', Collection::SORT_ORDER_DESC);
            $collection->addOrder('last_seen', Collection::SORT_ORDER_DESC);
            $collection->addOrder('finding_id', Collection::SORT_ORDER_DESC);
            $this->collection = $collection;
        }
        return $this->collection;
    }
}

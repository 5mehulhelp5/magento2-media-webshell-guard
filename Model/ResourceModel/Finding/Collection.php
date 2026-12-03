<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding;

use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;
use Mconnect\MediaWebshellGuard\Model\Finding;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding as FindingResource;

class Collection extends AbstractCollection
{
    /**
     * @var string
     */
    protected $_idFieldName = 'finding_id';

    protected function _construct()
    {
        $this->_init(Finding::class, FindingResource::class);
    }
}

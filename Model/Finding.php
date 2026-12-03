<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Framework\Model\AbstractModel;

class Finding extends AbstractModel
{
    protected function _construct()
    {
        $this->_init(ResourceModel\Finding::class);
    }
}

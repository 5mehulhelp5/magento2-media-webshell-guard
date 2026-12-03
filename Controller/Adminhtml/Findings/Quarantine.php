<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\MediaWebshellGuard\Model\Quarantine as QuarantineService;

class Quarantine extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_MediaWebshellGuard::quarantine';

    /** @var QuarantineService */
    private $quarantine;

    public function __construct(Context $context, QuarantineService $quarantine)
    {
        parent::__construct($context);
        $this->quarantine = $quarantine;
    }

    public function execute(): ResultInterface
    {
        $id = (int)$this->getRequest()->getParam('id');
        $result = $this->quarantine->quarantine($id);
        if ($result['ok']) {
            $this->messageManager->addSuccessMessage($result['message']);
        } else {
            $this->messageManager->addErrorMessage($result['message']);
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

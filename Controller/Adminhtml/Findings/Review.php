<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding;

/**
 * Marks a finding as reviewed. Changes only the module's own table, never the file.
 */
class Review extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_MediaWebshellGuard::actions';

    /** @var Finding */
    private $findingResource;

    public function __construct(Context $context, Finding $findingResource)
    {
        parent::__construct($context);
        $this->findingResource = $findingResource;
    }

    public function execute(): ResultInterface
    {
        $id = (int)$this->getRequest()->getParam('id');
        $row = $id ? $this->findingResource->getById($id) : null;
        if (!$row || (int)$row['status'] !== Finding::STATUS_OPEN) {
            $this->messageManager->addErrorMessage(__('Only open findings can be marked as reviewed.'));
        } else {
            $this->findingResource->setStatus([$id], Finding::STATUS_REVIEWED);
            $this->messageManager->addSuccessMessage(
                __('Marked as reviewed: %1. It opens again if the file changes.', (string)$row['path'])
            );
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

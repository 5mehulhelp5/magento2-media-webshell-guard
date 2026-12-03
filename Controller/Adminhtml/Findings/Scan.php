<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun;
use Mconnect\MediaWebshellGuard\Model\Scanner;

/**
 * Runs one scan batch with a short time budget, so the admin request stays fast.
 */
class Scan extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_MediaWebshellGuard::actions';
    private const BUDGET_SECONDS = 20;

    /** @var Scanner */
    private $scanner;

    /** @var Config */
    private $config;

    public function __construct(Context $context, Scanner $scanner, Config $config)
    {
        parent::__construct($context);
        $this->scanner = $scanner;
        $this->config = $config;
    }

    public function execute(): ResultInterface
    {
        if (!$this->config->isEnabled()) {
            $this->messageManager->addErrorMessage(__('Media Webshell Guard is disabled in settings.'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $summary = $this->scanner->run(ScanRun::TYPE_ADMIN, self::BUDGET_SECONDS);
        if ($summary['locked']) {
            $this->messageManager->addErrorMessage(__('Another scan is running. Try again in a minute.'));
        } else {
            $this->messageManager->addSuccessMessage(__(
                'Scan batch done: %1 files seen, %2 opened, %3 new findings. %4',
                $summary['files_seen'],
                $summary['files_checked'],
                $summary['findings_new'],
                $summary['message']
            ));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\SelfTest as SelfTestService;

class SelfTest extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_MediaWebshellGuard::actions';

    /** @var SelfTestService */
    private $selfTest;

    /** @var Config */
    private $config;

    public function __construct(Context $context, SelfTestService $selfTest, Config $config)
    {
        parent::__construct($context);
        $this->selfTest = $selfTest;
        $this->config = $config;
    }

    public function execute(): ResultInterface
    {
        if (!$this->config->isEnabled()) {
            $this->messageManager->addErrorMessage(__('Media Webshell Guard is disabled in settings.'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $results = $this->selfTest->run(true);
        if ($results === null) {
            $this->messageManager->addErrorMessage(__('A scan is running. Try the self-test again in a minute.'));
        } else {
            $this->messageManager->addSuccessMessage(__('Self-test finished. The result is shown below.'));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

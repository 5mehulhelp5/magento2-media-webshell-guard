<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Backend\App\Area\FrontNameResolver;
use Magento\Framework\Escaper;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Store\Model\Store;
use Psr\Log\LoggerInterface;

class AlertSender
{
    public const TEMPLATE_ALERT = 'mconnect_media_webshell_guard_alert';

    /** @var TransportBuilder */
    private $transportBuilder;

    /** @var Config */
    private $config;

    /** @var Escaper */
    private $escaper;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(
        TransportBuilder $transportBuilder,
        Config $config,
        Escaper $escaper,
        LoggerInterface $logger
    ) {
        $this->transportBuilder = $transportBuilder;
        $this->config = $config;
        $this->escaper = $escaper;
        $this->logger = $logger;
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     * @param int $total
     * @return bool
     */
    public function sendFindings(array $rows, int $total): bool
    {
        if ($this->config->isMailSendingDisabled()) {
            $this->logger->warning('Alert email not sent: Disable Email Communications is set to Yes. It is sent after mail is switched back on.');
            return false;
        }
        $recipients = $this->config->getRecipients();
        if (!$recipients) {
            $this->logger->warning('No alert recipient configured and no General Contact email set');
            return false;
        }

        $lines = [];
        foreach ($rows as $row) {
            $lines[] = '<tr>'
                . '<td>' . $this->escaper->escapeHtml((int)$row['severity'] === FileInspector::SEVERITY_HIGH ? 'High' : 'Medium') . '</td>'
                . '<td>' . $this->escaper->escapeHtml((string)$row['path']) . '</td>'
                . '<td>' . $this->escaper->escapeHtml((string)$row['detail']) . '</td>'
                . '<td>' . $this->escaper->escapeHtml((string)$row['file_size']) . '</td>'
                . '<td>' . $this->escaper->escapeHtml((string)$row['first_seen']) . ' UTC</td>'
                . '</tr>';
        }
        $more = $total > count($rows) ? (string)($total - count($rows)) : '';

        try {
            $this->transportBuilder
                ->setTemplateIdentifier(self::TEMPLATE_ALERT)
                ->setTemplateOptions([
                    'area' => FrontNameResolver::AREA_CODE,
                    'store' => Store::DEFAULT_STORE_ID,
                ])
                ->setTemplateVars([
                    'total' => (string)$total,
                    'rows_html' => implode("\n", $lines),
                    'more' => $more,
                ])
                ->setFromByScope($this->config->getSenderIdentity(), Store::DEFAULT_STORE_ID);
            foreach ($recipients as $email) {
                $this->transportBuilder->addTo($email);
            }
            $this->transportBuilder->getTransport()->sendMessage();
            $this->logger->info('Alert email sent', ['findings' => $total, 'to' => implode(',', $recipients)]);
            return true;
        } catch (\Throwable $e) {
            $this->logger->error('Alert email failed: ' . $e->getMessage());
            return false;
        }
    }
}

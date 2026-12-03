<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Model;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Filesystem;
use Magento\Framework\HTTP\Client\CurlFactory;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun as ScanRunResource;
use Psr\Log\LoggerInterface;

/**
 * Writes harmless probe files into pub/media, requests them through the store's own media URL
 * and reports whether the web server refused, showed the source, or ran the PHP. Probes are always deleted.
 */
class SelfTest
{
    public const RESULT_EXECUTED = 'executed';
    public const RESULT_SOURCE_SHOWN = 'source_shown';
    public const RESULT_READABLE = 'readable';
    public const RESULT_DENIED = 'denied';
    public const RESULT_UNCLEAR = 'unclear';
    public const RESULT_ERROR = 'error';

    public const VERDICT_PASS = 'pass';
    public const VERDICT_WARN = 'warn';
    public const VERDICT_FAIL = 'fail';
    public const VERDICT_UNKNOWN = 'unknown';

    private const SOURCE_MARK = 'MCWG_PROBE_SOURCE';
    private const TEXT_MARK = 'MCWG_PROBE_TEXT';
    private const EXEC_MARK = 'mcwg-selftest-executed-42';
    private const TIMEOUT = 10;

    /** @var Filesystem */
    private $filesystem;

    /** @var StoreManagerInterface */
    private $storeManager;

    /** @var CurlFactory */
    private $curlFactory;

    /** @var LockManagerInterface */
    private $lockManager;

    /** @var ScanRunResource */
    private $scanRunResource;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(
        Filesystem $filesystem,
        StoreManagerInterface $storeManager,
        CurlFactory $curlFactory,
        LockManagerInterface $lockManager,
        ScanRunResource $scanRunResource,
        LoggerInterface $logger
    ) {
        $this->filesystem = $filesystem;
        $this->storeManager = $storeManager;
        $this->curlFactory = $curlFactory;
        $this->lockManager = $lockManager;
        $this->scanRunResource = $scanRunResource;
        $this->logger = $logger;
    }

    /**
     * @param bool $verifySsl
     * @return array<int, array{label: string, url: string, http_status: int, result: string,
     *     verdict: string, note: string}>|null null when a scan holds the lock
     */
    public function run(bool $verifySsl = true): ?array
    {
        $lock = Scanner::acquireLock($this->lockManager, $this->logger);
        if ($lock === false) {
            return null;
        }
        $results = [];
        $runId = 0;
        try {
            $runId = $this->scanRunResource->start(ScanRunResource::TYPE_SELFTEST);
            $mediaUrl = $this->getMediaUrl();
            $token = bin2hex(random_bytes(8));
            $probes = [
                [
                    'label' => 'PHP file in pub/media/custom_options/',
                    'folder' => 'custom_options',
                    'file' => 'mconnect-wsg-probe-' . $token . '.php',
                    'kind' => 'php',
                    'strict' => true,
                ],
                [
                    'label' => 'Text file in pub/media/custom_options/',
                    'folder' => 'custom_options',
                    'file' => 'mconnect-wsg-probe-' . $token . '.txt',
                    'kind' => 'txt',
                    'strict' => true,
                ],
                [
                    'label' => 'PHP file in pub/media/',
                    'folder' => '',
                    'file' => 'mconnect-wsg-probe-' . $token . '.php',
                    'kind' => 'php',
                    'strict' => false,
                ],
            ];
            foreach ($probes as $probe) {
                $results[] = $this->runProbe($probe, $mediaUrl, $verifySsl);
            }
        } catch (\Throwable $e) {
            $this->logger->error('Self-test failed: ' . $e->getMessage());
            $results[] = [
                'label' => 'Self-test',
                'url' => '',
                'http_status' => 0,
                'result' => self::RESULT_ERROR,
                'verdict' => self::VERDICT_UNKNOWN,
                'note' => $e->getMessage(),
            ];
        } finally {
            if ($runId) {
                try {
                    $this->scanRunResource->finish($runId, [
                        'message' => (string)json_encode($results, JSON_UNESCAPED_SLASHES),
                    ]);
                } catch (\Throwable $e) {
                    $this->logger->error('Could not save the self-test run: ' . $e->getMessage());
                }
            }
            if ($lock === true) {
                $this->lockManager->unlock(Scanner::LOCK_NAME);
            }
        }
        return $results;
    }

    /**
     * @param array{label: string, folder: string, file: string, kind: string, strict: bool} $probe
     * @return array{label: string, url: string, http_status: int, result: string, verdict: string, note: string}
     */
    private function runProbe(array $probe, string $mediaUrl, bool $verifySsl): array
    {
        $media = $this->filesystem->getDirectoryWrite(DirectoryList::MEDIA);
        $relative = ($probe['folder'] !== '' ? $probe['folder'] . '/' : '') . $probe['file'];
        $folderExisted = $probe['folder'] === '' || $media->isExist($probe['folder']);
        $url = $mediaUrl . $relative;
        $out = [
            'label' => $probe['label'],
            'url' => $url,
            'http_status' => 0,
            'result' => self::RESULT_ERROR,
            'verdict' => self::VERDICT_UNKNOWN,
            'note' => '',
        ];

        $content = $probe['kind'] === 'php'
            ? "<?php\n/* " . self::SOURCE_MARK . " harmless probe from Mconnect Media Webshell Guard */\n"
                . "echo 'mcwg-selftest-' . 'executed-' . (6 * 7);\n"
            : self::TEXT_MARK . " harmless probe from Mconnect Media Webshell Guard\n";

        try {
            $media->writeFile($relative, $content);
            $media->changePermissions($relative, 0644);

            $curl = $this->curlFactory->create();
            $curl->setTimeout(self::TIMEOUT);
            $curl->setOption(CURLOPT_FOLLOWLOCATION, false);
            if (!$verifySsl) {
                $curl->setOption(CURLOPT_SSL_VERIFYPEER, false);
                $curl->setOption(CURLOPT_SSL_VERIFYHOST, 0);
            }
            $curl->get($url);
            $status = (int)$curl->getStatus();
            $body = (string)$curl->getBody();
            $out['http_status'] = $status;
            $out = $this->classify($out, $probe, $status, $body);
        } catch (\Throwable $e) {
            $out['note'] = 'Request failed: ' . $e->getMessage();
        } finally {
            try {
                if ($media->isExist($relative)) {
                    $media->delete($relative);
                }
                if (!$folderExisted && $media->isExist($probe['folder']) && !$media->read($probe['folder'])) {
                    $media->delete($probe['folder']);
                }
            } catch (\Throwable $e) {
                $out['note'] .= ' Could not delete the probe file pub/media/' . $relative . ', remove it by hand.';
                $this->logger->error('Could not delete probe file', ['path' => $relative, 'error' => $e->getMessage()]);
            }
        }
        return $out;
    }

    /**
     * @param array{label: string, url: string, http_status: int, result: string, verdict: string, note: string} $out
     * @param array{label: string, folder: string, file: string, kind: string, strict: bool} $probe
     * @return array{label: string, url: string, http_status: int, result: string, verdict: string, note: string}
     */
    private function classify(array $out, array $probe, int $status, string $body): array
    {
        if ($probe['kind'] === 'php' && strpos($body, self::EXEC_MARK) !== false) {
            $out['result'] = self::RESULT_EXECUTED;
            $out['verdict'] = self::VERDICT_FAIL;
            $out['note'] = 'The web server ran PHP from this folder. An uploaded webshell here would work. Fix the web server rules now.';
            return $out;
        }
        if ($status === 200 && $probe['kind'] === 'php' && strpos($body, self::SOURCE_MARK) !== false) {
            $out['result'] = self::RESULT_SOURCE_SHOWN;
            $out['verdict'] = $probe['strict'] ? self::VERDICT_WARN : self::VERDICT_PASS;
            $out['note'] = $probe['strict']
                ? 'PHP did not run, but the folder is readable over HTTP. Magento ships a deny rule for it; your server is not using it.'
                : 'PHP did not run; the file was sent as plain text.';
            return $out;
        }
        if ($status === 200 && $probe['kind'] === 'txt' && strpos($body, self::TEXT_MARK) !== false) {
            $out['result'] = self::RESULT_READABLE;
            $out['verdict'] = self::VERDICT_WARN;
            $out['note'] = 'Files in this folder can be downloaded by anyone. Magento ships a deny rule for it; your server is not using it.';
            return $out;
        }
        if ($status >= 400 && $status < 500) {
            $out['result'] = self::RESULT_DENIED;
            $out['verdict'] = self::VERDICT_PASS;
            $out['note'] = 'The web server refused the request.';
            return $out;
        }
        if ($status >= 300 && $status < 400) {
            $out['result'] = self::RESULT_UNCLEAR;
            $out['verdict'] = self::VERDICT_UNKNOWN;
            $out['note'] = 'Redirect. Check that the media base URL in Stores > Configuration > General > Web is the final URL.';
            return $out;
        }
        $out['result'] = self::RESULT_UNCLEAR;
        $out['verdict'] = self::VERDICT_UNKNOWN;
        $out['note'] = 'The answer did not contain the probe. A CDN, cache or error page may have answered.';
        return $out;
    }

    private function getMediaUrl(): string
    {
        $store = $this->storeManager->getDefaultStoreView();
        if ($store === null) {
            $store = $this->storeManager->getStore();
        }
        return rtrim((string)$store->getBaseUrl(UrlInterface::URL_TYPE_MEDIA), '/') . '/';
    }
}

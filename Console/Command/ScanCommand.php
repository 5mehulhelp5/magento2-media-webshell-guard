<?php
declare(strict_types=1);

namespace Mconnect\MediaWebshellGuard\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\Console\Cli;
use Mconnect\MediaWebshellGuard\Model\Config;
use Mconnect\MediaWebshellGuard\Model\FileInspector;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\Finding;
use Mconnect\MediaWebshellGuard\Model\ResourceModel\ScanRun;
use Mconnect\MediaWebshellGuard\Model\Scanner;
use Mconnect\MediaWebshellGuard\Model\SelfTest;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento mconnect:webshell:scan [--full] [--list] [--self-test [--insecure]] [--format=table|json]
 *
 * Exit code 1 when open findings exist or a self-test probe failed, 0 otherwise.
 */
class ScanCommand extends Command
{
    private const OPTION_FULL = 'full';
    private const OPTION_LIST = 'list';
    private const OPTION_SELF_TEST = 'self-test';
    private const OPTION_INSECURE = 'insecure';
    private const OPTION_FORMAT = 'format';

    /** @var Scanner */
    private $scanner;

    /** @var SelfTest */
    private $selfTest;

    /** @var Finding */
    private $findingResource;

    /** @var Config */
    private $config;

    /** @var State */
    private $appState;

    public function __construct(
        Scanner $scanner,
        SelfTest $selfTest,
        Finding $findingResource,
        Config $config,
        State $appState,
        ?string $name = null
    ) {
        $this->scanner = $scanner;
        $this->selfTest = $selfTest;
        $this->findingResource = $findingResource;
        $this->config = $config;
        $this->appState = $appState;
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('mconnect:webshell:scan')
            ->setDescription('Scan pub/media, pub/static and var/import folders for PHP webshells, or test the web server.')
            ->addOption(self::OPTION_FULL, null, InputOption::VALUE_NONE, 'Open every file again, not only files changed since the last full pass')
            ->addOption(self::OPTION_LIST, null, InputOption::VALUE_NONE, 'Only list open findings, do not scan')
            ->addOption(self::OPTION_SELF_TEST, null, InputOption::VALUE_NONE, 'Only run the web server self-test')
            ->addOption(self::OPTION_INSECURE, null, InputOption::VALUE_NONE, 'Self-test: do not verify the SSL certificate')
            ->addOption(self::OPTION_FORMAT, null, InputOption::VALUE_REQUIRED, 'Output format: table or json', 'table');
        parent::configure();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = strtolower((string)$input->getOption(self::OPTION_FORMAT));
        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>Unknown format "' . $format . '". Use table or json.</error>');
            return Cli::RETURN_FAILURE;
        }
        try {
            $this->appState->setAreaCode(Area::AREA_ADMINHTML);
        } catch (\Throwable $e) {
            // Area already set.
        }

        if ($input->getOption(self::OPTION_SELF_TEST)) {
            return $this->runSelfTest($output, $format, !$input->getOption(self::OPTION_INSECURE));
        }

        $summary = null;
        if (!$input->getOption(self::OPTION_LIST)) {
            if (!$this->config->isEnabled() && $format === 'table') {
                $output->writeln('<comment>The module is disabled in settings. Scanning anyway because you asked; no email is sent.</comment>');
            }
            $summary = $this->scanner->run(ScanRun::TYPE_CLI, 0, (bool)$input->getOption(self::OPTION_FULL));
            if ($summary['locked']) {
                $output->writeln('<error>Another scan is running. Try again later.</error>');
                return Cli::RETURN_FAILURE;
            }
        }

        $open = $this->findingResource->fetchOpen(1000);
        if ($format === 'json') {
            $output->writeln((string)json_encode(
                ['summary' => $summary, 'open_findings' => $open],
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
            ));
            return $open ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
        }

        if ($summary !== null) {
            $output->writeln(sprintf(
                'Files seen: %d  Files opened: %d  New findings: %d  Gone from disk: %d',
                $summary['files_seen'],
                $summary['files_checked'],
                $summary['findings_new'],
                $summary['removed']
            ));
            $output->writeln((string)$summary['message']);
        }
        if (!$open) {
            $output->writeln('<info>No open findings.</info>');
            return Cli::RETURN_SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['ID', 'Severity', 'Reason', 'Path', 'Detail']);
        foreach ($open as $row) {
            $table->addRow([
                $row['finding_id'],
                (int)$row['severity'] === FileInspector::SEVERITY_HIGH ? '<error>HIGH</error>' : '<comment>MEDIUM</comment>',
                $row['reason'],
                wordwrap((string)$row['path'], 70, "\n", true),
                wordwrap((string)$row['detail'], 50, "\n", true),
            ]);
        }
        $table->render();
        $output->writeln(sprintf('%d open finding(s). Review them in System > Tools > Media Webshell Guard.', count($open)));
        return Cli::RETURN_FAILURE;
    }

    private function runSelfTest(OutputInterface $output, string $format, bool $verifySsl): int
    {
        $results = $this->selfTest->run($verifySsl);
        if ($results === null) {
            $output->writeln('<error>A scan is running. Try the self-test again later.</error>');
            return Cli::RETURN_FAILURE;
        }
        $failed = false;
        foreach ($results as $row) {
            if ($row['verdict'] === SelfTest::VERDICT_FAIL) {
                $failed = true;
            }
        }
        if ($format === 'json') {
            $output->writeln((string)json_encode($results, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            return $failed ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['Verdict', 'Probe', 'HTTP', 'Result', 'Note']);
        foreach ($results as $row) {
            $table->addRow([
                $this->formatVerdict($row['verdict']),
                $row['label'],
                (string)$row['http_status'],
                $row['result'],
                wordwrap($row['note'], 60, "\n", true),
            ]);
        }
        $table->render();
        return $failed ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }

    private function formatVerdict(string $verdict): string
    {
        if ($verdict === SelfTest::VERDICT_FAIL) {
            return '<error>FAIL</error>';
        }
        if ($verdict === SelfTest::VERDICT_WARN) {
            return '<comment>WARN</comment>';
        }
        if ($verdict === SelfTest::VERDICT_PASS) {
            return '<info>PASS</info>';
        }
        return 'UNKNOWN';
    }
}

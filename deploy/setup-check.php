<?php
/**
 * KeroGuard v2.0 - Diagnóstico de Entorno de Hosting Compartido (setup-check.php)
 *
 * Sintaxis deliberadamente retrocompatible con PHP 7.4+ (sin match, enums,
 * readonly, |>, etc.) para diagnosticar entornos < PHP 8.6 sin Parse Error.
 *
 * Seguridad:
 * - Requiere token de instalación único vía variable de entorno KEROGUARD_SETUP_TOKEN
 *   (o constante KEROGUARD_SETUP_TOKEN) pasado por cabecera X-KG-Setup-Token o ?token=.
 * - Crea un archivo `.lock` tras completarse y rechaza ejecuciones posteriores
 *   (no depende de unlink(__FILE__)).
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$lockFile = __DIR__ . '/setup-check.lock';
if (is_file($lockFile)) {
    http_response_code(410);
    echo json_encode(array(
        'status' => 'locked',
        'message' => 'setup-check.php ya fue ejecutado y bloqueado mediante setup-check.lock.',
    ));
    exit;
}

$expectedToken = getenv('KEROGUARD_SETUP_TOKEN');
if ($expectedToken === false || $expectedToken === '') {
    if (defined('KEROGUARD_SETUP_TOKEN')) {
        $expectedToken = (string) constant('KEROGUARD_SETUP_TOKEN');
    } else {
        $expectedToken = '';
    }
}

$providedToken = '';
if (isset($_SERVER['HTTP_X_KG_SETUP_TOKEN']) && is_string($_SERVER['HTTP_X_KG_SETUP_TOKEN'])) {
    $providedToken = $_SERVER['HTTP_X_KG_SETUP_TOKEN'];
} elseif (isset($_GET['token']) && is_string($_GET['token'])) {
    $providedToken = $_GET['token'];
}

if ($expectedToken === '' || !hash_equals($expectedToken, $providedToken)) {
    http_response_code(403);
    echo json_encode(array(
        'status' => 'forbidden',
        'message' => 'Configura KEROGUARD_SETUP_TOKEN y envía el token para ejecutar el diagnóstico.',
    ));
    exit;
}

$phpOk = version_compare(PHP_VERSION, '8.6.0', '>=');
$sodiumOk = extension_loaded('sodium');
$jsonOk = extension_loaded('json');
$pdoSqliteOk = extension_loaded('pdo_sqlite');

$dataDir = getenv('KEROGUARD_DATA_DIR');
if ($dataDir === false || $dataDir === '') {
    $dataDir = dirname(__DIR__) . '/keroguard-data';
}

$dataDirWritable = false;
if (!is_dir($dataDir)) {
    @mkdir($dataDir, 0700, true);
}
if (is_dir($dataDir) && is_writable($dataDir)) {
    $dataDirWritable = true;
}

/**
 * Prueba real de bloqueo flock() entre dos descriptores independientes
 * (y subproceso PHP si proc_open está habilitado).
 */
function kg_test_flock($dir)
{
    $probeFile = rtrim($dir, '/\\') . '/.kg_flock_probe';
    $h1 = @fopen($probeFile, 'c+');
    if ($h1 === false) {
        return array('ok' => false, 'mode' => 'fopen_failed');
    }

    $locked1 = flock($h1, LOCK_EX | LOCK_NB);
    if (!$locked1) {
        fclose($h1);
        return array('ok' => false, 'mode' => 'initial_lock_failed');
    }

    $conflictDetected = false;
    $mode = 'dual_handle';

    if (function_exists('proc_open') && defined('PHP_BINARY') && PHP_BINARY !== '') {
        $code = '$f=@fopen($argv[1],"c+"); if(!$f){exit(2);} $ok=flock($f,LOCK_EX|LOCK_NB); fclose($f); exit($ok?10:20);';
        $cmd = escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' ' . escapeshellarg($probeFile);
        $spec = array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        );
        $proc = @proc_open($cmd, $spec, $pipes);
        if (is_resource($proc)) {
            fclose($pipes[0]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exitCode = proc_close($proc);
            if ($exitCode === 20) {
                $conflictDetected = true;
                $mode = 'multi_process';
            } elseif ($exitCode === 10) {
                $conflictDetected = false;
                $mode = 'multi_process_broken_lock';
            }
        }
    }

    if ($mode === 'dual_handle') {
        $h2 = @fopen($probeFile, 'c+');
        if ($h2 !== false) {
            $locked2 = flock($h2, LOCK_EX | LOCK_NB);
            $conflictDetected = !$locked2;
            if ($locked2) {
                flock($h2, LOCK_UN);
            }
            fclose($h2);
        }
    }

    flock($h1, LOCK_UN);
    fclose($h1);
    @unlink($probeFile);

    return array('ok' => $conflictDetected, 'mode' => $mode);
}

$flockResult = $dataDirWritable ? kg_test_flock($dataDir) : array('ok' => false, 'mode' => 'data_dir_not_writable');

$allReady = $phpOk && $sodiumOk && $jsonOk && $dataDirWritable && ($pdoSqliteOk || $flockResult['ok']);

$lockWritten = @file_put_contents($lockFile, 'locked_at=' . gmdate('c') . "\n", LOCK_EX) !== false;

echo json_encode(array(
    'status' => $allReady ? 'ready' : 'action_required',
    'php_version_ok' => $phpOk,
    'php_hint' => $phpOk ? null : 'Habilita PHP 8.6+ en cPanel (MultiPHP Manager) o Plesk para el núcleo KeroGuard.',
    'extensions' => array(
        'sodium' => $sodiumOk,
        'json' => $jsonOk,
        'pdo_sqlite' => $pdoSqliteOk,
    ),
    'data_dir_outside_webroot_writable' => $dataDirWritable,
    'flock_test' => $flockResult,
    'locked_after_run' => $lockWritten,
), JSON_PRETTY_PRINT);

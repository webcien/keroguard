<?php

declare(strict_types=1);

/**
 * KeroGuard v1.0.0 - Micro-panel administrativo opcional (DESACTIVADO por defecto).
 *
 * Activar explícitamente definiendo:
 *   KEROGUARD_ADMIN_PANEL_ENABLED=1
 *   KEROGUARD_ADMIN_KEY=<clave_aleatoria_larga>
 */

$rootDir = dirname(__DIR__, 2);
$autoload = is_file($rootDir . '/packages/server-php/vendor/autoload.php')
    ? $rootDir . '/packages/server-php/vendor/autoload.php'
    : $rootDir . '/keroguard-core/autoload.php';

if (!is_file($autoload)) {
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    echo '{"v":1,"error":"server_not_initialized"}';
    exit;
}
require_once $autoload;

use KeroGuard\Http\AdminPanelHandler;
use KeroGuard\Protocol;
use KeroGuard\Storage\ShadowStatsStore;
use KeroGuard\Storage\SqliteTenantRegistryStore;

$dataDir = getenv('KEROGUARD_DATA_DIR');
if (!is_string($dataDir) || $dataDir === '') {
    $dataDir = $rootDir . '/keroguard-data';
}

$enabled = getenv('KEROGUARD_ADMIN_PANEL_ENABLED') === '1';
$adminKey = getenv('KEROGUARD_ADMIN_KEY');
$authHeader = match (true) {
    isset($_SERVER['HTTP_AUTHORIZATION']) && is_string($_SERVER['HTTP_AUTHORIZATION']) => $_SERVER['HTTP_AUTHORIZATION'],
    isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION']) && is_string($_SERVER['REDIRECT_HTTP_AUTHORIZATION']) => $_SERVER['REDIRECT_HTTP_AUTHORIZATION'],
    default => null,
};

$handler = new AdminPanelHandler(
    enabled: $enabled,
    adminKey: is_string($adminKey) ? $adminKey : '',
    registryStore: new SqliteTenantRegistryStore($dataDir . '/sqlite'),
    shadowStats: new ShadowStatsStore($dataDir . '/sqlite'),
);

$method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET';
$siteFilter = isset($_GET['site']) && is_string($_GET['site']) ? $_GET['site'] : null;
$rawBody = (string) file_get_contents('php://input', false, null, 0, Protocol::MAX_PAYLOAD_BYTES + 1);

$res = $handler->handle($method, $authHeader, $rawBody, $siteFilter);
http_response_code($res->statusCode);
header('Content-Type: application/json; charset=utf-8');
foreach ($res->headers as $name => $value) {
    header($name . ': ' . $value);
}
if ($res->body !== null) {
    echo json_encode($res->body, JSON_THROW_ON_ERROR);
}

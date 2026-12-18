<?php

declare(strict_types=1);

/**
 * KeroGuard v2.0 - Front Controller HTTP (PHP 8.6+)
 * Fase 1 (v0.1 MVP): /kg/challenge, /kg/verify (cero oráculos), /kg/siteverify y /kg/health.
 *
 * Claves maestras y bases SQLite residen SIEMPRE fuera de `public/` (`../keroguard-data/`).
 */

$rootDir = dirname(__DIR__, 2);
$autoload = is_file($rootDir . '/packages/server-php/vendor/autoload.php')
    ? $rootDir . '/packages/server-php/vendor/autoload.php'
    : $rootDir . '/keroguard-core/autoload.php';
if (!is_file($autoload)) {
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo '{"v":1,"error":"server_not_initialized"}';
    exit;
}

require_once $autoload;

use KeroGuard\Config\SiteConfig;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Http\ChallengeHandler;
use KeroGuard\Http\CorsGuard;
use KeroGuard\Http\HealthHandler;
use KeroGuard\Http\HttpResponse;
use KeroGuard\Http\PublicKeyHandler;
use KeroGuard\Http\SiteVerifyHandler;
use KeroGuard\Http\VerifyHandler;
use KeroGuard\Protocol;
use KeroGuard\Storage\RateLimitCache;
use KeroGuard\Storage\ResilientSecurityStore;
use KeroGuard\Storage\ShadowStatsStore;

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$emit = static function (HttpResponse $res): never {
    http_response_code($res->statusCode);
    foreach ($res->headers as $name => $value) {
        header($name . ': ' . $value);
    }
    if ($res->body !== null) {
        echo json_encode($res->body, JSON_THROW_ON_ERROR);
    }
    exit;
};

// Orden barato -> caro: límite <= 16 KB antes de leer/decodificar
$contentLength = isset($_SERVER['CONTENT_LENGTH']) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;
if ($contentLength > Protocol::MAX_PAYLOAD_BYTES) {
    $emit(new HttpResponse(413, ['v' => Protocol::VERSION, 'error' => 'payload_too_large']));
}

// Datos sensibles SIEMPRE fuera de public/ (Invariante 5)
$dataDir = getenv('KEROGUARD_DATA_DIR');
if (!is_string($dataDir) || $dataDir === '') {
    $dataDir = $rootDir . '/keroguard-data';
}
if (!is_dir($dataDir)) {
    @mkdir($dataDir, 0700, true);
}

$masterKeyFile = $dataDir . '/master.key';
if (!is_file($masterKeyFile)) {
    $generated = bin2hex(random_bytes(32));
    @file_put_contents($masterKeyFile, $generated . "\n", LOCK_EX);
    @chmod($masterKeyFile, 0600);
}
$keyRing = KeyRing::fromKeyFile($masterKeyFile, '2026-12');
$store = new ResilientSecurityStore($dataDir . '/sqlite');
$shadowStats = extension_loaded('pdo_sqlite') ? new ShadowStatsStore($dataDir . '/sqlite') : null;
$rateLimiter = new RateLimitCache($dataDir . '/sqlite', $keyRing);

// Registro de tenants (demo multi-tenant local para Laragon VirtualHost http://keroguard.test:8080)
$demoSecret = getenv('KEROGUARD_DEMO_SECRET');
$demoSecretPlain = is_string($demoSecret) && $demoSecret !== '' ? $demoSecret : 'kg_local_dev_secret_change_me';

$tenants = new TenantRegistry([
    new SiteConfig(
        siteId: 'kg_local_demo',
        allowedOrigins: ['http://keroguard.test:8080', 'http://127.0.0.1:8080'],
        secretHash: SiteConfig::hashSecret($demoSecretPlain),
        monitorMode: true,
        defaultPowProfile: PowVerifier::PROFILE_BLAKE2B_K16,
        defaultPowDifficulty: 10,
    ),
    new SiteConfig(
        siteId: 'kg_local_tenant_b',
        allowedOrigins: ['http://keroguard.test:8080', 'http://127.0.0.1:8080'],
        secretHash: SiteConfig::hashSecret($demoSecretPlain . '_b'),
        monitorMode: true,
        defaultPowProfile: PowVerifier::PROFILE_BLAKE2B_K16,
        defaultPowDifficulty: 10,
    ),
]);

$route = isset($_GET['r']) && is_string($_GET['r']) ? $_GET['r'] : '';
$method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
    ? strtoupper($_SERVER['REQUEST_METHOD'])
    : 'GET';
$originHeader = isset($_SERVER['HTTP_ORIGIN']) && is_string($_SERVER['HTTP_ORIGIN'])
    ? $_SERVER['HTTP_ORIGIN']
    : null;
$authHeader = match (true) {
    isset($_SERVER['HTTP_AUTHORIZATION']) && is_string($_SERVER['HTTP_AUTHORIZATION']) => $_SERVER['HTTP_AUTHORIZATION'],
    isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION']) && is_string($_SERVER['REDIRECT_HTTP_AUTHORIZATION']) => $_SERVER['REDIRECT_HTTP_AUTHORIZATION'],
    default => null,
};

if ($method === 'OPTIONS' && in_array($route, ['challenge', 'verify'], true)) {
    $emit(CorsGuard::handlePreflight($originHeader, ['http://keroguard.test:8080', 'http://127.0.0.1:8080']));
}

if ($route === 'health') {
    $adminKey = getenv('KEROGUARD_ADMIN_KEY');
    $handler = new HealthHandler(
        adminKey: is_string($adminKey) ? $adminKey : '',
        storageMode: $store->storageMode(),
        tenantCount: $tenants->count(),
    );
    $res = $handler->handle($authHeader);
    $emit(new HttpResponse($res['statusCode'], $res['body']));
}

if ($method !== 'POST' && in_array($route, ['challenge', 'verify', 'siteverify'], true)) {
    $emit(new HttpResponse(405, ['v' => Protocol::VERSION, 'error' => 'method_not_allowed']));
}

$rawBody = (string) file_get_contents('php://input', false, null, 0, Protocol::MAX_PAYLOAD_BYTES + 1);

if ($route === 'challenge') {
    $clientIp = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : null;
    $emit((new ChallengeHandler($tenants, $keyRing, rateLimiter: $rateLimiter))->handle($rawBody, $originHeader, clientIp: $clientIp));
}

if ($route === 'verify') {
    $emit((new VerifyHandler($tenants, $keyRing, new PowVerifier(), $store, shadowStats: $shadowStats))->handle($rawBody, $originHeader));
}

if ($route === 'siteverify') {
    $emit((new SiteVerifyHandler($tenants, $keyRing, $store))->handle($rawBody, $authHeader));
}

if ($route === 'public-key') {
    $ifNoneMatch = isset($_SERVER['HTTP_IF_NONE_MATCH']) && is_string($_SERVER['HTTP_IF_NONE_MATCH'])
        ? $_SERVER['HTTP_IF_NONE_MATCH']
        : null;
    $emit((new PublicKeyHandler($keyRing))->handle($ifNoneMatch));
}

$emit(new HttpResponse(404, ['v' => Protocol::VERSION, 'error' => 'not_found']));

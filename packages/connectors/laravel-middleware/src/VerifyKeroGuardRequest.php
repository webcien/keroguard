<?php

declare(strict_types=1);

namespace KeroGuard\Middleware;

use Closure;
use KeroGuard\Client\FormHash;
use KeroGuard\Client\SiteVerifyClient;
use KeroGuard\Client\SiteVerifyResult;
use KeroGuard\Client\Verdict;

/**
 * Laravel / Symfony / PSR-15 compatible KeroGuard verification middleware (PHP 8.3+).
 *
 * - Verifies `kg_token` via `SiteVerifyClient` (`/kg/siteverify`, timeout <= 1500 ms).
 * - Computes canonical `formHash` / `formSchemaHash` from submitted fields to defeat token relay.
 * - Handles all 4 verdicts explicitly:
 *   - `allow`: invokes `$next($request)` normally.
 *   - `honeypot`: returns silent 200 fake success WITHOUT executing `$next` (never tips off bots).
 *   - `step_up` / `deny`: returns 403 rejection.
 */
final readonly class VerifyKeroGuardRequest
{
    /** @var Closure(SiteVerifyResult): mixed|null */
    private ?Closure $honeypotResponseFactory;

    /** @var Closure(SiteVerifyResult): mixed|null */
    private ?Closure $deniedResponseFactory;

    /**
     * @param (Closure(SiteVerifyResult): mixed)|null $honeypotResponseFactory
     * @param (Closure(SiteVerifyResult): mixed)|null $deniedResponseFactory
     */
    public function __construct(
        private SiteVerifyClient $client,
        private string $expectedOrigin,
        ?Closure $honeypotResponseFactory = null,
        ?Closure $deniedResponseFactory = null,
    ) {
        $this->honeypotResponseFactory = $honeypotResponseFactory;
        $this->deniedResponseFactory = $deniedResponseFactory;
    }

    /**
     * Evaluates a submitted form payload (`array<string, mixed>`) and invokes `$next` only when allowed.
     *
     * @param array<string, mixed> $postFields
     * @param Closure(array<string, mixed>, SiteVerifyResult): mixed $next
     */
    public function handleArray(array $postFields, Closure $next, string $action = 'default'): mixed
    {
        $token = isset($postFields['kg_token']) && is_string($postFields['kg_token'])
            ? trim($postFields['kg_token'])
            : '';

        $stringFields = [];
        foreach ($postFields as $k => $v) {
            if (is_string($v)) {
                $stringFields[$k] = $v;
            }
        }

        $formHash = FormHash::computeFormHash($action, $stringFields);
        $schemaHash = FormHash::computeSchemaHash($action, array_keys($stringFields));

        $result = $this->client->verify(
            token: $token,
            expectedAction: $action,
            expectedOrigin: $this->expectedOrigin,
            formHash: $formHash,
            formSchemaHash: $schemaHash,
        );

        if ($result->shouldAllow()) {
            return $next($postFields, $result);
        }

        if ($result->isHoneypot()) {
            if ($this->honeypotResponseFactory !== null) {
                return ($this->honeypotResponseFactory)($result);
            }
            // Silent fake success: automated client never knows submission was discarded
            return [
                'status' => 200,
                'body' => ['ok' => true],
                'discarded' => true,
            ];
        }

        if ($this->deniedResponseFactory !== null) {
            return ($this->deniedResponseFactory)($result);
        }

        return [
            'status' => 403,
            'body' => [
                'ok' => false,
                'error' => $result->verdict === Verdict::StepUp ? 'verification_step_up_required' : 'verification_denied',
            ],
        ];
    }
}

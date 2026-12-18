<?php

declare(strict_types=1);

namespace KeroGuard\Client;

use JsonException;

/**
 * PHP 8.3+ HTTP client for KeroGuard `/kg/siteverify`.
 *
 * Strictly avoids PHP 8.4/8.5/8.6 syntax per AGENTS.md Invariant 1 and `.agents/rules/connectors-php83.md`.
 */
final class SiteVerifyClient
{
    public const int PROTOCOL_VERSION = 1;

    /** @var callable(string, array<string, string>, string, int, int): array{status: int, body: string}|null */
    private $transport;

    /**
     * @param (callable(string, array<string, string>, string, int, int): array{status: int, body: string})|null $transport
     */
    public function __construct(
        private readonly ClientConfig $config,
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    public function verify(
        string $token,
        string $expectedAction,
        string $expectedOrigin,
        ?string $formHash = null,
        ?string $formSchemaHash = null,
    ): SiteVerifyResult {
        if ($token === '') {
            return new SiteVerifyResult(
                valid: false,
                verdict: Verdict::Deny,
                classification: 'BOT_SCRIPT',
                riskScore: 1.0,
                reasons: ['missing_token'],
                monitorMode: false,
                error: 'missing_token',
            );
        }

        $endpoint = rtrim($this->config->hubBaseUrl, '/') . '/kg/siteverify';
        $payload = json_encode(
            [
                'v' => self::PROTOCOL_VERSION,
                'token' => $token,
                'expectedAction' => $expectedAction,
                'expectedOrigin' => $expectedOrigin,
                'formHash' => $formHash,
                'formSchemaHash' => $formSchemaHash,
            ],
            JSON_THROW_ON_ERROR,
        );

        $headers = [
            'Content-Type' => 'application/json',
            'Authorization' => 'Bearer ' . $this->config->siteSecret,
        ];

        $response = $this->send($endpoint, $headers, $payload);
        if ($response === null || $response['status'] !== 200) {
            return $this->handleHubUnavailable($expectedAction);
        }

        return $this->parseResponse($response['body'], $expectedAction);
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}|null
     */
    private function send(string $url, array $headers, string $body): ?array
    {
        if ($this->transport !== null) {
            return ($this->transport)(
                $url,
                $headers,
                $body,
                $this->config->timeoutMs,
                $this->config->connectTimeoutMs,
            );
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headerLines) . "\r\n",
                'content' => $body,
                'timeout' => $this->config->timeoutMs / 1000.0,
                'ignore_errors' => true,
            ],
        ]);

        $raw = @file_get_contents($url, false, $context);
        if ($raw === false) {
            return null;
        }

        $status = 0;
        if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\b/', $http_response_header[0], $m) === 1) {
            $status = (int) $m[1];
        }

        return ['status' => $status, 'body' => $raw];
    }

    private function parseResponse(string $rawBody, string $action): SiteVerifyResult
    {
        try {
            $data = json_decode($rawBody, true, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->handleHubUnavailable($action);
        }

        if (!is_array($data)) {
            return $this->handleHubUnavailable($action);
        }

        $valid = ($data['valid'] ?? false) === true;
        $verdictRaw = is_string($data['verdict'] ?? null) ? $data['verdict'] : 'deny';
        $verdict = Verdict::tryFrom($verdictRaw) ?? Verdict::Deny;
        $classification = is_string($data['class'] ?? null) ? $data['class'] : 'BOT_SCRIPT';
        $riskScore = is_numeric($data['riskScore'] ?? null) ? (float) $data['riskScore'] : 1.0;
        $monitorMode = ($data['monitorMode'] ?? false) === true;
        $error = is_string($data['error'] ?? null) ? $data['error'] : null;

        $reasons = [];
        if (isset($data['reasons']) && is_array($data['reasons'])) {
            foreach ($data['reasons'] as $item) {
                if (is_string($item)) {
                    $reasons[] = $item;
                }
            }
        }

        return new SiteVerifyResult(
            valid: $valid,
            verdict: $valid ? $verdict : Verdict::Deny,
            classification: $classification,
            riskScore: $riskScore,
            reasons: $reasons,
            monitorMode: $monitorMode,
            error: $error,
        );
    }

    private function handleHubUnavailable(string $action): SiteVerifyResult
    {
        if ($this->config->isFailOpenFor($action)) {
            return new SiteVerifyResult(
                valid: false,
                verdict: Verdict::Allow,
                classification: 'HUMAN',
                riskScore: 0.0,
                reasons: ['hub_unavailable_fail_open'],
                monitorMode: false,
                failOpenTriggered: true,
                error: 'hub_unavailable',
            );
        }

        return new SiteVerifyResult(
            valid: false,
            verdict: Verdict::Deny,
            classification: 'BOT_SCRIPT',
            riskScore: 1.0,
            reasons: ['hub_unavailable_fail_closed'],
            monitorMode: false,
            failOpenTriggered: false,
            error: 'hub_unavailable',
        );
    }
}

<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

/**
 * Canonical `form_schema_hash` and `form_hash` computation per PROTOCOL_V1 §4.4.
 * Shared bit-for-bit with TypeScript `client-sdk` and PHP 8.3+ connectors.
 */
final class FormHash
{
    /**
     * @param list<string> $fieldNames
     */
    public static function computeSchemaHash(string $action, array $fieldNames): string
    {
        $filtered = [];
        foreach ($fieldNames as $name) {
            if ($name === '' || str_starts_with($name, 'kg_')) {
                continue;
            }
            $filtered[$name] = true;
        }
        $unique = array_keys($filtered);
        sort($unique, SORT_STRING);

        $canonical = 'kg:schema:v1|' . $action . '|' . implode("\n", $unique);
        return Base64Url::encode(hash('sha256', $canonical, true));
    }

    /**
     * @param array<string, string> $fields Map of field name => string value
     */
    public static function computeFormHash(string $action, array $fields): string
    {
        $filtered = [];
        foreach ($fields as $name => $value) {
            if ($name === '' || str_starts_with($name, 'kg_')) {
                continue;
            }
            $normalizedVal = str_replace("\r\n", "\n", $value);
            $filtered[$name] = $normalizedVal;
        }
        ksort($filtered, SORT_STRING);

        $canonical = 'kg:form:v1|' . $action . '|';
        foreach ($filtered as $name => $value) {
            $canonical .= $name . '=' . $value . "\0";
        }

        return Base64Url::encode(hash('sha256', $canonical, true));
    }
}

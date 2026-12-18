<?php

declare(strict_types=1);

namespace KeroGuard\Client;

/**
 * PHP 8.3+ compatible canonical `form_schema_hash` and `form_hash` helper
 * per PROTOCOL_V1 §4.4 (bit-for-bit identical to server-php and client-sdk).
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
        return self::base64UrlEncode(hash('sha256', $canonical, true));
    }

    /**
     * @param array<string, string> $fields
     */
    public static function computeFormHash(string $action, array $fields): string
    {
        $filtered = [];
        foreach ($fields as $name => $value) {
            if ($name === '' || str_starts_with($name, 'kg_')) {
                continue;
            }
            $filtered[$name] = str_replace("\r\n", "\n", $value);
        }
        ksort($filtered, SORT_STRING);

        $canonical = 'kg:form:v1|' . $action . '|';
        foreach ($filtered as $name => $value) {
            $canonical .= $name . '=' . $value . "\0";
        }
        return self::base64UrlEncode(hash('sha256', $canonical, true));
    }

    private static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }
}

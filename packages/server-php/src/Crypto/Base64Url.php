<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

use InvalidArgumentException;
use SodiumException;

final class Base64Url
{
    public static function encode(string $binary): string
    {
        return sodium_bin2base64($binary, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    public static function decode(string $encoded): string
    {
        if ($encoded === '') {
            return '';
        }

        try {
            return sodium_base642bin($encoded, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (SodiumException $e) {
            throw new InvalidArgumentException('Invalid base64url input.', 0, $e);
        }
    }
}

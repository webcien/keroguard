<?php

declare(strict_types=1);

namespace KeroGuard\Exception;

use RuntimeException;
use KeroGuard\Engine\VerificationResult;

final class VerificationDeniedException extends RuntimeException
{
    public function __construct(
        public readonly VerificationResult $result,
        string $message = 'KeroGuard verification did not allow this request.',
    ) {
        parent::__construct($message);
    }
}

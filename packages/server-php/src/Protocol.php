<?php

declare(strict_types=1);

namespace KeroGuard;

final class Protocol
{
    public const int VERSION = 1;
    public const int MAX_PAYLOAD_BYTES = 16_384;
    public const int DEFAULT_CHALLENGE_TTL_SECONDS = 120;
    public const int DEFAULT_TOKEN_TTL_SECONDS = 120;
    public const int BLAKE2B_DEFAULT_K = 16;
    public const int MAX_TRACE_EVENTS = 512;
}

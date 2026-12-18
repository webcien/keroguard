<?php

declare(strict_types=1);

namespace KeroGuard\Client;

enum Verdict: string
{
    case Allow = 'allow';
    case StepUp = 'step_up';
    case Honeypot = 'honeypot';
    case Deny = 'deny';
}

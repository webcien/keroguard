<?php

declare(strict_types=1);

namespace KeroGuard\Engine;

enum TrafficClass: string
{
    case Human = 'HUMAN';
    case SignedAgent = 'SIGNED_AGENT';
    case BotScript = 'BOT_SCRIPT';
    case AutomationHeadless = 'AUTOMATION_HEADLESS';
    case AiAgentCua = 'AI_AGENT_CUA';
}

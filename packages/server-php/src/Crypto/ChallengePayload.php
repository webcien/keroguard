<?php

declare(strict_types=1);

namespace KeroGuard\Crypto;

final readonly class ChallengePayload
{
    public function __construct(
        public int $v,
        public string $cid,
        public string $kid,
        public string $salt,
        public string $profile,
        public int $k,
        public int $d,
        public int $m,
        public int $t,
        public int $iat,
        public int $exp,
        public string $mac,
    ) {}

    /**
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        return [
            'v' => $this->v,
            'cid' => $this->cid,
            'kid' => $this->kid,
            'salt' => $this->salt,
            'profile' => $this->profile,
            'k' => $this->k,
            'd' => $this->d,
            'm' => $this->m,
            't' => $this->t,
            'iat' => $this->iat,
            'exp' => $this->exp,
            'mac' => $this->mac,
        ];
    }
}

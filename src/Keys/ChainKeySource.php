<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Keys;

use Firebase\JWT\Key;
use Rw3iss\AuthServer\Contracts\PublicKeySource;

/** Asks each source in turn; the first that knows the key wins. */
final class ChainKeySource implements PublicKeySource
{
    /** @var list<PublicKeySource> */
    private readonly array $sources;

    public function __construct(PublicKeySource ...$sources)
    {
        $this->sources = array_values($sources);
    }

    public function find(string $kid): ?Key
    {
        foreach ($this->sources as $source) {
            if (($key = $source->find($kid)) !== null) {
                return $key;
            }
        }
        return null;
    }
}

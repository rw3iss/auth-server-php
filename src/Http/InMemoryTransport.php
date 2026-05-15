<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Http;

use Vendidit\AuthServer\Contracts\Transport;
use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * In-memory transport for tests. Pre-loaded with canned responses keyed
 * by "METHOD path". Records every call so tests can assert against them.
 */
final class InMemoryTransport implements Transport
{
    /** @var array<string,array<int,mixed>> queue of responses per route */
    private array $responses = [];

    /** @var list<array{method:string,path:string,body:?array<string,mixed>,headers:array<string,string>,accessToken:?string}> */
    public array $calls = [];

    /**
     * Push a successful response for METHOD + path.
     *
     * @param array<string,mixed> $response
     */
    public function on(string $method, string $path, array $response): void
    {
        $key = strtoupper($method) . ' ' . $path;
        $this->responses[$key][] = $response;
    }

    /** Push an error to be thrown on the next match for METHOD + path. */
    public function onError(string $method, string $path, VenAuthException $error): void
    {
        $key = strtoupper($method) . ' ' . $path;
        $this->responses[$key][] = $error;
    }

    public function request(
        string $method,
        string $path,
        ?array $body = null,
        array $headers = [],
        ?string $accessToken = null,
    ): array {
        $this->calls[] = [
            'method' => strtoupper($method),
            'path' => $path,
            'body' => $body,
            'headers' => $headers,
            'accessToken' => $accessToken,
        ];

        $key = strtoupper($method) . ' ' . $path;
        if (!isset($this->responses[$key]) || $this->responses[$key] === []) {
            throw new \LogicException("InMemoryTransport: no canned response for {$key}");
        }
        $next = array_shift($this->responses[$key]);
        if ($next instanceof VenAuthException) {
            throw $next;
        }
        /** @var array<string,mixed> $next */
        return $next;
    }
}

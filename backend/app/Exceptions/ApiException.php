<?php

namespace App\Exceptions;

use Illuminate\Http\JsonResponse;
use RuntimeException;

/** A user-facing, classified error rendered as { message, code } with an HTTP status. */
class ApiException extends RuntimeException
{
    public function __construct(string $message, public readonly string $errorCode = 'error', public readonly int $status = 422,
        public readonly array $extra = [])
    {
        parent::__construct($message);
    }

    public function render(): JsonResponse
    {
        return response()->json(array_merge(['message' => $this->getMessage(), 'code' => $this->errorCode], $this->extra), $this->status);
    }
}

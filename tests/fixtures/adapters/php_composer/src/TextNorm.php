<?php

declare(strict_types=1);

namespace Factory;

final class TextNorm
{
    public static function normalize(string $value): string
    {
        return strtolower(trim($value));
    }
}

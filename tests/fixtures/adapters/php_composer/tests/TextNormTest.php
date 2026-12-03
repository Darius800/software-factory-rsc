<?php

declare(strict_types=1);

use Factory\TextNorm;
use PHPUnit\Framework\TestCase;

final class TextNormTest extends TestCase
{
    public function testTrimsAndLowers(): void
    {
        $this->assertSame('hello', TextNorm::normalize('  HeLLo '));
    }
}

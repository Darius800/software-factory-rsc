<?php
/**
 * Plugin Name: Factory Textnorm
 * Description: Fixture plugin for the Software Factory PHP adapter.
 * Version: 0.1.0
 */

if (!defined('ABSPATH')) {
    exit;
}

function factory_textnorm_normalize(string $value): string
{
    return strtolower(trim($value));
}

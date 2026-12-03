<?php
// Core-owned worker: no expected values or verdicts in the candidate process.
declare(strict_types=1);

// Protocol v2 (FIX-22): one frame per line on a private stdout handle. The
// supervisor ignores every other line, including candidate output.
const FACTORY_ORACLE_FRAME = "\n\x1eFACTORY-ORACLE/2 ";

function factory_oracle_frame($protocol, string $text): void {
    fwrite($protocol, FACTORY_ORACLE_FRAME . $text . "\n");
    fflush($protocol);
}

function factory_oracle_invoke(string $workdir, string $module, array $request, $protocol): array {
    $root = realpath($workdir);
    // Registered module paths use "/"; realpath returns the native separator.
    $target = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $module);
    if (!file_exists($target)) {
        return ['outcome' => 'missing', 'what' => 'module'];
    }
    if (!is_file($target) || realpath($target) !== $target ||
        !str_starts_with($target, $root . DIRECTORY_SEPARATOR)) {
        return ['outcome' => 'error', 'what' => 'module path'];
    }
    try {
        require $target;
    } catch (Throwable $error) {
        return ['outcome' => 'error', 'what' => 'import failed'];
    }
    $name = $request['function'] ?? null;
    if (!is_string($name) || !function_exists($name)) {
        return ['outcome' => 'missing', 'what' => 'function'];
    }
    $reflection = new ReflectionFunction($name);
    if ($reflection->getFileName() !== $target) {
        return ['outcome' => 'error', 'what' => 'function outside target'];
    }
    factory_oracle_frame($protocol, 'invoking');
    try {
        $value = $name(...$request['args']);
    } catch (Throwable $error) {
        $classes = [get_class($error), ...array_values(class_parents($error))];
        return ['outcome' => 'raises', 'mro' => $classes];
    }
    // A value without an exact JSON form is a functional result, not an error.
    if (!factory_oracle_portable($value)) {
        return ['outcome' => 'nonportable', 'kind' => substr(get_debug_type($value), 0, 64)];
    }
    return ['outcome' => 'return', 'value' => $value];
}

function factory_oracle_portable(mixed $value, int $depth = 0): bool {
    if ($depth > 32) return false;
    if (is_null($value) || is_bool($value)) return true;
    if (is_string($value)) return preg_match('//u', $value) === 1;
    if (is_int($value)) return abs($value) <= 9007199254740991;
    if (is_array($value) || $value instanceof stdClass) {
        foreach ($value as $key => $item) {
            if (is_string($key) && preg_match('//u', $key) !== 1) return false;
            if (!factory_oracle_portable($item, $depth + 1)) return false;
        }
        return true;
    }
    return false;
}

$protocol = fopen('php://stdout', 'w');
ini_set('display_errors', 'stderr');
try {
    // Objects decode as arrays, so array parameters receive JSON objects.
    $request = json_decode($argv[3], true, 64, JSON_THROW_ON_ERROR);
    if (!is_array($request) || !is_array($request['args'] ?? null) || !array_is_list($request['args'])) {
        throw new RuntimeException('invalid request');
    }
    ob_start();
    $wire = json_encode(factory_oracle_invoke($argv[1], $argv[2], $request, $protocol), JSON_THROW_ON_ERROR);
} catch (Throwable $error) {
    $wire = '{"outcome":"error","what":"invalid response"}';
}
while (ob_get_level() > 0 && ob_end_clean()) {
}
factory_oracle_frame($protocol, 'result ' . $wire);
// Exit now: shutdown work or the exit status of candidate code must not
// change a completed response.
exit(0);

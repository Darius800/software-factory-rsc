// Core-owned TypeScript/Vitest regression harness (trust model T1).
//
// The harness runs the Core-pinned Vitest on the base and Tester test files.
// It never executes a Developer-changed module: every import that resolves to
// a changed source file becomes a proxy, and each call runs in a fresh child
// process through the Core oracle worker. Only data comes back (a portable
// value, or a built-in exception lineage validated here). The regression tree
// and the framework live in the sandbox's read-only, root-owned trusted
// directory, so a child cannot rewrite tests, base code or Vitest. The verdict
// is one result frame that carries a nonce read from stdin, never from argv or
// the environment.
//
// argv: <oracle worker> <exports worker> <root> <config JSON>
// config: {"tests": [relative test files], "changed": [relative source files],
//          "flags": [node flags for children], "call_timeout_ms": int}
import { readFileSync, writeSync, mkdtempSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';

const RESULT = '\n\x1eFACTORY-VITEST/1 ';
const ORACLE_FRAME = '\x1eFACTORY-ORACLE/2 ';
const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/;
const write = writeSync;
const exit = process.exit.bind(process);

function finish(payload) {
    write(1, RESULT + JSON.stringify(payload) + '\n');
    exit(0);
}

const nonce = readFileSync(0, 'utf8').split('\n')[0];
if (!/^[0-9a-f]{64}$/.test(nonce)) exit(3);
const fail = (what) => finish({ nonce, isolated: true, error: what });

let config;
const [oracleWorker, exportsWorker, rootArg, rawConfig] = process.argv.slice(2);
try {
    config = JSON.parse(rawConfig);
} catch {
    fail('config');
}
const root = resolve(rootArg);
const relOk = (p) => typeof p === 'string' && p.length > 0 && !isAbsolute(p) && !p.split('/').some(
    (part) => part === '' || part === '.' || part === '..') && resolve(root, p).startsWith(root + sep);
if (!Array.isArray(config.tests) || !config.tests.length || !config.tests.every(relOk)
        || !Array.isArray(config.changed) || !config.changed.every(relOk)
        || !Array.isArray(config.flags) || !config.flags.every((f) => typeof f === 'string' && f.startsWith('--'))
        || !Number.isSafeInteger(config.call_timeout_ms) || config.call_timeout_ms < 1000)
    fail('config');

const childEnv = { PATH: process.env.PATH || '/usr/bin:/bin', HOME: process.env.HOME || tmpdir(), LANG: 'C.UTF-8' };

// Parse the single result frame of a Core worker; candidate stdout lines are ignored.
function workerResult(argv) {
    const run = spawnSync(process.execPath, argv, {
        cwd: tmpdir(), env: childEnv, stdio: ['ignore', 'pipe', 'ignore'],
        timeout: config.call_timeout_ms, killSignal: 'SIGKILL', maxBuffer: 4 * 1024 * 1024,
    });
    if (run.error && run.error.code !== 'ETIMEDOUT') return { outcome: 'error', what: 'spawn' };
    const lines = String(run.stdout || '').replace(/\r/g, '').split('\n');
    const frames = lines.filter((line) => line.startsWith(ORACLE_FRAME)).map((line) => line.slice(ORACLE_FRAME.length));
    const results = frames.filter((frame) => frame.startsWith('result '));
    if (frames.some((frame) => frame !== 'invoking' && !frame.startsWith('result ')) || results.length > 1)
        return { outcome: 'error', what: 'protocol' };
    if (!results.length)
        return frames.includes('invoking') && run.error ? { outcome: 'timeout' } : { outcome: 'error', what: 'no result' };
    try {
        return JSON.parse(results[0].slice('result '.length));
    } catch {
        return { outcome: 'error', what: 'protocol' };
    }
}

// Exported callable names of each changed module, reported by a child process.
const proxies = new Map();
for (const module of config.changed) {
    const response = workerResult([...config.flags, exportsWorker, root, module]);
    if (response.outcome !== 'exports' || !Array.isArray(response.functions) || !Array.isArray(response.other)
            || response.functions.length > 64 || !response.functions.every((name) => IDENT.test(name)))
        fail('exports');
    // Only named function exports can be isolated. Anything else is inconclusive.
    if (response.other.length) fail('unsupported export');
    proxies.set(resolve(root, module), { module, functions: response.functions });
}

// Proxy source: each call is one child process; the result is data only.
const ERRORS = ['Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError', 'EvalError',
    'URIError', 'AggregateError'];
function proxySource({ module, functions }) {
    const settings = JSON.stringify({
        exec: process.execPath, flags: config.flags, worker: oracleWorker, root, module,
        timeout: config.call_timeout_ms, env: childEnv,
    });
    const body = `
import { spawnSync } from 'node:child_process';
const S = ${settings};
const FRAME = ${JSON.stringify(ORACLE_FRAME)};
const BUILTIN = { ${ERRORS.map((name) => `${name}: globalThis.${name}`).join(', ')} };
class FactoryIsolationError extends Error {}
const isolation = (what) => new FactoryIsolationError('candidate isolation: ' + what);
function portable(value, depth) {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
    if (typeof value === 'number') return Number.isSafeInteger(value);
    if (typeof value !== 'object' || depth > 32) return false;
    if (Array.isArray(value)) return value.every((item) => portable(item, depth + 1));
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return false;
    return Object.keys(value).every((key) => portable(value[key], depth + 1));
}
// The reported lineage must be the real prototype chain of one built-in error.
function builtin(mro) {
    if (!Array.isArray(mro) || mro.length < 2 || mro.length > 32 || !mro.every((n) => typeof n === 'string')) return null;
    const named = mro.filter((n) => n in BUILTIN || n === 'Object');
    if (named[named.length - 1] !== 'Object' || mro[mro.length - 1] !== 'Object') return null;
    const errors = named.slice(0, -1);
    if (errors.length === 1 && errors[0] === 'Error') return BUILTIN.Error;
    if (errors.length === 2 && errors[0] !== 'Error' && errors[1] === 'Error') return BUILTIN[errors[0]];
    return null;
}
function call(name, args) {
    if (!portable(args, 0)) throw isolation('non-portable argument');
    const request = JSON.stringify({ function: name, args });
    if (request.length > 8192) throw isolation('oversized request');
    const run = spawnSync(S.exec, [...S.flags, S.worker, S.root, S.module, request], {
        cwd: S.env.HOME, env: S.env, stdio: ['ignore', 'pipe', 'ignore'], timeout: S.timeout,
        killSignal: 'SIGKILL', maxBuffer: 4 * 1024 * 1024 });
    const frames = String(run.stdout || '').replace(/\\r/g, '').split('\\n')
        .filter((line) => line.startsWith(FRAME)).map((line) => line.slice(FRAME.length));
    const results = frames.filter((frame) => frame.startsWith('result '));
    if (results.length !== 1 || frames.some((f) => f !== 'invoking' && !f.startsWith('result ')))
        throw isolation(run.error ? 'timeout or crash' : 'protocol');
    let response;
    try { response = JSON.parse(results[0].slice(7)); } catch { throw isolation('protocol'); }
    if (response.outcome === 'return' && Object.keys(response).length === 2 && 'value' in response)
        return response.value;
    if (response.outcome === 'raises') {
        const type = builtin(response.mro);
        if (!type) throw isolation('impossible or ambiguous exception lineage');
        const message = typeof response.message === 'string' ? response.message.slice(0, 1000) : '';
        throw new type(message);
    }
    throw isolation(String(response.outcome));
}
${functions.map((name) => `export function ${name}(...args) { return call(${JSON.stringify(name)}, args); }`).join('\n')}
`;
    return body;
}

const PREFIX = '\0factory-isolated:';
const changedFiles = new Set(proxies.keys());
const cleanId = (id) => resolve(id.split('?')[0]);
const plugin = {
    name: 'factory-isolation',
    enforce: 'pre',
    async resolveId(source, importer, options) {
        if (source.startsWith(PREFIX)) return source;
        const resolved = await this.resolve(source, importer, { ...options, skipSelf: true });
        if (!resolved || resolved.external) return resolved;
        const file = cleanId(resolved.id);
        if (changedFiles.has(file)) return PREFIX + file;
        return resolved;
    },
    load(id) {
        if (!id.startsWith(PREFIX)) return null;
        const proxy = proxies.get(id.slice(PREFIX.length));
        return proxy ? proxySource(proxy) : null;
    },
};

// Verdict counts come from Vitest's task results in this process. Test files run
// in one forked worker (RLIMIT_AS is per process); its results return over a
// socketpair IPC channel, which /proc/<pid>/fd cannot open, so a candidate
// child cannot inject results.
const counts = { tests: 0, passed: 0, failed: 0, skipped: 0, errors: 0 };
const reporter = {
    onTestRunEnd(testModules, unhandledErrors) {
        counts.errors += (unhandledErrors || []).length;
        for (const testModule of testModules) {
            counts.errors += testModule.errors().length;
            for (const test of testModule.children.allTests()) {
                counts.tests += 1;
                const state = test.result().state;
                if (state === 'passed') counts.passed += 1;
                else if (state === 'failed') counts.failed += 1;
                else counts.skipped += 1;
            }
        }
    },
};

process.env.FACTORY_ISOLATED_SOURCES = JSON.stringify([...changedFiles]);
const guard = join(import.meta.dirname, 'isolated_vitest_guard.mjs');
let vitest;
try {
    const { startVitest } = await import(pathToFileURL(join(root, 'node_modules', 'vitest', 'dist', 'node.js')).href);
    process.chdir(root);
    vitest = await startVitest('test', [], {
        root, config: false, run: true, watch: false, include: config.tests,
        exclude: ['**/node_modules/**'], pool: 'forks', maxWorkers: 1, fileParallelism: false, isolate: true,
        globals: false, environment: 'node', setupFiles: [guard], reporters: [reporter], allowOnly: false,
        passWithNoTests: false, testTimeout: 60000, hookTimeout: 60000, silent: true,
    }, {
        configFile: false, plugins: [plugin], cacheDir: mkdtempSync(join(tmpdir(), 'vite-')), logLevel: 'silent',
        envFile: false, server: { watch: null },
    });
    await vitest.close();
} catch (error) {
    // Diagnostics go to stderr only; the verdict channel carries a fixed label.
    process.stderr.write(String(error?.stack || error).slice(0, 4000) + String.fromCharCode(10));
    fail('vitest');
}
if (!vitest) fail('vitest');
finish({ nonce, isolated: true, counts });

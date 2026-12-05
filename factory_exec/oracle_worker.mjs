// Core-owned worker. Candidate stdout is untrusted functional data, not a verdict.
import { lstatSync, realpathSync, writeSync } from 'node:fs';
import { resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const [workdir, moduleName, raw] = process.argv.slice(2);
const stringify = JSON.stringify;
const hasOwn = Object.hasOwn;
const getPrototypeOf = Object.getPrototypeOf;
const isSafeInteger = Number.isSafeInteger;
const isArray = Array.isArray;
const keys = Object.keys;
const objectPrototype = Object.prototype;
const write = writeSync;
const exit = process.exit.bind(process);
const request = JSON.parse(raw);

// Protocol v2 (FIX-22): one frame per line on fd 1; the supervisor ignores
// every other line. Candidate stream output goes to stderr before import.
const FRAME = '\n\x1eFACTORY-ORACLE/2 ';
const frame = (text) => write(1, FRAME + text + '\n');
const toStderr = process.stderr.write.bind(process.stderr);
process.stdout.write = (chunk, encoding, callback) => toStderr(chunk, encoding, callback);

// Built-in error constructors, captured before any candidate code runs. A
// candidate class that reuses a built-in name is reported with a "~" prefix.
const TRUSTED = new Map([Error, TypeError, RangeError, SyntaxError, ReferenceError, EvalError,
    URIError, AggregateError].map((type) => [type.name, type]));

// Return the kind of a value that has no exact portable JSON form, or null.
function nonportable(value, depth) {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return null;
    if (typeof value === 'number') return isSafeInteger(value) ? null : 'number';
    if (typeof value !== 'object') return typeof value;
    if (depth > 32) return 'nesting';
    if (isArray(value)) {
        for (let i = 0; i < value.length; i++) {
            const kind = nonportable(value[i], depth + 1);
            if (kind) return kind;
        }
        return null;
    }
    const proto = getPrototypeOf(value);
    if (proto !== objectPrototype && proto !== null) return 'object';
    for (const key of keys(value)) {
        const kind = nonportable(value[key], depth + 1);
        if (kind) return kind;
    }
    return null;
}

async function invoke() {
    const root = realpathSync(workdir);
    const target = resolve(root, moduleName);
    if (!target.startsWith(root + sep)) return { outcome: 'error', what: 'path' };
    try {
        if (!lstatSync(target).isFile() || realpathSync(target) !== target)
            return { outcome: 'error', what: 'module path' };
    } catch (error) {
        return error.code === 'ENOENT' ? { outcome: 'missing', what: 'module' }
            : { outcome: 'error', what: 'module path' };
    }
    let module;
    try {
        module = await import(pathToFileURL(target).href);
    } catch {
        return { outcome: 'error', what: 'import failed' };
    }
    const named = hasOwn(module, request.function);
    const fallback = module.default != null && hasOwn(module.default, request.function);
    let fn = named ? module[request.function] : undefined;
    if (typeof fn !== 'function' && fallback) fn = module.default[request.function];
    if (typeof fn !== 'function')
        return named || fallback ? { outcome: 'error', what: 'target is not callable' }
            : { outcome: 'missing', what: 'function' };
    frame('invoking');
    let value;
    try {
        value = await fn(...request.args);
    } catch (error) {
        // A thrown non-Error is the target's behaviour; it never matches an expectation.
        if (!(error instanceof Error)) return { outcome: 'nonportable', kind: 'non-Error throw' };
        const mro = [];
        let proto = getPrototypeOf(error);
        while (proto && mro.length < 32) {
            const type = proto.constructor;
            if (typeof type?.name === 'string')
                mro.push(TRUSTED.has(type.name) && TRUSTED.get(type.name) !== type ? '~' + type.name : type.name);
            proto = getPrototypeOf(proto);
        }
        // The message is candidate data, like a return value; bounded and never trusted.
        let message = '';
        try {
            message = typeof error.message === 'string' ? error.message.slice(0, 1000) : '';
        } catch {
            message = '';
        }
        return { outcome: 'raises', mro, message };
    }
    const kind = nonportable(value, 0);
    return kind ? { outcome: 'nonportable', kind } : { outcome: 'return', value };
}

let wire;
try {
    wire = stringify(await invoke());
} catch {
    wire = '{"outcome":"error","what":"invalid response"}';
}
frame('result ' + wire);
// Exit now: pending timers, handles or process.exitCode set by candidate code
// must not delay or change a completed response.
exit(0);

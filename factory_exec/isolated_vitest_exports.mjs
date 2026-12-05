// Core-owned worker: report the exported names of one changed module as data.
// It runs candidate code (the module body) in its own child process; the
// harness validates the names and never imports the module itself.
import { lstatSync, realpathSync, writeSync } from 'node:fs';
import { resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const [workdir, moduleName] = process.argv.slice(2);
const write = writeSync;
const exit = process.exit.bind(process);
const stringify = JSON.stringify;
const FRAME = '\n\x1eFACTORY-ORACLE/2 ';
const toStderr = process.stderr.write.bind(process.stderr);
process.stdout.write = (chunk, encoding, callback) => toStderr(chunk, encoding, callback);

async function list() {
    const root = realpathSync(workdir);
    const target = resolve(root, moduleName);
    if (!target.startsWith(root + sep)) return { outcome: 'error', what: 'path' };
    try {
        if (!lstatSync(target).isFile() || realpathSync(target) !== target) return { outcome: 'error', what: 'module path' };
    } catch {
        return { outcome: 'error', what: 'module path' };
    }
    let module;
    try {
        module = await import(pathToFileURL(target).href);
    } catch {
        return { outcome: 'error', what: 'import failed' };
    }
    const functions = [], other = [];
    for (const name of Object.keys(module)) (typeof module[name] === 'function' && name !== 'default' ? functions : other).push(name);
    return { outcome: 'exports', functions: functions.slice(0, 65), other: other.slice(0, 65) };
}

let wire;
try {
    wire = stringify(await list());
} catch {
    wire = '{"outcome":"error","what":"invalid response"}';
}
write(1, FRAME + 'result ' + wire + '\n');
exit(0);

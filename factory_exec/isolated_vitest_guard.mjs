// Core-owned Vitest setup file, loaded in the test worker before any test.
// Defence in depth for T1: a test or base module must not load or read a
// Developer-changed source through Node's own loader or the file system,
// bypassing the harness proxies. Unsupported use is never a pass.
import fs from 'node:fs';
import module from 'node:module';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const changed = new Set(JSON.parse(process.env.FACTORY_ISOLATED_SOURCES || '[]'));
const refused = (what) => { throw new Error('candidate isolation: ' + what); };
const isChanged = (target) => {
    try {
        const path = typeof target === 'string' ? target
            : target instanceof URL ? fileURLToPath(target) : Buffer.isBuffer(target) ? target.toString() : null;
        return path !== null && changed.has(resolve(path));
    } catch {
        return false;
    }
};

if (typeof module.registerHooks !== 'function') refused('loader hooks unavailable');
module.registerHooks({
    resolve(specifier, context, nextResolve) {
        const result = nextResolve(specifier, context);
        if (result.url?.startsWith('file:') && changed.has(resolve(fileURLToPath(result.url)))) refused('direct load');
        return result;
    },
});

for (const name of ['readFileSync', 'openSync', 'createReadStream', 'readFile', 'open']) {
    const original = fs[name];
    fs[name] = function guarded(target, ...rest) {
        if (isChanged(target)) refused('direct read');
        return original.call(this, target, ...rest);
    };
}
for (const name of ['readFile', 'open']) {
    const original = fs.promises[name];
    fs.promises[name] = function guarded(target, ...rest) {
        if (isChanged(target)) return Promise.reject(new Error('candidate isolation: direct read'));
        return original.call(this, target, ...rest);
    };
}

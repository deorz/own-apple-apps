// Browser API test double for privacy-sensitive polling/copy behavior.
// Run: node tests/frontend_behavior.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../src/ownapps/web/static/forms.js'), 'utf8');
class Element {
    constructor(editable = false) { this.editable = editable; this.listeners = {}; this.hidden = true; this.textContent = ''; }
    matches() { return this.editable; }
    addEventListener(name, callback) { this.listeners[name] = callback; }
    get value() { throw new Error('credential values must not be read'); }
}
function browser({livePage = true, copy = false, credentialForm = false, writeText} = {}) {
    const events = {}, windowEvents = {}, timers = new Map(), navigations = [], requests = [];
    let timerId = 0;
    const status = new Element(), retry = new Element(), open = new Element();
    const live = {dataset: {updatesUrl: '/orders/synthetic/updates', pageUrl: '/orders/synthetic', version: 'a'.repeat(64)}, querySelector: selector => ({'[data-live-message]': status, '[data-live-retry]': retry, '[data-live-open]': open}[selector])};
    const copyButton = new Element(), target = new Element();
    copyButton.dataset = {copyTarget: 'access-code', copyLabel: 'Код скопирован'};
    target.textContent = 'synthetic-one-time-code';
    const document = {
        hidden: false, activeElement: null,
        querySelector: selector => ({'[data-live-page]': livePage ? live : null, '[data-copy-status]': status, '[data-preserve-draft], [data-feedback-panel]:not([hidden]), details[open]': credentialForm ? {} : null}[selector] || null),
        querySelectorAll: selector => selector === '[data-copy-target]' && copy ? [copyButton] : [],
        getElementById: id => id === 'access-code' ? target : null,
        addEventListener: (name, callback) => { events[name] = callback; },
        createRange: () => ({selectNodeContents: () => {}}),
    };
    const window = {location: {replace: value => navigations.push(value)}, addEventListener: (name, callback) => { windowEvents[name] = callback; }, getSelection: () => ({removeAllRanges() {}, addRange() {}})};
    const context = {document, window, navigator: {clipboard: {writeText}}, Element, HTMLFormElement: class {}, AbortController,
        setTimeout: (callback, delay) => { timers.set(++timerId, {callback, delay}); return timerId; }, clearTimeout: id => timers.delete(id),
        fetch: (url, options) => new Promise(resolve => requests.push({url, options, resolve})),
    };
    vm.runInNewContext(source, context);
    const runTimer = () => { const entry = [...timers].find(([, timer]) => timer.delay !== 12000); assert.ok(entry, 'poll timer scheduled'); timers.delete(entry[0]); entry[1].callback(); };
    const answer = async (payload, httpStatus = 200) => { requests.at(-1).resolve({ok: httpStatus === 200, status: httpStatus, json: async () => payload}); await new Promise(setImmediate); };
    return {document, events, windowEvents, timers, requests, navigations, status, retry, open, copyButton, runTimer, answer};
}
(async () => {
    const idle = browser(); idle.runTimer();
    assert.equal(idle.requests[0].url, '/orders/synthetic/updates');
    assert.equal(idle.requests[0].options.credentials, 'same-origin');
    assert.equal(idle.requests[0].options.method, undefined, 'fetch defaults to GET');
    await idle.answer({version: 'b'.repeat(64), message: 'Ожидается код'});
    assert.deepEqual(idle.navigations, ['/orders/synthetic']);

    const typing = browser(); const input = new Element(true);
    typing.events.input({target: input}); typing.runTimer();
    typing.retry.listeners.click();
    assert.equal(typing.requests.length, 1, 'only one request in flight');
    await typing.answer({version: 'b'.repeat(64), message: 'Попытка завершена'});
    assert.deepEqual(typing.navigations, []);
    assert.equal(typing.open.hidden, false);
    assert.equal(typing.status.textContent, 'Попытка завершена');
    typing.windowEvents.pagehide(); typing.windowEvents.pageshow({persisted: true}); typing.runTimer();
    await typing.answer({version: 'c'.repeat(64), message: 'Новый статус'});
    assert.deepEqual(typing.navigations, [], 'dirty draft survives BFCache');

    const focus = browser(); focus.document.activeElement = input; focus.runTimer();
    await focus.answer({version: 'b'.repeat(64), message: 'Новый статус'});
    assert.deepEqual(focus.navigations, [], 'focused autofill field is preserved without input event');
    focus.document.hidden = true; focus.events.visibilitychange();
    assert.equal(focus.timers.size, 0, 'hidden tab pauses polling');

    const autofill = browser({credentialForm: true}); autofill.runTimer();
    await autofill.answer({version: 'b'.repeat(64), message: 'Попытка завершена'});
    assert.deepEqual(autofill.navigations, [], 'unfocused silent credential autofill is preserved');

    const lost = browser(); lost.runTimer(); await lost.answer({}, 401);
    assert.equal(lost.open.href, '/orders/synthetic/login');
    assert.equal(lost.open.hidden, false);
    assert.equal(lost.timers.size, 0, 'terminal access loss stops retries');
    assert.deepEqual(lost.navigations, []);
    const network = browser(); network.runTimer(); await network.answer({}, 503);
    assert.equal(network.retry.hidden, false);
    assert.ok([...network.timers.values()].some(timer => timer.delay === 15000));

    let copied = 0;
    const created = browser({livePage: false, copy: true, writeText: async value => { assert.equal(value, 'synthetic-one-time-code'); copied++; }});
    assert.equal(created.timers.size, 0, 'one-time POST response never polls');
    assert.equal(copied, 0, 'copy needs a user click');
    await created.copyButton.listeners.click(); assert.equal(copied, 1); assert.equal(created.status.textContent, 'Код скопирован');
    const blocked = browser({livePage: false, copy: true, writeText: async () => { throw new Error(); }});
    await blocked.copyButton.listeners.click(); assert.match(blocked.status.textContent, /скопируйте его вручную/);
    console.log('PASS: GET polling, draft/focus/BFCache preservation, terminal/backoff/visibility, explicit copy/fallback');
})().catch(error => { console.error(error); process.exitCode = 1; });

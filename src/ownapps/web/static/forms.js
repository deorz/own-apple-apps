/* Progressive enhancement. Credential fields are never read or replayed.
 * Clipboard writes require a user click; form drafts stay only in the DOM.
 */
(() => {
    let dirty = false;
    let submitted = false;
    let stopped = false;
    let timer;
    let controller;
    const buttons = new Map();
    const live = document.querySelector('[data-live-page]');
    const interval = live?.dataset.pollSeconds === '30' ? 30000 : 5000;
    const editable = (element) => element instanceof Element && element.matches('input:not([type="hidden"]), select, textarea, [contenteditable="true"]');
    const busyEditing = () => dirty || editable(document.activeElement) || Boolean(document.querySelector('[data-preserve-draft], [data-feedback-panel]:not([hidden]), details[open]'));
    document.addEventListener('input', (event) => { if (editable(event.target)) dirty = true; });
    document.addEventListener('change', (event) => { if (editable(event.target)) dirty = true; });

    document.querySelectorAll('[data-result-form]').forEach((form) => {
        const result = form.querySelector('[data-result-select]');
        const problem = form.querySelector('[data-result-problem]');
        const update = () => { problem.hidden = result.value !== 'failed'; };
        result.addEventListener('change', update);
        update();
    });
    document.querySelectorAll('.app-icon img').forEach((icon) => {
        const fallback = () => { icon.hidden = true; };
        icon.addEventListener('error', fallback);
        if (icon.complete && icon.naturalWidth === 0) fallback();
    });
    document.querySelectorAll('[data-app-chooser]').forEach((chooser) => {
        const search = chooser.querySelector('[data-app-search]');
        search.addEventListener('input', () => {
            const query = search.value.trim().toLocaleLowerCase('ru');
            let found = false;
            chooser.querySelectorAll('[data-known-app]').forEach((entry) => {
                const selected = entry.querySelector('input').checked;
                entry.hidden = !selected && !entry.dataset.search.toLocaleLowerCase('ru').includes(query);
                if (!entry.hidden) found = true;
            });
            chooser.querySelectorAll('[data-app-category]').forEach((category) => {
                category.hidden = !category.querySelector('[data-known-app]:not([hidden])');
            });
            chooser.querySelector('[data-app-empty]').hidden = found;
        });
    });
    const panelOrigins = new Map();
    document.querySelectorAll('[data-feedback-open]').forEach((link) => {
        link.addEventListener('click', (event) => {
            const panel = document.getElementById(link.dataset.feedbackOpen);
            if (!panel) return;
            event.preventDefault();
            document.querySelectorAll('[data-feedback-panel]').forEach((other) => { other.hidden = other !== panel; });
            panel.hidden = false;
            panelOrigins.set(panel, link);
            panel.querySelector('h3').focus();
        });
    });
    const closePanel = (panel) => {
        panel.hidden = true;
        panelOrigins.get(panel)?.focus();
    };
    document.querySelectorAll('[data-feedback-close]').forEach((button) => {
        button.addEventListener('click', () => closePanel(button.closest('[data-feedback-panel]')));
    });
    document.addEventListener('keydown', (event) => {
        const panel = document.querySelector('[data-feedback-panel]:not([hidden])');
        if (event.key === 'Escape' && panel) { event.preventDefault(); closePanel(panel); }
    });
    document.querySelectorAll('[data-copy-target]').forEach((button) => {
        button.addEventListener('click', async () => {
            const target = document.getElementById(button.dataset.copyTarget);
            const status = document.querySelector('[data-copy-status]');
            if (!target || !status) return;
            try {
                if (!navigator.clipboard?.writeText) throw new Error();
                await navigator.clipboard.writeText(target.textContent.trim());
                status.textContent = button.dataset.copyLabel;
            } catch {
                const selection = window.getSelection();
                const range = document.createRange();
                range.selectNodeContents(target);
                selection?.removeAllRanges();
                selection?.addRange(range);
                status.textContent = 'Браузер не разрешил копирование. Текст выделен: скопируйте его вручную.';
            }
        });
    });

    const schedule = (delay = interval) => {
        clearTimeout(timer);
        if (live && !stopped && !submitted && !document.hidden) timer = setTimeout(poll, delay);
    };
    async function poll() {
        if (!live || stopped || submitted || document.hidden || controller) return;
        controller = new AbortController();
        const timeout = setTimeout(() => controller?.abort(), 12000);
        let delay = interval;
        try {
            const response = await fetch(live.dataset.updatesUrl, {headers: {'Accept': 'application/json'}, credentials: 'same-origin', cache: 'no-store', signal: controller.signal});
            if ([401, 403, 404, 410].includes(response.status)) {
                live.querySelector('[data-live-message]').textContent = response.status === 401 ? 'Войдите, чтобы продолжить проверку статуса.' : 'Доступ к заказу закрыт. Обратитесь к исполнителю.';
                const link = live.querySelector('[data-live-open]');
                link.href = response.status === 401 ? live.dataset.pageUrl + '/login' : '/';
                link.textContent = response.status === 401 ? 'Перейти ко входу' : 'На главную';
                link.hidden = false;
                live.querySelector('[data-live-retry]').hidden = true;
                stopped = true;
                return;
            }
            if (!response.ok) throw new Error();
            const update = await response.json();
            if (typeof update.version !== 'string' || !/^[a-f0-9]{64}$/.test(update.version) || typeof update.message !== 'string') throw new Error();
            if (stopped || submitted || document.hidden) return;
            live.querySelector('[data-live-retry]').hidden = true;
            live.querySelector('[data-live-message]').textContent = update.message;
            if (update.version !== live.dataset.version) {
                if (!busyEditing()) {
                    // Only marked GET pages may navigate; never created POST/code responses.
                    window.location.replace(live.dataset.pageUrl);
                    stopped = true;
                } else {
                    live.querySelector('[data-live-open]').hidden = false;
                }
            }
        } catch {
            if (!stopped && !submitted && !document.hidden) {
                live.querySelector('[data-live-message]').textContent = 'Не удалось проверить статус. Пробуем восстановить связь.';
                live.querySelector('[data-live-retry]').hidden = false;
            }
            delay = Math.max(interval, 15000);
        } finally {
            clearTimeout(timeout);
            controller = null;
            schedule(delay);
        }
    }
    live?.querySelector('[data-live-retry]').addEventListener('click', () => { clearTimeout(timer); poll(); });
    document.addEventListener('visibilitychange', () => {
        clearTimeout(timer);
        if (document.hidden) controller?.abort();
        else schedule(1000);
    });
    window.addEventListener('pagehide', () => { stopped = true; clearTimeout(timer); controller?.abort(); });
    schedule();

    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== 'post') return;
        if (form.dataset.submitting === 'true') { event.preventDefault(); return; }
        submitted = true;
        clearTimeout(timer);
        controller?.abort();
        form.dataset.submitting = 'true';
        form.setAttribute('aria-busy', 'true');
        const button = event.submitter || form.querySelector('button[type="submit"], button:not([type])');
        if (button) {
            buttons.set(button, {disabled: button.disabled, text: button.textContent});
            button.disabled = true;
            button.textContent = form.dataset.submitLabel || 'Выполняем действие…';
        }
        const status = form.querySelector('.submit-status');
        if (status) { status.hidden = false; status.textContent = form.dataset.submitLabel || 'Выполняем действие…'; }
    });
    window.addEventListener('pageshow', (event) => {
        if (!event.persisted) return;
        stopped = submitted = false;
        buttons.forEach((original, button) => { button.disabled = original.disabled; button.textContent = original.text; });
        buttons.clear();
        document.querySelectorAll('form[data-submitting]').forEach((form) => {
            delete form.dataset.submitting;
            form.removeAttribute('aria-busy');
            const status = form.querySelector('.submit-status');
            if (status) status.hidden = true;
        });
        // Keep dirty drafts across BFCache restores; polling respects them too.
        schedule(1000);
    });
})();

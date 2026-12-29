(() => {
    const connect = (frame) => {
        let observer;
        const resize = () => {
            observer?.disconnect();
            try {
                const body = frame.contentDocument?.body;
                if (!body) return;
                const sync = () => {
                    frame.height = String(Math.ceil(body.getBoundingClientRect().height) + 2);
                };
                sync();
                if (typeof ResizeObserver === 'function') {
                    observer = new ResizeObserver(sync);
                    observer.observe(body);
                }
            } catch {
                // A different admin origin can still open the console in its own tab.
            }
        };
        frame.addEventListener('load', resize);
        resize();
    };

    const init = () => document.querySelectorAll('.microscience-diagnostics-frame').forEach(connect);
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init, { once: true });
    } else {
        init();
    }
})();

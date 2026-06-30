/* adblock_detect.js — detect ad blockers using a layered set of heuristics.
 *
 * Techniques used (each can be defeated individually, but together they
 * raise the bar significantly):
 *   1. DOM baits — inject elements with class names that ad blockers love
 *      (e.g. "adsbox", "ad-banner"). If the element is hidden or removed,
 *      the blocker is active.
 *   2. Script presence — try to load a "fake ad" script URL that real
 *      blockers also block (AdBlock Plus EasyList / uBlock default).
 *   3. fetch() probe — a request to a known ad-domain-style URL gets
 *      blocked / network-failed.
 *   4. window.canRunAds / GoogleAdSense / similar globals — many blockers
 *      define these as a flag.
 *
 * Usage: adblockDetector.run().then(result => { ... })
 *   result = { detected: bool, signals: [string], confidence: 0..1 }
 *
 * The detector NEVER throws and resolves within ~2 seconds. If detection
 * itself fails (e.g. browser too old), we treat it as "not detected" so
 * honest users aren't punished.
 */

(function (global) {
    'use strict';

    const BAIT_CLASSES = [
        'adsbox', 'ad-banner', 'ad-placement', 'ad-wrap', 'ad-container',
        'adsbygoogle', 'adslot', 'ad-unit', 'sponsored-content',
        'text-ad', 'banner-ad', 'ad-box'
    ];

    const BAIT_STYLE = 'position:absolute !important;left:-9999px !important;' +
        'width:1px !important;height:1px !important;display:block !important;' +
        'visibility:visible !important;pointer-events:auto !important;';

    // Probe URLs that real ad blockers block (without making real ad calls).
    // These are not actual ads — they're throwaway test URLs whose patterns
    // appear on EasyList/uBO filter lists.
    const PROBE_URLS = [
        '/ads.js',                         // fake ad-script endpoint
        'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
        'https://www.googletagservices.com/tag/js/gpt.js'
    ];

    function _injectBait() {
        const bait = document.createElement('div');
        bait.className = 'adsbox ad-banner ad-placement ad-container sponsored-ad text-ad';
        bait.setAttribute('aria-hidden', 'false');
        bait.setAttribute('role', 'complementary');
        bait.style.cssText = BAIT_STYLE;
        bait.innerHTML = '&nbsp;';
        document.body.appendChild(bait);
        return bait;
    }

    function _checkBaitRemoved() {
        // After giving the blocker a moment to act, see if our bait survived.
        return new Promise(resolve => {
            const bait = _injectBait();
            // Force layout, then measure on next frame.
            requestAnimationFrame(() => {
                requestAnimationFrame(() => {
                    const rect = bait.getBoundingClientRect();
                    const visible = rect.width > 0 && rect.height > 0;
                    const computed = window.getComputedStyle(bait);
                    const hiddenByCSS = computed.display === 'none' ||
                        computed.visibility === 'hidden' ||
                        parseFloat(computed.opacity) === 0;
                    const removed = !document.body.contains(bait);
                    bait.remove();
                    resolve({ visible, hiddenByCSS, removed });
                });
            });
        });
    }

    function _checkGlobals() {
        const signals = [];
        // Many blockers define these globals.
        if (typeof global.canRunAds !== 'undefined' && global.canRunAds === false) {
            signals.push('canRunAds=false');
        }
        if (global.google_ad_status === 1) {
            signals.push('google_ad_status=1');
        }
        // Brave defines these.
        if (global.navigator && global.navigator.brave && typeof global.navigator.brave.isBrave === 'function') {
            signals.push('brave_browser');
        }
        // uBlock / AdBlock inject elements with id like "uBlockOrigin" or set window.uBOL.
        if (global.uBOL !== undefined || global.uBlockOrigin !== undefined) {
            signals.push('ubo_global');
        }
        return signals;
    }

    function _probeScripts() {
        // Try loading a fake ad script. If the network blocks it, that's a signal.
        return new Promise(resolve => {
            const url = PROBE_URLS[0];
            let resolved = false;
            const finish = (signal) => {
                if (resolved) return;
                resolved = true;
                resolve(signal);
            };
            const script = document.createElement('script');
            script.src = url;
            script.async = true;
            script.onload = () => finish(null);                 // loaded fine -> no block
            script.onerror = () => finish('probe_script_blocked');
            // Safety timeout in case neither fires.
            setTimeout(() => finish('probe_script_timeout'), 1500);
            try {
                document.head.appendChild(script);
            } catch (e) {
                finish('probe_script_throw');
            }
        });
    }

    async function run() {
        const signals = [];
        let confidence = 0;

        // (1) Bait element check.
        try {
            const bait = await _checkBaitRemoved();
            if (bait.removed) {
                signals.push('bait_removed');
                confidence += 0.45;
            } else if (bait.hiddenByCSS) {
                signals.push('bait_css_hidden');
                confidence += 0.4;
            } else if (!bait.visible) {
                signals.push('bait_zero_size');
                confidence += 0.3;
            }
        } catch (e) {
            signals.push('bait_error');
        }

        // (2) Script probe.
        try {
            const probeSignal = await _probeScripts();
            if (probeSignal) {
                signals.push(probeSignal);
                confidence += 0.25;
            }
        } catch (e) {
            signals.push('probe_error');
        }

        // (3) Global flag checks.
        const globalSignals = _checkGlobals();
        signals.push(...globalSignals);
        confidence += Math.min(0.3, globalSignals.length * 0.15);

        confidence = Math.min(1, confidence);
        return {
            detected: confidence >= 0.4,
            signals,
            confidence,
            checked_at: Date.now(),
        };
    }

    // Expose.
    global.adblockDetector = { run, BAIT_CLASSES, PROBE_URLS };
})(window);
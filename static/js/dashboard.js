// =============================================================================
// Dashboard JS — editor, file management, ZIP-to-JAR, run pipeline
// =============================================================================

// ---- Global state ----
let editor;
let currentFile = 'Main.java';
let files = {
    'Main.java': getHelloWorldTemplate()
};
let autoRunEnabled = false;
let currentJarSession = null;
let typingTimer;

// Java identifier validator (mirror of backend rule)
const JAVA_ID_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

// Properly escape user input for safe HTML insertion
function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
        .replace(/\n/g, '<br>');
}

// Run-request token to ignore stale responses
let runRequestId = 0;

// =============================================================================
// Monaco initialization
// =============================================================================
(function initMonaco() {
    if (typeof require === 'undefined') {
        console.error('Monaco loader failed to load');
        const el = document.getElementById('editor-container');
        if (el) el.innerHTML = '<div style="padding:20px;color:#f48771">Failed to load Monaco Editor. Check your internet connection.</div>';
        return;
    }
    require.config({ paths: { vs: 'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.45.0/min/vs' }});
    require(['vs/editor/editor.main'], function () {
        editor = monaco.editor.create(document.getElementById('editor-container'), {
            value: files['Main.java'],
            language: 'java',
            theme: currentThemeIsLight() ? 'vs' : 'vs-dark',
            automaticLayout: true,
            minimap: { enabled: true },
            fontSize: 14,
            fontFamily: 'Consolas, Monaco, monospace',
            lineNumbers: 'on',
            roundedSelection: false,
            scrollBeyondLastLine: false,
            readOnly: false,
            cursorStyle: 'line',
            autoIndent: 'full',
            formatOnPaste: true,
            formatOnType: true
        });

        editor.onDidChangeModelContent(() => {
            files[currentFile] = editor.getValue();
            // Update token cost preview (debounced so we don't spam the server).
            clearTimeout(window._costPreviewTimer);
            window._costPreviewTimer = setTimeout(refreshCostPreview, 400);
            if (autoRunEnabled) {
                clearTimeout(typingTimer);
                typingTimer = setTimeout(runCode, 1000);
            }
        });

        // Initial cost preview + balance fetch on first load.
        setTimeout(() => {
            refreshCostPreview();
            refreshTokenBalance();
            refreshDailyReward();
            // Run ad-blocker detection on first load (silent — banner only,
            // unless user hasn't dismissed the modal in this session).
            if (!sessionStorage.getItem('adblock_modal_dismissed')) {
                runAdblockDetection({ silent: false });
            } else {
                runAdblockDetection({ silent: true });
            }
        }, 200);
    }, function (err) {
        console.error('Monaco require error:', err);
        const el = document.getElementById('editor-container');
        if (el) el.innerHTML = '<div style="padding:20px;color:#f48771">Failed to initialize editor: ' + (err && err.message ? err.message : err) + '</div>';
    });
})();

// =============================================================================
// Theme sync — base.html owns the toggle, but Monaco's theme must follow.
// =============================================================================
function currentThemeIsLight() {
    return !document.getElementById('app-body').classList.contains('dark');
}

window.__onThemeChange = function () {
    if (editor && monaco) {
        monaco.editor.setTheme(currentThemeIsLight() ? 'vs' : 'vs-dark');
    }
};

// =============================================================================
// Templates
// =============================================================================
function getHelloWorldTemplate() {
    return `public class Main {
    public static void main(String[] args) {
        System.out.println("Hello, World!");
        System.out.println("Welcome to Auto Java Compiler!");
    }
}`;
}

function getOOPTemplate() {
    return `public class Main {
    static class Person {
        private String name;
        private int age;

        public Person(String name, int age) {
            this.name = name;
            this.age = age;
        }

        public void introduce() {
            System.out.println("Hi, I'm " + name + " and I'm " + age + " years old.");
        }
    }

    public static void main(String[] args) {
        Person person = new Person("Alice", 25);
        person.introduce();

        Employee emp = new Employee("Bob", 30, "Engineer");
        emp.introduce();
        emp.work();
    }

    static class Employee extends Person {
        private String job;

        public Employee(String name, int age, String job) {
            super(name, age);
            this.job = job;
        }

        public void work() {
            System.out.println(name + " is working as a " + job + ".");
        }
    }
}`;
}

function getLoopTemplate() {
    return `public class Main {
    public static void main(String[] args) {
        System.out.println("For Loop:");
        for (int i = 1; i <= 5; i++) {
            System.out.println("Iteration: " + i);
        }

        System.out.println("\\nWhile Loop:");
        int j = 1;
        while (j <= 3) {
            System.out.println("Count: " + j);
            j++;
        }
    }
}`;
}

function getArrayTemplate() {
    return `import java.util.Arrays;

public class Main {
    public static void main(String[] args) {
        int[] numbers = {5, 2, 8, 1, 9};

        System.out.println("Original: " + Arrays.toString(numbers));
        Arrays.sort(numbers);
        System.out.println("Sorted: " + Arrays.toString(numbers));

        System.out.println("\\nEnhanced for loop:");
        for (int num : numbers) {
            System.out.print(num + " ");
        }
    }
}`;
}

function getFileIOTemplate() {
    return `import java.io.*;

public class Main {
    public static void main(String[] args) {
        String filename = "test.txt";

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
            writer.write("Hello from Java!");
            writer.newLine();
            writer.write("This is a file I/O example.");
            System.out.println("File written successfully!");
        } catch (IOException e) {
            System.err.println("Error writing: " + e.getMessage());
        }

        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            System.out.println("\\nFile contents:");
            while ((line = reader.readLine()) != null) {
                System.out.println(line);
            }
        } catch (IOException e) {
            System.err.println("Error reading: " + e.getMessage());
        }
    }
}`;
}

function loadTemplate(type) {
    const templates = {
        'hello':  getHelloWorldTemplate(),
        'oop':    getOOPTemplate(),
        'loop':   getLoopTemplate(),
        'array':  getArrayTemplate(),
        'fileio': getFileIOTemplate()
    };

    if (templates[type]) {
        files[currentFile] = templates[type];
        if (editor) editor.setValue(templates[type]);
        addOutput('Loaded template: ' + type, 'info');
        event.target.value = '';
    }
}

// =============================================================================
// File management
// =============================================================================
function newFile() {
    const raw = prompt('Enter file name (e.g., Test.java):');
    if (!raw) return;
    const name = raw.trim();
    if (!name || /[\/\\:\0]|\.\./.test(name) || name.length > 100) {
        alert('Invalid file name.');
        return;
    }
    if (!name.endsWith('.java')) {
        alert('File name must end with .java');
        return;
    }
    const base = name.replace(/\.java$/, '');
    if (!JAVA_ID_RE.test(base)) {
        alert('Invalid class name. Use letters/digits/underscore, start with a letter or underscore.');
        return;
    }
    if (files[name]) {
        alert('File already exists: ' + name);
        return;
    }
    files[name] = `public class ${base} {\n    \n}\n`;
    addFileToList(name);
    switchFile(name);
}

function addFileToList(name) {
    const list = document.getElementById('file-list');
    const div = document.createElement('div');
    div.className = 'file-item tab-inactive px-3 py-2 rounded cursor-pointer text-sm flex items-center gap-2 hover:bg-gray-700 transition';
    div.dataset.file = name;
    const icon = document.createElement('i');
    icon.className = 'fab fa-java text-orange-500';
    const span = document.createElement('span');
    span.textContent = name;
    div.appendChild(icon);
    div.appendChild(span);
    div.onclick = () => switchFile(name);
    list.appendChild(div);
    addTabToBar(name);
}

function addTabToBar(name) {
    const tabs = document.getElementById('tabs');
    const tab = document.createElement('div');
    tab.className = 'tab-inactive px-4 py-2 text-sm cursor-pointer flex items-center gap-2 whitespace-nowrap';
    tab.dataset.file = name;
    const tIcon = document.createElement('i');
    tIcon.className = 'fab fa-java text-orange-500';
    const tSpan = document.createElement('span');
    tSpan.textContent = name;
    const tClose = document.createElement('i');
    tClose.className = 'fas fa-times ml-2 hover:text-red-400';
    tClose.onclick = (e) => { e.stopPropagation(); closeFile(name); };
    tab.appendChild(tIcon);
    tab.appendChild(tSpan);
    tab.appendChild(tClose);
    tab.onclick = () => switchFile(name);
    tabs.appendChild(tab);
}

function switchFile(name) {
    if (editor && currentFile && files[currentFile] !== undefined) {
        files[currentFile] = editor.getValue();
    }
    currentFile = name;

    document.querySelectorAll('.file-item').forEach(el => {
        el.className = el.dataset.file === name ?
            'file-item tab-active px-3 py-2 rounded cursor-pointer text-sm flex items-center gap-2' :
            'file-item tab-inactive px-3 py-2 rounded cursor-pointer text-sm flex items-center gap-2 hover:bg-gray-700 transition';
    });

    document.querySelectorAll('#tabs > div').forEach(el => {
        if (el.dataset.file === name) {
            el.className = 'tab-active px-4 py-2 text-sm cursor-pointer flex items-center gap-2 whitespace-nowrap';
        } else {
            el.className = 'tab-inactive px-4 py-2 text-sm cursor-pointer flex items-center gap-2 whitespace-nowrap';
        }
    });

    if (editor) editor.setValue(files[name] || '');
}

function closeFile(name) {
    if (Object.keys(files).length <= 1) {
        alert('Cannot close the last file!');
        return;
    }
    if (currentFile && editor && files[currentFile] !== undefined) {
        files[currentFile] = editor.getValue();
    }
    delete files[name];

    const remaining = Object.keys(files).find(f => f !== name);
    if (!remaining) return;

    document.querySelectorAll(`[data-file="${CSS.escape(name)}"]`).forEach(el => el.remove());

    currentFile = remaining;
    if (editor) editor.setValue(files[remaining] || '');
    document.querySelectorAll('.file-item').forEach(el => {
        el.className = el.dataset.file === remaining ?
            'file-item tab-active px-3 py-2 rounded cursor-pointer text-sm flex items-center gap-2' :
            'file-item tab-inactive px-3 py-2 rounded cursor-pointer text-sm flex items-center gap-2 hover:bg-gray-700 transition';
    });
    document.querySelectorAll('#tabs > div').forEach(el => {
        if (el.dataset.file === remaining) {
            el.className = 'tab-active px-4 py-2 text-sm cursor-pointer flex items-center gap-2 whitespace-nowrap';
        } else {
            el.className = 'tab-inactive px-4 py-2 text-sm cursor-pointer flex items-center gap-2 whitespace-nowrap';
        }
    });
}

// =============================================================================
// Run / output
// =============================================================================
async function runCode() {
    if (!editor) return;
    const code = editor.getValue();
    const className = (currentFile || 'Main.java').replace(/\.java$/, '');

    const requestId = ++runRequestId;
    addOutput('Compiling...', 'info');

    try {
        const response = await fetch('/api/compile', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code, className })
        });

        const data = await response.json();
        if (requestId !== runRequestId) return;

        if (data.success) {
            addOutput('✓ Compilation successful!', 'success');
            if (data.output) addOutput(data.output, 'output');
            if (data.error)  addOutput(data.error, 'warn');
            // Refresh balance — we just spent tokens.
            refreshTokenBalance();
        } else if (response.status === 402 && data.code === 'insufficient_tokens') {
            // Token-gated rejection. Show a friendly prompt to watch an ad.
            const need = data.cost ? data.cost.tokens_required : '?';
            const have = data.balance != null ? data.balance : '?';
            addOutput(`✗ Not enough tokens — need ${need}, have ${have}. Watch an ad to earn more.`, 'error');
            showTokenMsg(`Not enough tokens (${have}/${need}). Watch an ad to earn more.`, 'warn');
        } else {
            addOutput('✗ ' + (data.error || 'Compilation failed!'), 'error');
        }
    } catch (err) {
        if (requestId !== runRequestId) return;
        addOutput('Error: ' + err.message, 'error');
    }
}

// ---------- Token system (UI) ----------

let tokenConfig = { tokens_per_kb: 1, ad_reward_tokens: 10, ad_cooldown_seconds: 30 };

async function refreshTokenBalance() {
    try {
        const r = await fetch('/api/tokens/balance');
        if (!r.ok) return;
        const data = await r.json();
        if (data.success) {
            document.getElementById('token-balance').textContent = data.balance.balance;
            tokenConfig = data.config;
            document.getElementById('ad-reward-amt').textContent = data.config.ad_reward_tokens;
        }
    } catch (e) { /* silent */ }
}

async function refreshCostPreview() {
    if (!editor) return;
    const code = editor.getValue();
    try {
        const r = await fetch('/api/tokens/quote', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code })
        });
        const data = await r.json();
        if (data.success) {
            const el = document.getElementById('token-cost-preview');
            el.innerHTML = `Compile cost: <span class="text-yellow-200 font-mono">${data.tokens_required} tokens</span> ` +
                           `<span class="text-gray-400">(${data.code_size_kb} KB)</span>`;
        }
    } catch (e) { /* silent */ }
}

let adCooldownTimer = null;
let adblockState = { detected: false, signals: [], confidence: 0 };

// ---------- Ad blocker detection ----------

async function runAdblockDetection({ silent = false } = {}) {
    if (!window.adblockDetector) {
        console.warn('adblockDetector not loaded');
        return adblockState;
    }
    try {
        const result = await window.adblockDetector.run();
        adblockState = result;
        // Always report to server (even if not detected — keeps the record fresh
        // so the server's grace-window logic is honest).
        try {
            await fetch('/api/tokens/report-adblock', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    detected: result.detected,
                    signals: result.signals,
                    confidence: result.confidence,
                }),
            });
        } catch (e) { /* network error — fine */ }

        if (result.detected && !silent) {
            showAdblockModal(result);
        } else if (result.detected) {
            showAdblockBanner(result);
        }
        updateAdButtonForAdblock();
        return result;
    } catch (e) {
        console.warn('adblock detection failed:', e);
        return adblockState;
    }
}

function showAdblockModal(result) {
    const modal = document.getElementById('adblock-modal');
    if (!modal) return;
    document.getElementById('adblock-signals').textContent =
        (result.signals || []).join(', ') || 'unknown';
    modal.classList.remove('hidden');
}

function dismissAdblockModal() {
    const modal = document.getElementById('adblock-modal');
    if (modal) modal.classList.add('hidden');
    showAdblockBanner(adblockState);
    sessionStorage.setItem('adblock_modal_dismissed', '1');
}

function showAdblockBanner(result) {
    const banner = document.getElementById('adblock-banner');
    if (banner) banner.classList.remove('hidden');
}

function dismissAdblockBanner() {
    const banner = document.getElementById('adblock-banner');
    if (banner) banner.classList.add('hidden');
}

async function retryAdblockDetection() {
    dismissAdblockModal();
    dismissAdblockBanner();
    showTokenMsg('Re-checking ad blocker status...', 'ok');
    const result = await runAdblockDetection({ silent: false });
    if (!result.detected) {
        showTokenMsg('Ad blocker no longer detected — you can earn tokens again!', 'ok');
    } else {
        showAdblockModal(result);
    }
}

function updateAdButtonForAdblock() {
    const btn = document.getElementById('watch-ad-btn');
    if (!btn) return;
    if (adblockState.detected) {
        btn.disabled = true;
        btn.classList.add('opacity-50', 'cursor-not-allowed');
        btn.title = 'Ad blocker detected — disable it to watch ads';
    } else {
        btn.disabled = false;
        btn.classList.remove('opacity-50', 'cursor-not-allowed');
        btn.title = '';
    }
}

// ---------- ad blocker guard around watchAd() ----------
// (Watch Ad's network call also passes a `client_adblock_detected` flag so the
// server can confirm — prevents users from bypassing via devtools.)
const _originalWatchAd = null;

async function watchAd() {
    // Frontend anti-adblock guard: if we just detected a blocker, refuse
    // client-side AND tell the server (server has its own check).
    if (adblockState.detected) {
        showAdblockModal(adblockState);
        showTokenMsg('Disable your ad blocker to watch ads.', 'warn');
        return;
    }

    const btn = document.getElementById('watch-ad-btn');
    btn.disabled = true;
    const original = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin mr-1"></i> Watching ad...';

    // Simulate ad duration so the UX feels real.
    await new Promise(r => setTimeout(r, 1500));

    try {
        const r = await fetch('/api/tokens/earn', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ad_id: 'mock-' + Date.now(),
                // Hint to server — server only blocks if BOTH client AND its
                // own stored signal say "blocked".
                client_adblock_detected: adblockState.detected,
            })
        });
        const data = await r.json();
        if (data.success) {
            document.getElementById('token-balance').textContent = data.balance.balance;
            showTokenMsg(`+${data.credited} tokens! Balance: ${data.balance.balance}`, 'ok');
        } else if (data.code === 'adblock_detected') {
            // Server caught a blocker the client missed — refresh detection.
            showAdblockModal({
                detected: true,
                signals: ['server-side check'],
                confidence: 1.0,
            });
            showTokenMsg(data.error || 'Ad blocker detected.', 'error');
        } else if (data.code === 'cooldown') {
            showTokenMsg(`Cooldown — wait ${data.wait_seconds}s.`, 'warn');
            startCooldownCountdown(data.wait_seconds);
        } else {
            showTokenMsg(data.error || 'Ad failed.', 'error');
        }
    } catch (e) {
        showTokenMsg('Network error: ' + e.message, 'error');
    } finally {
        btn.innerHTML = original;
        // Re-enable only if no blocker detected.
        btn.disabled = adblockState.detected;
    }
}

function startCooldownCountdown(seconds) {
    const btn = document.getElementById('watch-ad-btn');
    btn.disabled = true;
    let remaining = seconds;
    clearInterval(adCooldownTimer);
    adCooldownTimer = setInterval(() => {
        remaining -= 1;
        if (remaining <= 0) {
            clearInterval(adCooldownTimer);
            btn.disabled = false;
            showTokenMsg('Ready to watch another ad.', 'ok');
            return;
        }
        btn.innerHTML = `<i class="fas fa-clock mr-1"></i> Wait ${remaining}s`;
    }, 1000);
}

function showTokenMsg(msg, kind) {
    const el = document.getElementById('token-msg');
    el.textContent = msg;
    el.className = 'text-xs ' + (
        kind === 'ok' ? 'text-green-400' :
        kind === 'warn' ? 'text-yellow-400' :
        kind === 'error' ? 'text-red-400' : 'text-gray-300'
    );
    el.classList.remove('hidden');
    if (kind === 'ok') setTimeout(() => el.classList.add('hidden'), 4000);
}

// ---------- Daily Reward flow ----------
//
// Two-phase flow:
//   1. openDailyReward()  -> POST /start   -> we get a session_token
//   2. user "watches" the ad (15s countdown in the modal)
//   3. claimDailyReward() -> POST /claim   -> server verifies elapsed time
//                                              and credits the bonus.

let dailyRewardState = {
    sessionToken: null,
    adStartedAt: null,
    adMinSeconds: 15,
    countdownTimer: null,
    claiming: false,
};

async function refreshDailyReward() {
    try {
        const r = await fetch('/api/tokens/daily-reward/status');
        if (!r.ok) return;
        const data = await r.json();
        if (!data.success) return;

        document.getElementById('daily-streak').textContent = data.streak;
        document.getElementById('daily-reward-amt').textContent = data.reward_amount;
        document.getElementById('daily-ad-reward-amt').textContent = data.reward_amount;
        dailyRewardState.adMinSeconds = data.ad_min_seconds;

        const btn = document.getElementById('daily-reward-btn');
        const labelEl = document.getElementById('daily-reward-btn-label');
        const statusEl = document.getElementById('daily-reward-status');

        if (data.available && !data.pending) {
            btn.disabled = false;
            btn.classList.remove('opacity-50', 'cursor-not-allowed');
            labelEl.textContent = 'Claim Daily';
            statusEl.innerHTML = `Watch 1 ad to earn <span class="text-purple-200 font-mono">+${data.reward_amount}</span> tokens.`;
        } else if (data.pending) {
            btn.disabled = false;
            btn.classList.remove('opacity-50', 'cursor-not-allowed');
            labelEl.textContent = 'Resume';
            statusEl.innerHTML = `Resume your in-progress reward (${Math.round(data.pending.elapsed_seconds)}s elapsed).`;
        } else {
            btn.disabled = true;
            btn.classList.add('opacity-50', 'cursor-not-allowed');
            labelEl.textContent = 'Claimed Today';
            const hours = Math.floor(data.seconds_until_next / 3600);
            const mins = Math.floor((data.seconds_until_next % 3600) / 60);
            statusEl.innerHTML = `Next reward in <span class="text-purple-200 font-mono">${hours}h ${mins}m</span>.`;
        }
    } catch (e) { /* silent */ }
}

async function openDailyReward() {
    // Block if ad blocker is active.
    if (adblockState.detected) {
        showAdblockModal(adblockState);
        showTokenMsg('Disable your ad blocker to claim the daily reward.', 'warn');
        return;
    }

    const modal = document.getElementById('daily-ad-modal');
    modal.classList.remove('hidden');
    resetDailyAdUI();

    try {
        const r = await fetch('/api/tokens/daily-reward/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ client_adblock_detected: adblockState.detected }),
        });
        const data = await r.json();
        if (!data.success) {
            closeDailyAdModal(false);
            if (data.code === 'already_claimed_today') {
                showTokenMsg(data.error || 'Already claimed today.', 'warn');
                refreshDailyReward();
            } else {
                showTokenMsg(data.error || 'Could not start reward.', 'error');
            }
            return;
        }
        dailyRewardState.sessionToken = data.session_token;
        dailyRewardState.adStartedAt = data.ad_started_at;
        dailyRewardState.adMinSeconds = data.ad_min_seconds;
        startDailyAdCountdown();
    } catch (e) {
        closeDailyAdModal(false);
        showTokenMsg('Network error: ' + e.message, 'error');
    }
}

function resetDailyAdUI() {
    document.getElementById('daily-ad-countdown').textContent = String(dailyRewardState.adMinSeconds || 15);
    document.getElementById('daily-ad-progress').style.width = '0%';
    document.getElementById('daily-ad-claim-btn').disabled = true;
    document.getElementById('daily-ad-spinner').classList.remove('hidden');
}

function startDailyAdCountdown() {
    const total = dailyRewardState.adMinSeconds;
    let elapsed = 0;
    // If we're resuming an in-progress session, account for time already waited.
    if (dailyRewardState.adStartedAt) {
        elapsed = Math.min(total, Math.floor((Date.now() / 1000) - dailyRewardState.adStartedAt));
    }
    const tick = () => {
        elapsed += 1;
        const remaining = Math.max(0, total - elapsed);
        const pct = Math.min(100, (elapsed / total) * 100);
        document.getElementById('daily-ad-countdown').textContent = String(remaining);
        document.getElementById('daily-ad-progress').style.width = pct + '%';
        if (remaining <= 0) {
            clearInterval(dailyRewardState.countdownTimer);
            document.getElementById('daily-ad-claim-btn').disabled = false;
            document.getElementById('daily-ad-spinner').classList.add('hidden');
            document.getElementById('daily-ad-hint').innerHTML =
                '<i class="fas fa-check-circle text-green-400 mr-1"></i> Ad complete — claim your reward!';
        }
    };
    tick();   // immediate update so progress bar reflects resume state
    dailyRewardState.countdownTimer = setInterval(tick, 1000);
}

async function claimDailyReward() {
    if (!dailyRewardState.sessionToken || dailyRewardState.claiming) return;
    dailyRewardState.claiming = true;
    const btn = document.getElementById('daily-ad-claim-btn');
    const original = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin mr-1"></i> Claiming...';

    try {
        const r = await fetch('/api/tokens/daily-reward/claim', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                session_token: dailyRewardState.sessionToken,
                client_adblock_detected: adblockState.detected,
            }),
        });
        const data = await r.json();
        if (data.success) {
            document.getElementById('token-balance').textContent = data.balance.balance;
            document.getElementById('daily-ad-hint').innerHTML =
                `<i class="fas fa-check-circle text-green-400 mr-1"></i> <strong class="text-green-300">+${data.credited} tokens</strong>! Streak: ${data.streak} day${data.streak === 1 ? '' : 's'} 🔥`;
            // Reset for next time
            dailyRewardState.sessionToken = null;
            setTimeout(() => {
                closeDailyAdModal(false);
                refreshDailyReward();
                showTokenMsg(`+${data.credited} daily tokens! Streak: ${data.streak}d`, 'ok');
            }, 2500);
        } else {
            if (data.code === 'too_fast') {
                document.getElementById('daily-ad-hint').innerHTML =
                    `<i class="fas fa-exclamation-triangle text-yellow-400 mr-1"></i> ${data.error}`;
                // restart countdown for the remaining time
                resetDailyAdUI();
                startDailyAdCountdown();
            } else if (data.code === 'adblock_detected') {
                closeDailyAdModal(false);
                showAdblockModal({ detected: true, signals: ['server-side check'], confidence: 1 });
            } else {
                document.getElementById('daily-ad-hint').innerHTML =
                    `<i class="fas fa-exclamation-triangle text-red-400 mr-1"></i> ${data.error || 'Failed.'}`;
            }
        }
    } catch (e) {
        document.getElementById('daily-ad-hint').innerHTML =
            `<i class="fas fa-exclamation-triangle text-red-400 mr-1"></i> Network error: ${e.message}`;
    } finally {
        dailyRewardState.claiming = false;
        btn.innerHTML = original;
    }
}

async function closeDailyAdModal(userCancelled) {
    clearInterval(dailyRewardState.countdownTimer);
    document.getElementById('daily-ad-modal').classList.add('hidden');
    if (userCancelled && dailyRewardState.sessionToken) {
        // Tell server to drop the pending session so user can start fresh later.
        try {
            await fetch('/api/tokens/daily-reward/cancel', { method: 'POST' });
        } catch (e) { /* silent */ }
        dailyRewardState.sessionToken = null;
        showTokenMsg('Reward cancelled. Try again tomorrow.', 'warn');
    }
}

function addOutput(text, type) {
    const panel = document.getElementById('output-panel');
    if (!panel) return;

    // Clear placeholder once we add real content
    if (panel.children.length === 1 && panel.firstElementChild.classList.contains('italic')) {
        panel.textContent = '';
    }

    const div = document.createElement('div');
    div.className = 'output-line mb-1';

    const timestamp = new Date().toLocaleTimeString();
    const ts = document.createElement('span');
    ts.className = 'text-gray-500';
    ts.textContent = '[' + timestamp + '] ';
    div.appendChild(ts);

    const span = document.createElement('span');
    switch(type) {
        case 'error':   span.className = 'error-line';      break;
        case 'success': span.className = 'success-line';    break;
        case 'warn':    span.className = 'text-yellow-400'; break;
        case 'info':    span.className = 'text-blue-400';   break;
        default:        span.className = 'text-gray-300';
    }
    span.innerHTML = escapeHtml(text);
    div.appendChild(span);

    panel.appendChild(div);
    panel.scrollTop = panel.scrollHeight;

    const MAX_LINES = 500;
    while (panel.childElementCount > MAX_LINES) {
        panel.removeChild(panel.firstChild);
    }
}

function clearOutput() {
    const panel = document.getElementById('output-panel');
    panel.textContent = '';
    const placeholder = document.createElement('div');
    placeholder.className = 'text-gray-500 italic';
    placeholder.textContent = '// Output cleared...';
    panel.appendChild(placeholder);
}

function downloadOutput() {
    const text = document.getElementById('output-panel').innerText.slice(0, 1_000_000);
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'output.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function toggleAutoRun() {
    autoRunEnabled = document.getElementById('auto-run').checked;
}

// =============================================================================
// ZIP to JAR
// =============================================================================
function showZipModal() {
    document.getElementById('zip-modal').classList.remove('hidden');
    document.getElementById('zip-modal').classList.add('flex');
    setupDropZone();
}

function closeZipModal() {
    document.getElementById('zip-modal').classList.add('hidden');
    document.getElementById('zip-modal').classList.remove('flex');
    resetZipModal();
}

function resetZipModal() {
    document.getElementById('zip-status').classList.add('hidden');
    document.getElementById('zip-result').classList.add('hidden');
    document.getElementById('download-jar-btn').classList.add('hidden');
    document.getElementById('zip-input').value = '';
}

function setupDropZone() {
    const dropZone = document.getElementById('drop-zone');
    dropZone.ondragover = (e) => { e.preventDefault(); dropZone.classList.add('dragover'); };
    dropZone.ondragleave = () => { dropZone.classList.remove('dragover'); };
    dropZone.ondrop = (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        const dropped = e.dataTransfer.files;
        if (dropped.length > 0) uploadZip(dropped[0]);
    };
}

function handleZipSelect(event) {
    const file = event.target.files[0];
    if (!file) return;
    if (file.size === 0) { alert('File is empty.'); return; }
    if (file.size > 16 * 1024 * 1024) { alert('File too large (max 16MB).'); return; }
    uploadZip(file);
}

async function uploadZip(file) {
    const statusDiv = document.getElementById('zip-status');
    const statusText = document.getElementById('zip-status-text');
    const resultDiv = document.getElementById('zip-result');

    statusDiv.classList.remove('hidden');
    resultDiv.classList.add('hidden');
    document.getElementById('download-jar-btn').classList.add('hidden');

    const formData = new FormData();
    formData.append('file', file);

    try {
        statusText.textContent = 'Converting ZIP to JAR...';
        statusText.className = '';

        const response = await fetch('/api/zip-to-jar', { method: 'POST', body: formData });
        const data = await response.json();
        resultDiv.classList.remove('hidden');

        if (data.success) {
            statusText.textContent = '✓ Conversion successful!';
            statusText.className = 'text-green-400';
            currentJarSession = data.jarPath.split('/').pop();
            refreshTokenBalance();  // spent tokens on this zip

            resultDiv.textContent = '';
            const ok = document.createElement('span');
            ok.className = 'text-green-400';
            ok.textContent = '✓ ' + (data.message || 'Success');
            resultDiv.appendChild(ok);
            resultDiv.appendChild(document.createElement('br'));

            const filesSpan = document.createElement('span');
            filesSpan.className = 'text-gray-400';
            filesSpan.textContent = 'Java files: ' + (data.javaFiles || []).join(', ');
            resultDiv.appendChild(filesSpan);
        } else if (response.status === 402 && data.code === 'insufficient_tokens') {
            const need = data.cost ? data.cost.tokens_required : '?';
            const have = data.balance != null ? data.balance : '?';
            statusText.textContent = `✗ Not enough tokens (${have}/${need}) — watch an ad.`;
            statusText.className = 'text-red-400';
            showTokenMsg(`ZIP too large — needs ${need} tokens, you have ${have}.`, 'warn');
            resultDiv.textContent = data.error || '';
        } else {
            resultDiv.appendChild(document.createElement('br'));

            if (data.mainClass) {
                const mc = document.createElement('span');
                mc.className = 'text-blue-400';
                mc.textContent = 'Main Class: ' + data.mainClass;
                resultDiv.appendChild(mc);
                resultDiv.appendChild(document.createElement('br'));
            }
            if (data.runOutput) {
                resultDiv.appendChild(document.createElement('br'));
                const lbl = document.createElement('span');
                lbl.className = 'text-gray-300';
                lbl.textContent = 'Output:';
                resultDiv.appendChild(lbl);
                resultDiv.appendChild(document.createElement('br'));
                const pre = document.createElement('pre');
                pre.className = 'text-gray-300 whitespace-pre-wrap break-words';
                pre.textContent = data.runOutput;
                resultDiv.appendChild(pre);
            }
            if (data.runError) {
                resultDiv.appendChild(document.createElement('br'));
                const lbl = document.createElement('span');
                lbl.className = 'text-red-400';
                lbl.textContent = 'Run error:';
                resultDiv.appendChild(lbl);
                resultDiv.appendChild(document.createElement('br'));
                const pre = document.createElement('pre');
                pre.className = 'text-red-400 whitespace-pre-wrap break-words';
                pre.textContent = data.runError;
                resultDiv.appendChild(pre);
            }

            document.getElementById('download-jar-btn').classList.remove('hidden');
            addOutput('ZIP converted to JAR successfully!', 'success');
        } else {
            statusText.textContent = '✗ Conversion failed!';
            statusText.className = 'text-red-400';
            resultDiv.textContent = '';
            const errSpan = document.createElement('span');
            errSpan.className = 'text-red-400';
            errSpan.textContent = 'Error: ' + (data.error || 'Unknown error');
            resultDiv.appendChild(errSpan);
            addOutput('ZIP conversion failed: ' + (data.error || 'Unknown error'), 'error');
        }
    } catch (err) {
        statusText.textContent = '✗ Error!';
        statusText.className = 'text-red-400';
        resultDiv.textContent = '';
        const errSpan = document.createElement('span');
        errSpan.className = 'text-red-400';
        errSpan.textContent = 'Error: ' + (err && err.message ? err.message : 'Network error');
        resultDiv.appendChild(errSpan);
    }
}

function downloadJar() {
    if (!currentJarSession) return;
    const iframe = document.createElement('iframe');
    iframe.style.display = 'none';
    iframe.src = `/api/download-jar/${currentJarSession}`;
    document.body.appendChild(iframe);
    setTimeout(() => { try { document.body.removeChild(iframe); } catch (e) {} }, 5000);
}

// =============================================================================
// Keyboard shortcuts + init
// =============================================================================
document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === 'Enter') { e.preventDefault(); runCode(); }
    if (e.ctrlKey && e.key === 'n') { e.preventDefault(); newFile(); }
});

window.addEventListener('load', () => {
    addOutput('Welcome to AutoJava Compiler!', 'info');
    addOutput('Press Ctrl+Enter to run code', 'info');
});
/**
 * SNOW V5 Flagship Web Client — Windows Web V5 Architecture
 * Live Loopback REST / WebSocket Bridge Client for Headless SNOW Core.
 * Strictly offline-first: Zero CDNs, zero inline handlers (CSP strict), 100% route parity.
 */

(function () {
    "use strict";

    // =========================================================================
    // Core Utilities & Constants
    // =========================================================================

    function escapeHtml(str) {
        if (str === null || str === undefined) return "";
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function formatBytes(bytes) {
        if (bytes === null || bytes === undefined || isNaN(bytes) || bytes < 0) return "--";
        if (bytes === 0) return "0 B";
        const gb = bytes / (1024 * 1024 * 1024);
        if (gb >= 1) return gb.toFixed(1) + " GB";
        const mb = bytes / (1024 * 1024);
        if (mb >= 1) return mb.toFixed(1) + " MB";
        const kb = bytes / 1024;
        if (kb >= 1) return kb.toFixed(0) + " KB";
        return bytes + " B";
    }

    function formatTimestamp(ts) {
        if (!ts && ts !== 0) return "";
        try {
            if (typeof ts === "number" || (/^\d+(\.\d+)?$/.test(String(ts).trim()))) {
                const rawNum = Number(ts);
                const ms = rawNum > 1e12 ? rawNum : rawNum * 1000;
                const d = new Date(ms);
                if (!isNaN(d.getTime())) {
                    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
                }
            }
            const d = new Date(ts);
            if (!isNaN(d.getTime())) {
                return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
            }
        } catch (e) {}
        return String(ts);
    }

    function showNotificationToast(msg, type = "info") {
        if (!msg) return;
        let container = document.getElementById("toast-container");
        if (!container) {
            container = document.createElement("div");
            container.id = "toast-container";
            document.body.appendChild(container);
        }

        const toast = document.createElement("div");
        toast.className = `toast toast-${type}`;
        if (type === "error") {
            toast.style.borderColor = "var(--snow-accent-rose)";
            toast.style.color = "var(--snow-status-rose-text)";
        } else if (type === "success") {
            toast.style.borderColor = "var(--snow-accent-emerald)";
            toast.style.color = "var(--snow-status-emerald-text)";
        } else if (type === "warning") {
            toast.style.borderColor = "var(--snow-accent-amber)";
            toast.style.color = "var(--snow-status-amber-text)";
        }
        toast.textContent = msg;
        container.appendChild(toast);

        setTimeout(() => {
            toast.style.opacity = "0";
            toast.style.transition = "opacity 0.2s ease";
            setTimeout(() => toast.remove(), 250);
        }, 3500);
    }
    window.showNotificationToast = showNotificationToast;

    const TITLE_MAP = {
        overview: "Home",
        devices: "Devices & Network",
        files: "Files & Apps",
        clipboard: "Clipboard History",
        apps: "Android Applications",
        settings: "AI & Settings",
    };

    // Global Application State
    let csrfToken = "";
    let currentTab = "overview";
    let activeDeviceId = "";
    let hasUserSelectedDevice = false;
    let currentSubpath = "";
    let currentRemoteParent = "";
    let currentStorageMode = "saf_tree";
    let isCorePaused = false;
    let isCoreOnline = true;
    let consecutiveCoreOfflinePolls = 0;
    let registeredDevices = [];
    let federationGrants = [];
    let activeNotifications = [];
    let pollIntervalTimer = null;
    let consecutivePollFailures = 0;
    const BASE_POLL_INTERVAL_MS = 3000;
    const OFFLINE_BACKOFF_STEPS_MS = [3000, 6000, 12000, 15000];
    let isLifecycleInitialized = false;
    let isPageTearingDown = false;
    let activeScreenCaptureState = null;
    let visibilityChangeHandlerRef = null;
    let unloadCleanupHandlerRef = null;
    let qrCountdownTimer = null;
    let currentDeviceFilter = "all";
    let currentFilesSegment = "files";
    let replyingNotificationKey = "";
    const openNotificationReplyKeys = new Set();
    const notificationReplyDrafts = new Map();
    let localHostIdentity = "This PC";
    let localHostDeviceId = "";
    let localHostTelemetry = {};
    let canonicalSnowId = "--";
    let activeMeshNetworkId = null;
    let activeMeshNetworkFormed = false;
    let pendingNetworkMergeProposals = [];
    const MAX_CONCURRENT_TRANSFERS = 3;
    const activeTransfers = new Map();
    const queuedTransfers = [];
    let transferClientCounter = 0;
    let filesLoadSeq = 0;
    const twoStepPairingState = {
        pairing: { snowId: "", step: 1 },
        modal: { snowId: "", step: 1 },
    };
    let pcTransfersDestDir = "";
    let pendingUpdateMeta = null;
    let modalPurposeMode = "share"; // "share" | "clipboard"
    let screenStreamTimer = null;
    let isScreenStatusPolling = false;
    let isScreenFrameInFlight = false;
    let isPollStateInFlight = false;
    let pollStateSeq = 0;
    let isHomeWidgetsInFlight = false;
    let homeWidgetsSeq = 0;
    let screenFrameErrorCount = 0;
    let lastKnownStreamState = "IDLE";
    let isCaptureStreamActive = false;
    let selectedScreenSenderId = "";
    let activeScreenSenders = [];
    let isPcScreenSharing = false;
    let selectedPcShareProfile = "balanced";
    let currentScreenFramePollIntervalMs = 65;
    let eligiblePcShareTargets = [];
    let lastCaptureTitle = "Capture Preview";
    let lastFocusedBeforeLightbox = null;
    let revealedIpcSecret = "";
    let lastPairingSnapshotHasActivePin = false;
    let lastStatusSnapshot = null;

    async function withButtonLoading(btn, loadingLabel, asyncFn) {
        if (!btn) {
            return await asyncFn();
        }
        if (btn.dataset.loading === "1") {
            return null;
        }
        const originalHtml = btn.innerHTML;
        const originalDisabled = btn.disabled;
        btn.dataset.loading = "1";
        btn.disabled = true;
        btn.classList.add("btn-loading");
        btn.setAttribute("aria-busy", "true");
        if (loadingLabel) {
            btn.textContent = loadingLabel;
        }
        try {
            return await asyncFn();
        } finally {
            delete btn.dataset.loading;
            btn.classList.remove("btn-loading");
            btn.removeAttribute("aria-busy");
            btn.innerHTML = originalHtml;
            btn.disabled = originalDisabled;
        }
    }

    function clearRevealedIpcSecret() {
        revealedIpcSecret = "";
        const inp = document.getElementById("diag-ipc-secret-value");
        const toggleBtn = document.getElementById("btn-ipc-secret-toggle");
        if (inp) {
            inp.type = "password";
            inp.value = "••••••••••••••••";
        }
        if (toggleBtn) toggleBtn.textContent = "Reveal";
    }

    // =========================================================================
    // API Helpers & Identity Classification
    // =========================================================================

    async function apiRequest(endpoint, method = "GET", data = null, reqOpts = {}) {
        const headers = { "Content-Type": "application/json" };
        if (csrfToken && method !== "GET" && method !== "HEAD") {
            headers["X-CSRF-Token"] = csrfToken;
        }

        const timeoutMs = (reqOpts && Number(reqOpts.timeoutMs) > 0) ? Number(reqOpts.timeoutMs) : 5000;
        const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
        const timeoutId = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

        const options = { method, headers };
        if (controller) options.signal = controller.signal;
        if (data !== null && (method === "POST" || method === "PUT" || method === "DELETE")) {
            options.body = JSON.stringify(data);
        }

        try {
            const resp = await fetch(endpoint, options);
            if (resp.status === 401 || resp.status === 403) {
                clearRevealedIpcSecret();
            }
            if (resp.status === 403) {
                const errData = await resp.json().catch(() => ({}));
                if (errData.status === "SESSION_EXPIRED" || errData.status === "INVALID_TOKEN") {
                    showNotificationToast("Session expired. Reconnecting...", "warning");
                    window.location.reload();
                }
                return errData;
            }
            return await resp.json();
        } catch (err) {
            if (err && err.name === "AbortError") {
                return { success: false, status: "TIMEOUT", error: "Request timed out" };
            }
            return { success: false, error: err.message || "Network request failed" };
        } finally {
            if (timeoutId !== null) clearTimeout(timeoutId);
        }
    }

    function isLocalNode(d) {
        if (!d) return false;
        return Boolean(
            d.is_local ||
            d.device_id === "local" ||
            d.device_id === "desktop-core" ||
            (localHostDeviceId && d.device_id === localHostDeviceId) ||
            (canonicalSnowId && canonicalSnowId !== "SNW-LOCAL" && d.snow_id === canonicalSnowId) ||
            d.transport === "local" ||
            (d.device_name && (d.device_name.includes("(This PC)") || d.device_name.includes("(Host)")))
        );
    }

    function isAndroidDevice(d) {
        if (!d) return false;
        return d.platform === "android" || d.device_type === "phone" || d.device_type === "android";
    }

    function resolveTransportLabel(dev) {
        if (!dev) return "Offline";
        if (isLocalNode(dev)) return "Host";
        const t = String(dev.active_transport || dev.transport || "").toLowerCase();
        const badge = String(dev.transport_badge || "").toLowerCase();
        const ep = String(dev.remote_address || dev.host || dev.endpoint || "").toLowerCase();
        if (t.includes("usb") || badge.startsWith("usb") || ep.includes("127.0.0.1")) return "USB";
        if (t.includes("hotspot") || badge.startsWith("hotspot") || ep.startsWith("192.168.43.") || ep.startsWith("192.168.49.") || ep.startsWith("192.168.137.") || ep.startsWith("172.20.10.")) return "Hotspot";
        if (t.includes("relay") || t.includes("remote") || badge.startsWith("remote") || ep.includes("/v1/tunnel")) return "Remote";
        if (t === "peer") return "Direct Peer";
        return "Wi-Fi";
    }

    // =========================================================================
    // 1. Session Bootstrap & Lifecycle
    // =========================================================================

    async function initSession() {
        const hash = window.location.hash.substring(1);
        const params = new URLSearchParams(hash);
        const bootstrapToken = params.get("token");

        if (bootstrapToken) {
            history.replaceState(null, "", window.location.pathname);
        }

        const authStatus = document.getElementById("auth-status-text");
        const authOverlay = document.getElementById("auth-overlay");

        try {
            if (bootstrapToken) {
                if (authStatus) authStatus.textContent = "Verifying single-use bootstrap token...";
                const res = await fetch("/api/auth/session", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ token: bootstrapToken }),
                });
                const data = await res.json();
                if (data.success && data.csrf_token) {
                    csrfToken = data.csrf_token;
                    if (authOverlay) authOverlay.classList.add("d-none");
                    startDashboard();
                    return;
                }
            }

            // Probe existing session via /api/status
            const statusRes = await fetch("/api/status");
            if (statusRes.ok) {
                const statusData = await statusRes.json();
                if (statusData && statusData.csrf_token) {
                    csrfToken = statusData.csrf_token;
                    if (authOverlay) authOverlay.classList.add("d-none");
                    startDashboard();
                    return;
                }
            }

            if (authOverlay) authOverlay.classList.add("d-none");
            startDashboard();
        } catch (err) {
            if (authStatus) authStatus.textContent = "SNOW Core unreachable on 127.0.0.1:8769.";
            if (authOverlay) authOverlay.classList.add("d-none");
            startDashboard();
        }
    }

    function clearDashboardPollTimer() {
        if (pollIntervalTimer) {
            clearTimeout(pollIntervalTimer);
            pollIntervalTimer = null;
        }
    }

    function getCurrentPollDelayMs() {
        if (consecutivePollFailures <= 0) {
            return BASE_POLL_INTERVAL_MS;
        }
        const idx = Math.min(consecutivePollFailures - 1, OFFLINE_BACKOFF_STEPS_MS.length - 1);
        return OFFLINE_BACKOFF_STEPS_MS[idx];
    }

    function scheduleNextPoll(explicitDelayMs = null) {
        clearDashboardPollTimer();
        if (isPageTearingDown || document.hidden || isPollStateInFlight) {
            return;
        }
        const delayMs = explicitDelayMs !== null ? explicitDelayMs : getCurrentPollDelayMs();
        pollIntervalTimer = setTimeout(() => {
            pollIntervalTimer = null;
            if (!isPageTearingDown && !document.hidden) {
                pollStateUpdates().catch(() => {});
            }
        }, delayMs);
    }

    function stopScreenCapturePolling(clearStatusText = false) {
        const state = activeScreenCaptureState;
        if (!state) return;
        state.active = false;
        if (state.timerId) {
            clearTimeout(state.timerId);
            state.timerId = null;
        }
        if (state.abortController) {
            try {
                state.abortController.abort();
            } catch (e) {}
            state.abortController = null;
        }
        activeScreenCaptureState = null;
        if (clearStatusText && state.statusText) {
            state.statusText.textContent = "Screen capture stopped.";
        }
    }

    function pauseScreenCapturePolling() {
        const state = activeScreenCaptureState;
        if (!state || !state.active) return;
        if (state.timerId) {
            clearTimeout(state.timerId);
            state.timerId = null;
        }
        if (state.abortController) {
            try {
                state.abortController.abort();
            } catch (e) {}
            state.abortController = null;
        }
    }

    function scheduleNextScreenCaptureTick(delayMs = 1000) {
        const state = activeScreenCaptureState;
        if (!state || !state.active || isPageTearingDown || document.hidden || state.inFlight) {
            return;
        }
        if (state.timerId) {
            clearTimeout(state.timerId);
            state.timerId = null;
        }
        state.timerId = setTimeout(() => {
            state.timerId = null;
            runScreenCapturePollStep().catch(() => {});
        }, delayMs);
    }

    async function runScreenCapturePollStep() {
        const state = activeScreenCaptureState;
        if (!state || !state.active || isPageTearingDown || document.hidden || state.inFlight) {
            return;
        }
        if (Date.now() >= state.deadlineAt) {
            const stText = state.statusText;
            stopScreenCapturePolling(false);
            if (stText) stText.textContent = "Screen capture consent timed out or was cancelled.";
            showNotificationToast("Screen capture consent timed out or was cancelled.", "warning");
            return;
        }

        state.inFlight = true;
        const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
        state.abortController = controller;
        try {
            state.attempts++;
            const fetchOpts = controller ? { signal: controller.signal } : {};
            const capResp = await fetch(`/api/screen/capture-latest?t=${Date.now()}`, fetchOpts);
            if (!state.active || isPageTearingDown) {
                return;
            }
            if (capResp.status === 200) {
                const fname = capResp.headers.get("X-Snow-Filename") || "";
                if (fname && fname !== state.baselineFilename) {
                    stopScreenCapturePolling(false);
                    showCapturePreview(`/api/captures/${encodeURIComponent(fname)}?t=${Date.now()}`, "Remote Screen Capture");
                    showNotificationToast("Screen capture received!", "success");
                    return;
                }
            }
            if (state.attempts >= state.maxAttempts || Date.now() >= state.deadlineAt) {
                const stText = state.statusText;
                stopScreenCapturePolling(false);
                if (stText) stText.textContent = "Screen capture consent timed out or was cancelled.";
                showNotificationToast("Screen capture consent timed out or was cancelled.", "warning");
                return;
            }
        } catch (err) {
            if (!state.active || isPageTearingDown || (err && err.name === "AbortError")) {
                return;
            }
        } finally {
            state.inFlight = false;
            if (state.abortController === controller) {
                state.abortController = null;
            }
            if (activeScreenCaptureState === state && state.active && !isPageTearingDown && !document.hidden) {
                scheduleNextScreenCaptureTick(1000);
            }
        }
    }

    function teardownDashboardLifecycle() {
        if (isPageTearingDown) return;
        isPageTearingDown = true;
        clearDashboardPollTimer();
        stopScreenFramePolling();
        stopScreenCapturePolling(false);
        if (qrCountdownTimer) {
            clearInterval(qrCountdownTimer);
            qrCountdownTimer = null;
        }
        queuedTransfers.length = 0;
        activeTransfers.forEach((entry) => {
            entry.cancelled = true;
            try {
                if (entry.xhr) entry.xhr.abort();
            } catch (e) {}
            try {
                if (entry.abortController) entry.abortController.abort();
            } catch (e) {}
        });
        activeTransfers.clear();
        if (visibilityChangeHandlerRef) {
            document.removeEventListener("visibilitychange", visibilityChangeHandlerRef);
            visibilityChangeHandlerRef = null;
        }
        if (unloadCleanupHandlerRef) {
            window.removeEventListener("beforeunload", unloadCleanupHandlerRef);
            window.removeEventListener("pagehide", unloadCleanupHandlerRef);
            unloadCleanupHandlerRef = null;
        }
        isLifecycleInitialized = false;
    }

    function initDashboardLifecycle() {
        if (isLifecycleInitialized) return;
        isLifecycleInitialized = true;
        isPageTearingDown = false;

        visibilityChangeHandlerRef = () => {
            if (isPageTearingDown) return;
            if (document.hidden) {
                clearDashboardPollTimer();
                stopScreenFramePolling();
                pauseScreenCapturePolling();
            } else {
                if (!isPollStateInFlight && !pollIntervalTimer) {
                    pollStateUpdates().catch(() => {});
                }
                if (isCaptureStreamActive) {
                    pollScreenStreamStatus().catch(() => {});
                }
                if (activeScreenCaptureState && activeScreenCaptureState.active && !activeScreenCaptureState.inFlight) {
                    runScreenCapturePollStep().catch(() => {});
                }
            }
        };

        unloadCleanupHandlerRef = () => {
            teardownDashboardLifecycle();
        };

        document.addEventListener("visibilitychange", visibilityChangeHandlerRef);
        window.addEventListener("beforeunload", unloadCleanupHandlerRef);
        window.addEventListener("pagehide", unloadCleanupHandlerRef);
    }

    function startDashboard() {
        initTheming();
        initSidebar();
        initNavigation();
        initDeviceIsland();
        initCommandPalette();
        initHomeHub();
        initDevicesView();
        initFilesView();
        initClipboardView();
        initAiSettingsView();
        initModals();
        initDashboardLifecycle();

        refreshAllData().catch(() => {});
    }

    // =========================================================================
    // 2. Theming (System, Light Mode, Dark Mode)
    // =========================================================================

    function initTheming() {
        const savedTheme = localStorage.getItem("snow_theme") || "system";
        applyTheme(savedTheme);

        const btnThemeToggle = document.getElementById("btn-theme-toggle");
        if (btnThemeToggle) {
            btnThemeToggle.addEventListener("click", () => {
                const isDarkNow = document.documentElement.classList.contains("theme-dark");
                const next = isDarkNow ? "light" : "dark";
                localStorage.setItem("snow_theme", next);
                applyTheme(next);
            });
        }

        ["system", "light", "dark"].forEach(themeKey => {
            const radio = document.getElementById(`theme-opt-${themeKey}`);
            if (radio) {
                radio.checked = (savedTheme === themeKey);
                radio.addEventListener("change", () => {
                    if (radio.checked) {
                        localStorage.setItem("snow_theme", themeKey);
                        applyTheme(themeKey);
                    }
                });
            }
        });

        if (window.matchMedia) {
            window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
                const current = localStorage.getItem("snow_theme") || "system";
                if (current === "system") {
                    applyTheme("system");
                }
            });
        }
    }

    function applyTheme(themeChoice) {
        let isDark = false;
        if (themeChoice === "dark") {
            isDark = true;
        } else if (themeChoice === "light") {
            isDark = false;
        } else {
            isDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
        }

        document.documentElement.className = isDark ? "theme-dark" : "theme-light";

        const sunIcon = document.getElementById("theme-icon-sun");
        const moonIcon = document.getElementById("theme-icon-moon");
        if (sunIcon && moonIcon) {
            sunIcon.classList.toggle("d-none", !isDark);
            moonIcon.classList.toggle("d-none", isDark);
        }

        ["system", "light", "dark"].forEach(k => {
            const radio = document.getElementById(`theme-opt-${k}`);
            if (radio) radio.checked = (themeChoice === k);
        });
    }

    // =========================================================================
    // 3. Sidebar Rail & Core Controls
    // =========================================================================

    function initSidebar() {
        const sidebar = document.getElementById("main-sidebar");
        const toggleBtn = document.getElementById("btn-sidebar-toggle");
        const isCollapsed = localStorage.getItem("snow_sidebar_collapsed") === "true";

        if (sidebar && isCollapsed) {
            sidebar.classList.add("collapsed");
        }

        if (toggleBtn && sidebar) {
            toggleBtn.addEventListener("click", () => {
                sidebar.classList.toggle("collapsed");
                localStorage.setItem("snow_sidebar_collapsed", String(sidebar.classList.contains("collapsed")));
            });
        }

        const btnDisconnectAll = document.getElementById("btn-desktop-disconnect-all");
        if (btnDisconnectAll) {
            btnDisconnectAll.addEventListener("click", async () => {
                await withButtonLoading(btnDisconnectAll, "Disconnecting...", async () => {
                    const res = await apiRequest("/api/devices/disconnect-all", "POST", {});
                    if (res && res.success) {
                        const count = Number(res.disconnected_count ?? res.data?.disconnected_count ?? 0);
                        showNotificationToast(
                            count > 0
                                ? `Disconnected ${count} active session(s). Pairings preserved.`
                                : "No active remote device sessions.",
                            "info"
                        );
                        refreshAllData();
                    } else {
                        showNotificationToast(res?.error || "Failed disconnecting devices", "error");
                    }
                });
            });
        }

        const btnPoweroff = document.getElementById("btn-desktop-poweroff");
        const poweroffModal = document.getElementById("poweroff-modal");
        const btnPoweroffCancel = document.getElementById("btn-poweroff-cancel");
        const btnPoweroffConfirm = document.getElementById("btn-poweroff-confirm");

        if (btnPoweroff && poweroffModal) {
            btnPoweroff.addEventListener("click", () => poweroffModal.classList.remove("d-none"));
        }
        if (btnPoweroffCancel && poweroffModal) {
            btnPoweroffCancel.addEventListener("click", () => poweroffModal.classList.add("d-none"));
        }
        if (btnPoweroffConfirm) {
            btnPoweroffConfirm.addEventListener("click", async () => {
                showNotificationToast("Initiating SNOW Desktop shutdown...", "warning");
                await apiRequest("/api/system/shutdown", "POST", { reason: "Owner initiated power-off" });
                if (poweroffModal) poweroffModal.classList.add("d-none");
                document.body.innerHTML = `
                    <div style="display:flex;height:100vh;align-items:center;justify-content:center;flex-direction:column;background:var(--snow-bg-canvas);color:var(--snow-text-primary);text-align:center;gap:12px;">
                        <h2 style="font-size:20px;font-weight:700;">SNOW Desktop Core Has Shut Down</h2>
                        <p class="text-sm text-muted">All local background processes have terminated cleanly. You may close this tab.</p>
                    </div>
                `;
            });
        }
    }

    function updateCoreStatusBadge() {
        const dot = document.getElementById("core-status-dot");
        const text = document.getElementById("core-status-text");

        if (!dot || !text) return;
        if (!isCoreOnline) {
            dot.className = "status-dot dot-offline";
            text.textContent = "Core Offline";
        } else if (isCorePaused) {
            dot.className = "status-dot dot-paused";
            text.textContent = "Core Paused";
        } else {
            dot.className = "status-dot dot-active";
            text.textContent = "Core Online";
        }
    }

    // =========================================================================
    // 4. Navigation & Views Switching
    // =========================================================================

    function initNavigation() {
        document.querySelectorAll(".nav-menu .nav-item").forEach(item => {
            item.addEventListener("click", () => {
                const tab = item.getAttribute("data-tab");
                if (tab) switchTab(tab);
            });
        });

        const btnBell = document.getElementById("btn-topbar-approvals");
        if (btnBell) {
            btnBell.addEventListener("click", () => {
                switchTab("settings");
                document.querySelector(".approvals-activity-card")?.scrollIntoView({ behavior: "smooth" });
            });
        }

        const refreshBtn = document.getElementById("btn-global-refresh");
        if (refreshBtn) {
            refreshBtn.addEventListener("click", () => {
                refreshAllData();
                showNotificationToast("Refreshed live data.", "info");
            });
        }
    }

    function switchTab(tabId) {
        if (currentTab !== tabId) {
            clearRevealedIpcSecret();
        }
        currentTab = tabId;
        if (TITLE_MAP[tabId]) {
            document.title = `SNOW — ${TITLE_MAP[tabId]}`;
        }

        document.querySelectorAll(".nav-item").forEach(item => {
            const isMatch = item.getAttribute("data-tab") === tabId;
            item.classList.toggle("active", isMatch);
            item.setAttribute("aria-selected", isMatch ? "true" : "false");
        });

        document.querySelectorAll(".tab-pane").forEach(pane => {
            pane.classList.toggle("active", pane.id === `section-${tabId}`);
        });

        if (tabId === "overview") {
            const dev = getSelectedDeviceObj();
            updateHeroCard(dev);
            loadHomeWidgets();
        } else if (tabId === "devices") {
            renderDevicesView();
        } else if (tabId === "files") {
            loadFiles(currentSubpath);
            loadRemoteApps();
        } else if (tabId === "clipboard") {
            loadClipboardItems();
        } else if (tabId === "settings") {
            loadAiSettingsView();
        }
    }

    // =========================================================================
    // 5. Floating Device Selector Island
    // =========================================================================

    function getSelectedDeviceObj() {
        if (!activeDeviceId || activeDeviceId === "local") return null;
        return registeredDevices.find(d => d.device_id === activeDeviceId) || null;
    }

    function initDeviceIsland() {
        const capsule = document.getElementById("topbar-device-capsule");
        const container = document.getElementById("device-island-container");
        const btnIslandConnect = document.getElementById("btn-island-connect");

        if (capsule && container) {
            capsule.addEventListener("click", (e) => {
                e.stopPropagation();
                container.classList.toggle("d-none");
            });
            container.addEventListener("click", (e) => {
                if (e.target === container) container.classList.add("d-none");
            });
        }

        if (btnIslandConnect) {
            btnIslandConnect.addEventListener("click", () => {
                container?.classList.add("d-none");
                openConnectModal();
            });
        }

        document.getElementById("btn-topbar-connect")?.addEventListener("click", openConnectModal);
    }

    function renderDeviceIsland() {
        const pairedContainer = document.getElementById("island-paired-devices");
        const networkIdBadge = document.getElementById("island-network-id");
        const localNameEl = document.getElementById("island-local-name");
        const localHostRow = document.getElementById("island-local-host");
        const fedContainer = document.getElementById("island-federation-peers");
        const fedEmpty = document.getElementById("island-federation-empty");

        if (networkIdBadge) networkIdBadge.textContent = canonicalSnowId;
        if (localNameEl) localNameEl.textContent = localHostIdentity;

        if (localHostRow) {
            const isLocalActive = !activeDeviceId || activeDeviceId === "local";
            localHostRow.classList.toggle("active", isLocalActive);
            localHostRow.onclick = () => {
                selectActiveDevice("local", true);
                document.getElementById("device-island-container")?.classList.add("d-none");
            };
        }

        if (pairedContainer) {
            pairedContainer.innerHTML = "";
            const nonLocal = registeredDevices.filter(d => !isLocalNode(d));
            if (nonLocal.length === 0) {
                pairedContainer.innerHTML = `<span class="text-xs text-muted" style="padding: 4px;">No paired devices yet. Click Connect to pair.</span>`;
            } else {
                nonLocal.forEach(dev => {
                    const isSelected = (dev.device_id === activeDeviceId);
                    const isConn = Boolean(dev.is_connected);
                    const row = document.createElement("div");
                    row.className = `island-item ${isSelected ? "active" : ""}`;

                    const transport = resolveTransportLabel(dev);
                    const dotClass = isConn ? "dot-active" : "dot-paused";
                    const batVal = dev.telemetry?.battery_level ?? dev.battery?.level ?? dev.battery_level;
                    const batPart = (batVal !== null && batVal !== undefined) ? ` • ${batVal}%` : "";
                    const iconSvg = isAndroidDevice(dev)
                        ? `<svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="20" rx="2" ry="2" width="14" x="5" y="2"></rect><line x1="12" x2="12.01" y1="18" y2="18"></line></svg>`
                        : `<svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="12" rx="2" width="20" x="2" y="4"></rect><line x1="2" x2="22" y1="20" y2="20"></line></svg>`;

                    row.innerHTML = `
                        <div class="island-device-info min-w-0">
                            <div class="island-icon-box">${iconSvg}</div>
                            <div class="flex flex-col min-w-0">
                                <span class="text-sm font-semibold text-primary leading-tight truncate">${escapeHtml(dev.device_name || "Device")}</span>
                                <span class="text-xs text-muted flex items-center gap-1">
                                    <span class="status-dot ${dotClass}" style="width:6px;height:6px;"></span>
                                    <span>${isConn ? transport : "Offline"}${batPart} • ${escapeHtml(dev.snow_id || "Pending ID")}</span>
                                </span>
                            </div>
                        </div>
                        ${isSelected ? `<svg class="svg-icon svg-icon-sm text-cyan" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"></polyline></svg>` : ""}
                    `;

                    row.addEventListener("click", () => {
                        selectActiveDevice(dev.device_id, true);
                        document.getElementById("device-island-container")?.classList.add("d-none");
                    });
                    pairedContainer.appendChild(row);
                });
            }
        }

        // Render Section 2: OTHER NETWORKS (Active Federated Grants)
        if (fedContainer && fedEmpty) {
            fedContainer.innerHTML = "";
            const activeGrants = (federationGrants || []).filter(g => String(g.status || "ACTIVE").toUpperCase() === "ACTIVE");
            if (activeGrants.length === 0) {
                fedEmpty.classList.remove("d-none");
            } else {
                fedEmpty.classList.add("d-none");
                activeGrants.forEach(g => {
                    const row = document.createElement("div");
                    row.className = "island-item";
                    const peerLabel = g.network_name || g.peer_node_name || g.peer_node_id || g.grant_id;
                    const caps = Array.isArray(g.allowed_capabilities) && g.allowed_capabilities.length > 0
                        ? g.allowed_capabilities.slice(0, 2).join(", ")
                        : "Scoped Access";
                    row.innerHTML = `
                        <div class="island-device-info min-w-0">
                            <div class="island-icon-box">
                                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"></circle><line x1="2" x2="22" y1="12" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>
                            </div>
                            <div class="flex flex-col min-w-0">
                                <span class="text-sm font-semibold text-primary truncate">${escapeHtml(peerLabel)}</span>
                                <span class="text-xs text-muted truncate">${escapeHtml(g.direction || "INBOUND")} • ${escapeHtml(caps)}</span>
                            </div>
                        </div>
                        <span class="chip chip-sm chip-cyan">Federated</span>
                    `;
                    row.addEventListener("click", () => {
                        document.getElementById("device-island-container")?.classList.add("d-none");
                        switchTab("devices");
                    });
                    fedContainer.appendChild(row);
                });
            }
        }

        // Sync hidden selects for Files & Topbar
        syncDeviceSelectDropdowns();
    }

    function syncDeviceSelectDropdowns() {
        const filesSel = document.getElementById("files-device-select");
        if (filesSel) {
            filesSel.innerHTML = `<option value="local">${escapeHtml(localHostIdentity)} (Host)</option>`;
            registeredDevices.filter(d => !isLocalNode(d)).forEach(d => {
                const opt = document.createElement("option");
                opt.value = d.device_id;
                const st = d.is_connected ? resolveTransportLabel(d) : "Offline";
                opt.textContent = `${d.device_name || "Device"} (${st})`;
                if (d.device_id === activeDeviceId) opt.selected = true;
                filesSel.appendChild(opt);
            });
            if (!activeDeviceId || activeDeviceId === "local") {
                filesSel.value = "local";
            }
        }
    }

    function updateTopbarCapsule(dev) {
        const nameEl = document.getElementById("topbar-device-name");
        const chipEl = document.getElementById("topbar-device-transport-chip");
        const dotEl = document.getElementById("topbar-device-dot");

        if (!dev || isLocalNode(dev)) {
            if (nameEl) nameEl.textContent = localHostIdentity;
            if (chipEl) {
                chipEl.textContent = "Host";
                chipEl.className = "chip chip-sm chip-emerald";
            }
            if (dotEl) dotEl.className = isCoreOnline ? "status-dot dot-active" : "status-dot dot-offline";
        } else {
            const isConn = Boolean(dev.is_connected);
            const transport = isConn ? resolveTransportLabel(dev) : "Disconnected";
            if (nameEl) nameEl.textContent = dev.device_name || "Device";
            if (chipEl) {
                chipEl.textContent = transport;
                chipEl.className = isConn ? "chip chip-sm chip-cyan" : "chip chip-sm chip-amber";
            }
            if (dotEl) dotEl.className = isConn ? "status-dot dot-active" : "status-dot dot-paused";
        }
    }

    function selectActiveDevice(deviceId, userExplicit = false) {
        activeDeviceId = deviceId || "local";
        if (userExplicit) hasUserSelectedDevice = true;
        currentSubpath = "";
        currentRemoteParent = "";

        const dev = getSelectedDeviceObj();
        updateTopbarCapsule(dev);
        renderDeviceIsland();

        if (currentTab === "overview") updateHeroCard(dev);
        else if (currentTab === "devices") renderDevicesView();
        else if (currentTab === "files") {
            loadFiles(currentSubpath);
            loadRemoteApps();
        }
    }

    // =========================================================================
    // 6. View 1: Home Hub (Hero, Transfers, Quick Actions, Media, Clip, Notifs)
    // =========================================================================

    function initHomeHub() {
        const wallpaperImg = document.getElementById("desktop-wallpaper-img");
        const wallpaperFallback = document.getElementById("wallpaper-fallback");
        if (wallpaperImg) {
            wallpaperImg.addEventListener("error", () => {
                wallpaperImg.style.display = "none";
                if (wallpaperFallback) wallpaperFallback.style.display = "flex";
            });
            wallpaperImg.addEventListener("load", () => {
                wallpaperImg.style.display = "block";
                if (wallpaperFallback) wallpaperFallback.style.display = "none";
            });
        }

        const mediaPreviewImg = document.getElementById("media-preview-img");
        if (mediaPreviewImg) {
            mediaPreviewImg.addEventListener("error", () => {
                mediaPreviewImg.alt = "Preview unavailable";
            });
        }

        document.getElementById("btn-hero-lock-pc")?.addEventListener("click", (e) => triggerLockPc(e.currentTarget, "Locking..."));

        const fileInput = document.getElementById("file-upload-input");
        document.getElementById("btn-hero-send-file")?.addEventListener("click", () => {
            if (fileInput) fileInput.click();
        });
        document.getElementById("btn-hero-ring-phone")?.addEventListener("click", (e) => triggerRingPhone(e.currentTarget));
        document.getElementById("btn-hero-capture-screen")?.addEventListener("click", (e) => triggerScreenCapture(e.currentTarget));
        document.getElementById("btn-hero-retry-link")?.addEventListener("click", () => {
            refreshAllData();
            showNotificationToast("Checking device connection...", "info");
        });
        document.getElementById("btn-hero-switch-device")?.addEventListener("click", () => {
            document.getElementById("device-island-container")?.classList.remove("d-none");
        });

        // Target-Adaptive Quick Actions 2x3 Grid
        document.getElementById("btn-qa-lock-pc")?.addEventListener("click", (e) => triggerLockPc(e.currentTarget, ""));
        document.getElementById("btn-qa-ring")?.addEventListener("click", (e) => triggerRingPhone(e.currentTarget));
        document.getElementById("btn-qa-screen")?.addEventListener("click", (e) => triggerScreenCapture(e.currentTarget));
        document.getElementById("btn-qa-camera")?.addEventListener("click", (e) => triggerCameraCapture(e.currentTarget));
        document.getElementById("btn-qa-send-files")?.addEventListener("click", () => {
            if (fileInput) fileInput.click();
        });
        document.getElementById("btn-qa-browse-files")?.addEventListener("click", () => {
            switchTab("files");
            focusFilesSegment("files");
        });
        document.getElementById("btn-qa-media")?.addEventListener("click", () => triggerMediaAction("play_pause"));
        document.getElementById("btn-qa-share-pc-screen")?.addEventListener("click", openPcSharePicker);
        document.getElementById("btn-qa-sync-clipboard")?.addEventListener("click", (e) => triggerSyncClipboard(e.currentTarget));
        document.getElementById("btn-qa-open-folder")?.addEventListener("click", (e) => openTransfersFolder(e.currentTarget));
        document.getElementById("btn-qa-share-note")?.addEventListener("click", () => openTextModal("share"));

        // Media Controls Bar (Prev, Play/Pause, Next, Mute, Volume)
        document.getElementById("btn-media-prev")?.addEventListener("click", () => triggerMediaAction("prev"));
        document.getElementById("btn-media-play")?.addEventListener("click", () => triggerMediaAction("play_pause"));
        document.getElementById("btn-media-next")?.addEventListener("click", () => triggerMediaAction("next"));
        document.getElementById("btn-media-mute")?.addEventListener("click", () => triggerMediaAction("mute"));

        const volSlider = document.getElementById("now-playing-volume");
        if (volSlider) {
            volSlider.addEventListener("change", () => {
                const level = Math.max(0, Math.min(100, parseInt(volSlider.value, 10) || 0));
                triggerMediaAction("volume_set", { value: level });
            });
        }

        // Clipboard Instant Sync toggle sync
        const homeSyncToggle = document.getElementById("clipboard-instant-sync-toggle");
        if (homeSyncToggle) {
            homeSyncToggle.addEventListener("change", async () => {
                const clipSyncToggle = document.getElementById("clipview-instant-sync-toggle");
                if (clipSyncToggle) clipSyncToggle.checked = homeSyncToggle.checked;
                await apiRequest("/api/clipboard/sync", "POST", { direction: "both" });
                showNotificationToast(`Instant clipboard sync ${homeSyncToggle.checked ? "triggered" : "paused"}.`, "info");
            });
        }

        // Active Transfer Cancel (supports both upload XHR and active downloads)
        document.getElementById("btn-active-transfer-cancel")?.addEventListener("click", cancelActiveTransfer);
        document.getElementById("btn-files-transfer-cancel")?.addEventListener("click", cancelActiveTransfer);

        document.getElementById("btn-share-pc-screen")?.addEventListener("click", openPcSharePicker);
        document.getElementById("btn-stop-pc-share")?.addEventListener("click", stopPcScreenShare);
        document.querySelectorAll("#pc-share-quality-pills .sender-pill").forEach((pill) => {
            pill.addEventListener("click", () => {
                const q = pill.getAttribute("data-quality") || "balanced";
                selectedPcShareProfile = q;
                document.querySelectorAll("#pc-share-quality-pills .sender-pill").forEach((p) => {
                    p.classList.toggle("active", p === pill);
                });
            });
        });
        document.getElementById("btn-close-pc-share-modal")?.addEventListener("click", () => {
            document.getElementById("pc-share-targets-modal")?.classList.add("d-none");
        });
        document.getElementById("btn-pc-share-cancel")?.addEventListener("click", () => {
            document.getElementById("pc-share-targets-modal")?.classList.add("d-none");
        });
        document.getElementById("btn-pc-share-confirm")?.addEventListener("click", confirmStartPcScreenShare);
        document.getElementById("btn-stop-screen-stream")?.addEventListener("click", stopRemoteScreenStream);
        document.getElementById("btn-enlarge-capture")?.addEventListener("click", () => {
            const latestImg = document.getElementById("latest-capture-img");
            if (latestImg && latestImg.getAttribute("src")) {
                openMediaPreview(latestImg.src, lastCaptureTitle, isCaptureStreamActive);
            }
        });
        document.getElementById("btn-retry-screen-stream")?.addEventListener("click", () => {
            screenFrameErrorCount = 0;
            pollScreenStreamStatus();
        });

        document.getElementById("btn-hero-refresh-wallpaper")?.addEventListener("click", () => {
            const img = document.getElementById("desktop-wallpaper-img");
            if (img) img.src = `/api/desktop/wallpaper?t=${Date.now()}`;
            showNotificationToast("Refreshing desktop wallpaper...", "info");
        });
    }

    function resolveTargetDeviceId() {
        if (activeDeviceId && activeDeviceId !== "local") return activeDeviceId;
        const firstPhone = registeredDevices.find(d => !isLocalNode(d) && d.is_connected);
        return firstPhone ? firstPhone.device_id : "";
    }

    async function triggerLockPc(triggerBtn = null, loadingLabel = "") {
        await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, loadingLabel, async () => {
            const dev = getSelectedDeviceObj();
            const payload = (dev && !isLocalNode(dev)) ? { device_id: dev.device_id } : {};
            const res = await apiRequest("/api/desktop/lock", "POST", payload);
            if (res && res.success) {
                showNotificationToast("Windows workstation locked.", "success");
            } else {
                showNotificationToast(res?.error || "Failed locking workstation", "error");
            }
        });
    }

    async function triggerSyncClipboard(triggerBtn = null) {
        await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, "", async () => {
            const res = await apiRequest("/api/clipboard/sync", "POST", {
                direction: "both",
            });
            if (res && res.success) {
                showNotificationToast("Clipboard synchronized.", "success");
                loadHomeWidgets();
            } else {
                showNotificationToast(res?.error || "Clipboard sync failed", "error");
            }
        });
    }

    async function openTransfersFolder(triggerBtn = null) {
        await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, "", async () => {
            const res = await apiRequest("/api/files/open-transfers-folder", "POST", {});
            if (res && res.success) {
                showNotificationToast(
                    res.opened ? `Opened ${res.path || "Transfers folder"}` : `Transfers folder: ${res.path}`,
                    "success"
                );
            } else {
                showNotificationToast(res?.error || "Unable to open transfers folder", "error");
            }
        });
    }

    async function triggerRingPhone(triggerBtn = null) {
        const targetId = resolveTargetDeviceId();
        if (!targetId) {
            showNotificationToast("Select or connect an online Android phone first.", "warning");
            return;
        }
        await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, "", async () => {
            const res = await apiRequest("/api/devices/ring", "POST", { device_id: targetId, duration_seconds: 5 });
            if (res && res.success) {
                showNotificationToast("Phone ringer triggered!", "success");
            } else {
                showNotificationToast(res?.error || "Failed triggering ringer", "error");
            }
        });
    }

    async function triggerScreenCapture(triggerBtn = null) {
        const selectedDev = getSelectedDeviceObj();
        const statusText = document.getElementById("latest-capture-status-text");
        if (!selectedDev || isLocalNode(selectedDev)) {
            if (!isCoreOnline) {
                showNotificationToast("SNOW Core is offline.", "warning");
                return;
            }
            if (statusText) statusText.textContent = "Capturing Windows PC screen...";
            const res = await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, "", () =>
                apiRequest("/api/workflows/run", "POST", { workflow_id: "pc_screenshot", arguments: {} }, { timeoutMs: 12000 })
            );
            if (res && res.success) {
                const fileName = res.file_name
                    || res.data?.file_name
                    || res.data?.capture_summary?.file_name
                    || res.data?.step_pc_screenshot?.file_name
                    || res.data?.step_capture_screen?.file_name;
                if (fileName) {
                    const capUrl = `/api/captures/${encodeURIComponent(fileName)}?t=${Date.now()}`;
                    showCapturePreview(capUrl, "PC Screen Capture");
                }
                showNotificationToast("PC screen captured!", "success");
            } else {
                const errMsg = res?.error || "Failed capturing PC screen";
                if (statusText) statusText.textContent = errMsg;
                showNotificationToast(errMsg, "error");
            }
            return;
        }

        const targetId = resolveTargetDeviceId();
        if (!targetId) {
            showNotificationToast("Select or connect an online phone for screen capture.", "warning");
            return;
        }
        if (statusText) statusText.textContent = "Awaiting phone consent for one-time screen capture...";

        let baselineFilename = "";
        try {
            const preResp = await fetch(`/api/screen/capture-latest?t=${Date.now()}`);
            if (preResp.status === 200) baselineFilename = preResp.headers.get("X-Snow-Filename") || "";
        } catch (e) {}

        const res = await withButtonLoading(triggerBtn instanceof Element ? triggerBtn : null, "", () =>
            apiRequest("/api/screen/capture-phone", "POST", { device_id: targetId })
        );
        if (res && res.success) {
            const fileName = res.file_name || res.data?.file_name;
            if (fileName) {
                const capUrl = `/api/captures/${encodeURIComponent(fileName)}?t=${Date.now()}`;
                showCapturePreview(capUrl, "Remote Screen Capture");
                showNotificationToast("Screen capture received!", "success");
                return;
            }
        }

        const errStr = String(res?.error || res?.status || "");
        const awaitingConsent = res?.success || errStr.includes("SCREEN_CAPTURE_CONSENT_REQUIRED") || errStr.includes("consent");
        if (!awaitingConsent && res && !res.success) {
            if (statusText) statusText.textContent = errStr || "Screen capture failed";
            showNotificationToast(errStr || "Failed initiating screen capture", "error");
            return;
        }

        if (errStr.includes("SCREEN_CAPTURE_CONSENT_REQUIRED")) {
            showNotificationToast("Tap the Screen Capture notification on your phone to capture.", "info");
        }

        stopScreenCapturePolling(false);
        activeScreenCaptureState = {
            active: true,
            attempts: 0,
            maxAttempts: 25,
            deadlineAt: Date.now() + 25000,
            inFlight: false,
            timerId: null,
            abortController: null,
            baselineFilename,
            statusText,
        };
        if (!isPageTearingDown && !document.hidden) {
            scheduleNextScreenCaptureTick(1000);
        }
    }

    function setScreenViewerState(mode, subtitle = "") {
        const badge = document.getElementById("screen-stream-badge");
        const stopBtn = document.getElementById("btn-stop-screen-stream");
        const enlargeBtn = document.getElementById("btn-enlarge-capture");
        const img = document.getElementById("latest-capture-img");
        const placeholder = document.getElementById("latest-capture-placeholder");
        const statusText = document.getElementById("latest-capture-status-text");
        const retryBtn = document.getElementById("btn-retry-screen-stream");
        const metaEl = document.getElementById("screen-stream-meta");

        if (mode === "STREAMING") {
            isCaptureStreamActive = true;
            if (badge) {
                badge.textContent = "Live Stream";
                badge.className = "chip chip-sm chip-emerald";
            }
            stopBtn?.classList.remove("d-none");
            retryBtn?.classList.add("d-none");
            if (metaEl) {
                metaEl.textContent = subtitle || "Streaming live from Android";
                metaEl.classList.remove("d-none");
            }
        } else if (mode === "ERROR") {
            isCaptureStreamActive = false;
            if (badge) {
                badge.textContent = "Stream Error";
                badge.className = "chip chip-sm chip-rose";
            }
            stopBtn?.classList.add("d-none");
            if (img) img.style.display = "none";
            enlargeBtn?.classList.add("d-none");
            placeholder?.classList.remove("d-none");
            if (statusText) statusText.textContent = subtitle || "Failed loading live screen frame.";
            retryBtn?.classList.remove("d-none");
            metaEl?.classList.add("d-none");
        } else if (mode === "STOPPED") {
            isCaptureStreamActive = false;
            if (badge) {
                badge.textContent = "Stopped";
                badge.className = "chip chip-sm chip-amber";
            }
            stopBtn?.classList.add("d-none");
            retryBtn?.classList.add("d-none");
            if (img && !img.getAttribute("src")) {
                placeholder?.classList.remove("d-none");
                enlargeBtn?.classList.add("d-none");
            }
            if (statusText) statusText.textContent = subtitle || "Live screen stream stopped.";
            if (metaEl) {
                metaEl.textContent = subtitle || "Live stream ended";
                metaEl.classList.remove("d-none");
            }
        } else {
            isCaptureStreamActive = false;
            if (badge) {
                badge.textContent = "Standby";
                badge.className = "chip chip-sm chip-neutral";
            }
            stopBtn?.classList.add("d-none");
            retryBtn?.classList.add("d-none");
            metaEl?.classList.add("d-none");
        }

        const lbStop = document.getElementById("btn-lightbox-stop-stream");
        const lbBadge = document.getElementById("media-preview-stream-badge");
        lbStop?.classList.toggle("d-none", !isCaptureStreamActive);
        lbBadge?.classList.toggle("d-none", !isCaptureStreamActive);
    }

    function renderSenderSwitcher(senders) {
        const container = document.getElementById("screen-sender-switcher");
        if (!container) return;
        const list = Array.isArray(senders) ? senders : [];
        if (list.length === 0) {
            container.innerHTML = "";
            container.classList.add("d-none");
            return;
        }
        container.classList.remove("d-none");
        if (!selectedScreenSenderId || !list.some(s => (s.sender_device_id || s.device_id) === selectedScreenSenderId)) {
            selectedScreenSenderId = list[0].sender_device_id || list[0].device_id || "";
        }
        container.innerHTML = "";
        list.forEach(s => {
            const sid = s.sender_device_id || s.device_id || "";
            const name = s.sender_name || sid || "Sender";
            const badge = s.route_badge ? ` • ${s.route_badge}` : "";
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = `sender-pill${sid === selectedScreenSenderId ? " active" : ""}`;
            btn.textContent = `${name}${badge}`;
            btn.dataset.senderId = sid;
            btn.addEventListener("click", () => {
                selectedScreenSenderId = sid;
                renderSenderSwitcher(activeScreenSenders);
                fetchNextScreenFrame();
            });
            container.appendChild(btn);
        });
    }

    function updatePcSharingUi(pcSharing) {
        const bar = document.getElementById("pc-screen-share-bar");
        const label = document.getElementById("pc-screen-share-targets-label");
        const shareBtn = document.getElementById("btn-share-pc-screen");
        const state = String(pcSharing?.state || "IDLE").toUpperCase();
        isPcScreenSharing = state === "STREAMING";
        if (isPcScreenSharing) {
            const targetIds = Array.isArray(pcSharing?.target_device_ids) ? pcSharing.target_device_ids : [];
            const names = targetIds.map(tid => {
                const match = registeredDevices.find(d => d.device_id === tid);
                return match?.device_name || tid;
            });
            if (label) {
                label.textContent = names.length > 0
                    ? `Sharing PC Screen -> ${names.join(", ")}`
                    : "Sharing PC Screen";
            }
            bar?.classList.remove("d-none");
            if (shareBtn) shareBtn.textContent = "Sharing";
        } else {
            bar?.classList.add("d-none");
            if (shareBtn) shareBtn.textContent = "Share PC Screen";
        }
    }

    async function openPcSharePicker() {
        const sendersRes = await apiRequest("/api/screen/senders");
        let eligible = Array.isArray(sendersRes?.eligible_targets) ? sendersRes.eligible_targets : [];
        if (eligible.length === 0 && Array.isArray(registeredDevices)) {
            eligible = registeredDevices
                .filter(d => !isLocalNode(d) && d.is_connected && String(d.permission_profile || "full_control").toLowerCase() === "full_control")
                .map(d => ({
                    device_id: d.device_id,
                    device_name: d.device_name || d.device_id,
                    platform: d.platform || "android",
                    route_badge: resolveTransportLabel(d),
                }));
        }
        eligiblePcShareTargets = eligible;
        if (eligible.length === 0) {
            showNotificationToast("Connect an authorized Full Control device to share your PC screen.", "warning");
            return;
        }
        const modal = document.getElementById("pc-share-targets-modal");
        const listEl = document.getElementById("pc-share-targets-list");
        if (!modal || !listEl) return;
        listEl.innerHTML = "";
        eligible.forEach((dev, idx) => {
            const labelEl = document.createElement("label");
            labelEl.className = "share-target-option";
            const left = document.createElement("div");
            left.className = "flex items-center gap-2";
            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.className = "pc-share-target-cb";
            cb.value = dev.device_id;
            cb.checked = idx === 0;
            const nameSpan = document.createElement("span");
            nameSpan.className = "text-sm fw-600";
            nameSpan.textContent = dev.device_name || dev.device_id;
            left.appendChild(cb);
            left.appendChild(nameSpan);

            const right = document.createElement("span");
            right.className = "chip chip-sm chip-neutral";
            right.textContent = dev.route_badge || dev.platform || "Full Control";

            labelEl.appendChild(left);
            labelEl.appendChild(right);
            listEl.appendChild(labelEl);
        });
        modal.classList.remove("d-none");
    }

    async function confirmStartPcScreenShare() {
        const checkboxes = Array.from(document.querySelectorAll(".pc-share-target-cb"));
        const selectedIds = checkboxes.filter(cb => cb.checked).map(cb => cb.value).filter(Boolean);
        if (selectedIds.length === 0) {
            showNotificationToast("Select at least one authorized Full Control device.", "warning");
            return;
        }
        document.getElementById("pc-share-targets-modal")?.classList.add("d-none");
        const res = await apiRequest("/api/screen/share/start", "POST", {
            target_device_ids: selectedIds,
            profile: selectedPcShareProfile || "balanced",
        });
        if (res && res.success) {
            showNotificationToast("PC live screen share started.", "success");
            pollScreenStreamStatus();
        } else {
            showNotificationToast(res?.error || "Failed starting PC screen share.", "error");
        }
    }

    function isRemoteScreenRoute(st, activeSender) {
        const badge = String(activeSender?.route_badge || st?.route_badge || "").toLowerCase();
        const tr = String(activeSender?.transport || st?.transport || "").toLowerCase();
        return badge.includes("remote") || tr === "remote_relay" || tr === "relay";
    }

    async function stopPcScreenShare() {
        const res = await apiRequest("/api/screen/share/stop", "POST", {});
        if (res && res.success) {
            showNotificationToast("PC live screen share stopped.", "info");
            updatePcSharingUi({ state: "IDLE", target_device_ids: [] });
            pollScreenStreamStatus();
        } else {
            showNotificationToast(res?.error || "Failed stopping PC screen share.", "error");
        }
    }

    function stopScreenFramePolling() {
        if (screenStreamTimer) {
            clearInterval(screenStreamTimer);
            screenStreamTimer = null;
        }
        isScreenFrameInFlight = false;
    }

    function fetchNextScreenFrame() {
        if (document.hidden || isScreenFrameInFlight) return;
        isScreenFrameInFlight = true;
        const senderQuery = selectedScreenSenderId ? `&sender_id=${encodeURIComponent(selectedScreenSenderId)}` : "";
        const frameUrl = `/api/screen/frame?t=${Date.now()}${senderQuery}`;
        const preloader = new Image();
        preloader.onload = () => {
            isScreenFrameInFlight = false;
            screenFrameErrorCount = 0;
            const activeSender = activeScreenSenders.find(s => (s.sender_device_id || s.device_id) === selectedScreenSenderId);
            const senderLabel = activeSender?.sender_name ? `${activeSender.sender_name} Screen` : "Live Screen";
            lastCaptureTitle = senderLabel;
            const latestImg = document.getElementById("latest-capture-img");
            const enlargeBtn = document.getElementById("btn-enlarge-capture");
            const placeholder = document.getElementById("latest-capture-placeholder");
            if (latestImg) {
                latestImg.src = frameUrl;
                latestImg.style.display = "block";
                latestImg.onclick = () => openMediaPreview(latestImg.src, senderLabel, isCaptureStreamActive);
            }
            enlargeBtn?.classList.remove("d-none");
            placeholder?.classList.add("d-none");

            const mediaModal = document.getElementById("media-preview-modal");
            const mediaPreviewImg = document.getElementById("media-preview-img");
            const dlBtn = document.getElementById("btn-download-preview");
            if (mediaModal && !mediaModal.classList.contains("d-none") && mediaPreviewImg) {
                mediaPreviewImg.src = frameUrl;
                if (dlBtn) dlBtn.href = frameUrl;
            }
        };
        preloader.onerror = () => {
            isScreenFrameInFlight = false;
            screenFrameErrorCount++;
            if (screenFrameErrorCount >= 3) {
                stopScreenFramePolling();
                setScreenViewerState("ERROR", "Unable to fetch live frames. Check connection and retry.");
            }
        };
        preloader.src = frameUrl;
    }

    async function pollScreenStreamStatus() {
        if (document.hidden || isScreenStatusPolling) return;
        isScreenStatusPolling = true;
        try {
            const stUrl = selectedScreenSenderId
                ? `/api/screen/status?sender_id=${encodeURIComponent(selectedScreenSenderId)}`
                : "/api/screen/status";
            const st = await apiRequest(stUrl);
            updatePcSharingUi(st?.pc_sharing || { state: "IDLE" });
            activeScreenSenders = Array.isArray(st?.senders) ? st.senders : [];
            renderSenderSwitcher(activeScreenSenders);

            const state = String(st?.state || "IDLE").toUpperCase();
            if (state === "STREAMING") {
                const activeSender = activeScreenSenders.find(s => (s.sender_device_id || s.device_id) === (selectedScreenSenderId || st?.sender_device_id));
                const desiredIntervalMs = isRemoteScreenRoute(st, activeSender) ? 200 : 65;
                const fpsText = st?.fps ? `${Number(st.fps).toFixed(1)} FPS` : "Live";
                const dimText = (st?.frame_width && st?.frame_height) ? `${st.frame_width}x${st.frame_height}` : "";
                const senderTag = st?.sender_name ? `${st.sender_name}` : "";
                setScreenViewerState("STREAMING", [senderTag, fpsText, dimText].filter(Boolean).join(" • "));
                if (st?.has_frame) {
                    if (!screenStreamTimer || currentScreenFramePollIntervalMs !== desiredIntervalMs) {
                        if (screenStreamTimer) clearInterval(screenStreamTimer);
                        currentScreenFramePollIntervalMs = desiredIntervalMs;
                        screenFrameErrorCount = 0;
                        fetchNextScreenFrame();
                        screenStreamTimer = setInterval(fetchNextScreenFrame, desiredIntervalMs);
                    } else {
                        fetchNextScreenFrame();
                    }
                }
            } else {
                stopScreenFramePolling();
                const latestImg = document.getElementById("latest-capture-img");
                if (lastKnownStreamState === "STREAMING" && (state === "STOPPED" || state === "REVOKED" || state === "IDLE")) {
                    if (latestImg) {
                        latestImg.removeAttribute("src");
                        latestImg.style.display = "none";
                    }
                    const mediaModal = document.getElementById("media-preview-modal");
                    if (mediaModal && !mediaModal.classList.contains("d-none") && isCaptureStreamActive) {
                        closeMediaPreview();
                    }
                    setScreenViewerState("STOPPED", state === "REVOKED" ? "Screen share revoked on sender" : "Live stream stopped");
                } else if (state === "ERROR") {
                    setScreenViewerState("ERROR", st?.error || "Screen stream error");
                } else if (screenFrameErrorCount === 0) {
                    setScreenViewerState("IDLE");
                }
            }
            lastKnownStreamState = state;
        } finally {
            isScreenStatusPolling = false;
        }
    }

    async function stopRemoteScreenStream() {
        stopScreenFramePolling();
        const res = await apiRequest("/api/screen/stop", "POST", selectedScreenSenderId ? { sender_id: selectedScreenSenderId } : {});
        lastKnownStreamState = "STOPPED";
        const latestImg = document.getElementById("latest-capture-img");
        if (latestImg) {
            latestImg.removeAttribute("src");
            latestImg.style.display = "none";
        }
        setScreenViewerState("STOPPED", "Live stream stopped");
        if (res && res.success) {
            showNotificationToast("Live screen stream stopped.", "info");
        } else {
            showNotificationToast(res?.error || "Failed stopping live stream", "error");
        }
    }

    async function triggerCameraCapture() {
        const targetId = resolveTargetDeviceId();
        if (!targetId) {
            showNotificationToast("Select or connect an online phone for camera capture.", "warning");
            return;
        }
        const statusText = document.getElementById("latest-capture-status-text");
        if (statusText) statusText.textContent = "Requesting camera photo on phone...";
        showNotificationToast("Requesting phone camera capture...", "info");

        let baselineFilename = "";
        try {
            const preResp = await fetch(`/api/camera/latest?t=${Date.now()}`);
            if (preResp.status === 200) baselineFilename = preResp.headers.get("X-Snow-Filename") || "";
        } catch (e) {}

        const res = await apiRequest("/api/camera/capture", "POST", { device_id: targetId });
        if (res && res.success) {
            const fileName = res.file_name || res.data?.file_name;
            showNotificationToast("Camera photo captured!", "success");
            const imgSrc = fileName
                ? `/api/captures/${encodeURIComponent(fileName)}?t=${Date.now()}`
                : `/api/camera/latest?t=${Date.now()}`;
            showCapturePreview(imgSrc, "Camera Photo", false);
            return;
        }

        const errStr = String(res?.error || res?.status || "");
        const awaitingTap = errStr.includes("FOREGROUND_USER_INTERACTION_REQUIRED")
            || errStr.includes("CAMERA_PERMISSION_REQUIRED")
            || errStr.includes("CAMERA_APPROVAL_NOTIFICATION_POSTED")
            || errStr.toLowerCase().includes("notification");
        if (!awaitingTap) {
            if (statusText) statusText.textContent = errStr || "Camera capture failed";
            showNotificationToast(errStr || "Failed capturing camera photo", "error");
            return;
        }

        if (statusText) statusText.textContent = "Tap 'Camera Photo Requested' on your phone, snap a photo, and confirm...";
        showNotificationToast("Tap the Camera notification on your phone to capture & send photo.", "info");

        let attempts = 0;
        let inFlight = false;
        const pollTimer = setInterval(async () => {
            if (document.hidden || inFlight) return;
            inFlight = true;
            try {
                attempts++;
                const camResp = await fetch(`/api/camera/latest?t=${Date.now()}`);
                if (camResp.status === 200) {
                    const fname = camResp.headers.get("X-Snow-Filename") || "";
                    if (fname && fname !== baselineFilename) {
                        clearInterval(pollTimer);
                        showCapturePreview(`/api/camera/latest?t=${Date.now()}`, "Camera Photo", false);
                        showNotificationToast("Camera photo received!", "success");
                        return;
                    }
                }
                if (attempts >= 35) {
                    clearInterval(pollTimer);
                    if (statusText) statusText.textContent = "Camera photo request timed out or was cancelled.";
                    showNotificationToast("Camera photo request timed out.", "warning");
                }
            } finally {
                inFlight = false;
            }
        }, 1200);
    }

    function showCapturePreview(imgUrl, title, autoOpenModal = false) {
        lastCaptureTitle = title || "Capture Preview";
        const latestImg = document.getElementById("latest-capture-img");
        const enlargeBtn = document.getElementById("btn-enlarge-capture");
        const placeholder = document.getElementById("latest-capture-placeholder");
        if (latestImg && placeholder) {
            latestImg.src = imgUrl;
            latestImg.style.display = "block";
            latestImg.onclick = () => openMediaPreview(latestImg.src, lastCaptureTitle, isCaptureStreamActive);
            enlargeBtn?.classList.remove("d-none");
            placeholder.classList.add("d-none");
        }
        if (autoOpenModal) {
            openMediaPreview(imgUrl, lastCaptureTitle, isCaptureStreamActive);
        }
    }

    async function triggerMediaAction(action, extra = {}) {
        const dev = getSelectedDeviceObj();
        const target = (dev && isAndroidDevice(dev)) ? "phone" : "windows";
        const payload = { action, target, device_id: resolveTargetDeviceId(), ...extra };
        const res = await apiRequest("/api/media", "POST", payload);
        if (res && res.success) {
            const d = res.data || res;
            const volSlider = document.getElementById("now-playing-volume");
            const muteBtn = document.getElementById("btn-media-mute");
            if (volSlider && typeof d.volume_percent === "number") {
                volSlider.value = String(d.volume_percent);
            }
            if (muteBtn && typeof d.muted === "boolean") {
                muteBtn.classList.toggle("text-rose", d.muted);
                muteBtn.title = d.muted ? "Unmute Audio" : "Mute Audio";
            }
            if (action !== "volume_set" && action !== "volume") {
                showNotificationToast(`Media: ${action}`, "info");
            }
        } else {
            showNotificationToast(res?.error || "Media control failed", "error");
        }
    }

    function applyOfflineUsbDimming(isOffline) {
        const heroCard = document.querySelector(".hero-desktop-card");
        const qaBadge = document.getElementById("qa-offline-badge");
        if (heroCard) {
            heroCard.classList.toggle("offline-dimmed", Boolean(isOffline));
        }
        if (qaBadge) {
            qaBadge.classList.toggle("d-none", !isOffline);
        }
    }

    function setQuickActionVisible(id, visible, disabled = false) {
        const el = document.getElementById(id);
        if (!el) return;
        el.classList.toggle("d-none", !visible);
        el.disabled = Boolean(disabled);
    }

    function applyQuickActionsForTarget(device, isOnline) {
        const isLocal = !device || isLocalNode(device);
        const isAndroid = Boolean(device && isAndroidDevice(device));
        const isRemotePc = Boolean(device && !isLocal && !isAndroid);
        const isDisabled = !isOnline;

        const screenBtn = document.getElementById("btn-qa-screen");
        const screenLabel = screenBtn?.querySelector(".qa-tile-label");

        if (isLocal) {
            setQuickActionVisible("btn-qa-lock-pc", true, isDisabled);
            setQuickActionVisible("btn-qa-screen", true, isDisabled);
            if (screenLabel) screenLabel.textContent = "Capture PC Screen";
            if (screenBtn) screenBtn.title = "Capture this PC screen";
            setQuickActionVisible("btn-qa-media", true, isDisabled);
            setQuickActionVisible("btn-qa-sync-clipboard", true, isDisabled);
            setQuickActionVisible("btn-qa-open-folder", true, isDisabled);
            setQuickActionVisible("btn-qa-share-note", true, isDisabled);

            setQuickActionVisible("btn-qa-ring", false, true);
            setQuickActionVisible("btn-qa-camera", false, true);
            setQuickActionVisible("btn-qa-send-files", false, true);
            setQuickActionVisible("btn-qa-browse-files", false, true);
            setQuickActionVisible("btn-qa-share-pc-screen", false, true);
        } else if (isRemotePc) {
            setQuickActionVisible("btn-qa-lock-pc", true, isDisabled);
            setQuickActionVisible("btn-qa-send-files", true, isDisabled);
            setQuickActionVisible("btn-qa-browse-files", true, isDisabled);
            setQuickActionVisible("btn-qa-media", true, isDisabled);
            setQuickActionVisible("btn-qa-share-pc-screen", true, isDisabled);
            setQuickActionVisible("btn-qa-share-note", true, isDisabled);

            setQuickActionVisible("btn-qa-ring", false, true);
            setQuickActionVisible("btn-qa-screen", false, true);
            setQuickActionVisible("btn-qa-camera", false, true);
            setQuickActionVisible("btn-qa-sync-clipboard", false, true);
            setQuickActionVisible("btn-qa-open-folder", false, true);
        } else {
            setQuickActionVisible("btn-qa-ring", true, isDisabled);
            setQuickActionVisible("btn-qa-screen", true, isDisabled);
            if (screenLabel) screenLabel.textContent = "Capture Screen";
            if (screenBtn) screenBtn.title = "Capture remote phone screen";
            setQuickActionVisible("btn-qa-camera", true, isDisabled);
            setQuickActionVisible("btn-qa-media", true, isDisabled);
            setQuickActionVisible("btn-qa-send-files", true, isDisabled);
            setQuickActionVisible("btn-qa-share-note", true, isDisabled);

            setQuickActionVisible("btn-qa-lock-pc", false, true);
            setQuickActionVisible("btn-qa-browse-files", false, true);
            setQuickActionVisible("btn-qa-share-pc-screen", false, true);
            setQuickActionVisible("btn-qa-sync-clipboard", false, true);
            setQuickActionVisible("btn-qa-open-folder", false, true);
        }
    }

    function updateHeroCard(device) {
        const heroCard = document.getElementById("hero-card");
        const bezelFrame = document.getElementById("hero-bezel-frame");
        const wallImg = document.getElementById("desktop-wallpaper-img");
        const wallFallback = document.getElementById("wallpaper-fallback");
        const glassBar = document.getElementById("hero-glass-bar");
        const phoneContent = document.getElementById("phone-bezel-content");
        const phoneIconEl = document.getElementById("hero-device-icon");
        const phoneClock = document.getElementById("phone-bezel-clock");
        const phoneSub = document.getElementById("phone-bezel-sub");

        const nameEl = document.getElementById("hero-device-name");
        const transportEl = document.getElementById("hero-transport-pill");
        const batteryInd = document.getElementById("hero-battery-indicator");
        const batteryText = document.getElementById("hero-battery-text");
        const ramText = document.getElementById("hero-ram-text");
        const storageText = document.getElementById("hero-storage-text");
        const resProgress = document.getElementById("hero-resource-progress");

        const ringBtn = document.getElementById("btn-hero-ring-phone");
        const lockBtn = document.getElementById("btn-hero-lock-pc");
        const sendBtn = document.getElementById("btn-hero-send-file");
        const capBtn = document.getElementById("btn-hero-capture-screen");
        const badgeType = document.getElementById("hero-device-type-badge");
        const primaryActions = document.getElementById("hero-primary-actions");
        const offlineActions = document.getElementById("hero-offline-actions");

        // 1. Local Windows PC Host presentation
        if (!device || isLocalNode(device)) {
            if (heroCard) heroCard.classList.remove("phone-mode");
            if (bezelFrame) bezelFrame.classList.remove("phone-bezel");
            if (wallImg) {
                wallImg.classList.remove("d-none");
                if (csrfToken && !wallImg.dataset.loaded) {
                    wallImg.dataset.loaded = "1";
                    wallImg.src = `/api/desktop/wallpaper?t=${Date.now()}`;
                }
            }
            if (wallFallback && wallImg && wallImg.style.display === "none") wallFallback.style.display = "flex";
            if (glassBar) glassBar.classList.remove("d-none");
            if (phoneContent) phoneContent.classList.add("d-none");

            if (nameEl) nameEl.textContent = localHostIdentity;
            if (badgeType) badgeType.textContent = "Windows PC";
            if (transportEl) {
                transportEl.textContent = isCoreOnline ? "Host Active" : "Core Offline";
                transportEl.className = isCoreOnline ? "chip chip-emerald" : "chip chip-rose";
            }

            const tel = localHostTelemetry || {};
            const cpuPct = tel.cpu_percent ?? tel.cpu?.utilization_percent;
            const memInfo = tel.memory || {};
            const diskInfo = tel.disk || {};
            const ramTot = tel.ram_total_bytes || tel.total_memory_bytes || (memInfo.total_mb ? memInfo.total_mb * 1024 * 1024 : null);
            const ramAvail = tel.ram_available_bytes || tel.available_memory_bytes ||
                (ramTot && memInfo.used_mb !== undefined ? Math.max(0, ramTot - memInfo.used_mb * 1024 * 1024) : null);
            const ramPct = tel.ram_percent ?? memInfo.percent;
            const diskFree = tel.storage_available_bytes || tel.disk_free_bytes ||
                (diskInfo.total_gb != null && diskInfo.used_gb != null ? Math.max(0, (diskInfo.total_gb - diskInfo.used_gb) * 1024 * 1024 * 1024) : null);

            if (batteryInd) {
                const pct = tel.battery_percent;
                if (typeof pct === "number") {
                    batteryInd.classList.remove("d-none");
                    if (batteryText) batteryText.textContent = `${Math.round(pct)}%${tel.battery_charging ? " Charging" : ""}`;
                } else if (tel.battery_status === "NO_BATTERY") {
                    batteryInd.classList.remove("d-none");
                    if (batteryText) batteryText.textContent = "AC Power";
                } else {
                    batteryInd.classList.add("d-none");
                }
            }
            if (ramText) {
                const cpuPart = (typeof cpuPct === "number") ? `CPU ${Math.round(cpuPct)}% • ` : "";
                if (ramTot && ramAvail != null) {
                    ramText.textContent = `${cpuPart}RAM ${formatBytes(ramTot - ramAvail)} / ${formatBytes(ramTot)}`;
                } else if (typeof ramPct === "number") {
                    ramText.textContent = `${cpuPart}RAM ${Math.round(ramPct)}%`;
                } else {
                    ramText.textContent = "Host CPU & RAM Ready";
                }
            }
            if (storageText) {
                storageText.textContent = diskFree != null ? `${formatBytes(diskFree)} free` : "Local Storage Active";
            }
            if (resProgress) {
                const pct = (ramTot && ramAvail != null)
                    ? Math.round(((ramTot - ramAvail) / ramTot) * 100)
                    : (typeof ramPct === "number" ? Math.round(ramPct) : 25);
                resProgress.style.width = `${Math.min(100, Math.max(5, pct))}%`;
            }

            const hasOnlinePhone = registeredDevices.some(d => !isLocalNode(d) && Boolean(d.is_connected));
            if (lockBtn) {
                lockBtn.classList.remove("d-none");
                lockBtn.disabled = !isCoreOnline;
            }
            if (ringBtn) {
                ringBtn.classList.add("d-none");
                ringBtn.disabled = true;
            }
            if (sendBtn) {
                sendBtn.classList.remove("d-none");
                sendBtn.disabled = !isCoreOnline || !hasOnlinePhone;
                sendBtn.title = hasOnlinePhone ? "Send files to connected phone" : "Connect a phone to send files";
            }
            if (capBtn) {
                capBtn.classList.remove("d-none");
                capBtn.disabled = !isCoreOnline;
                capBtn.title = "Capture PC screen";
            }
            if (primaryActions) primaryActions.classList.remove("d-none");
            if (offlineActions) offlineActions.classList.add("d-none");
            applyQuickActionsForTarget(device, isCoreOnline);
            applyOfflineUsbDimming(!isCoreOnline);
            return;
        }

        // 2. Remote Peer / Android Device Presentation
        const isAndroid = isAndroidDevice(device);
        const isConn = Boolean(device.is_connected);

        if (heroCard) heroCard.classList.toggle("phone-mode", isAndroid);
        if (bezelFrame) bezelFrame.classList.toggle("phone-bezel", isAndroid);

        if (isAndroid) {
            if (wallImg) wallImg.classList.add("d-none");
            if (wallFallback) wallFallback.style.display = "none";
            if (glassBar) glassBar.classList.add("d-none");
            if (phoneContent) phoneContent.classList.remove("d-none");
            if (phoneIconEl) phoneIconEl.classList.toggle("text-amber", !isConn);
            if (phoneClock) phoneClock.textContent = isConn ? new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "Offline";
            if (phoneSub) phoneSub.textContent = isConn ? `${resolveTransportLabel(device)} Link` : "Unreachable";
        } else {
            if (wallImg) wallImg.classList.remove("d-none");
            if (glassBar) glassBar.classList.remove("d-none");
            if (phoneContent) phoneContent.classList.add("d-none");
        }

        if (nameEl) nameEl.textContent = device.device_name || (isAndroid ? "Android Phone" : "Remote Peer");
        if (badgeType) badgeType.textContent = isAndroid ? "Android Phone" : "Remote PC";

        if (transportEl) {
            if (isConn) {
                transportEl.textContent = `Connected • ${resolveTransportLabel(device)}`;
                transportEl.className = "chip chip-emerald";
            } else {
                transportEl.textContent = "Disconnected";
                transportEl.className = "chip chip-amber";
            }
        }

        const tel = device.telemetry || {};
        const batLevel = tel.battery_level ?? tel.level ?? tel.battery_percent ?? device.battery?.level ?? device.battery_level;
        const charging = tel.charging ?? device.battery?.charging;
        const tempC = tel.temperature_celsius;
        if (batteryInd) {
            if (batLevel !== null && batLevel !== undefined) {
                batteryInd.classList.remove("d-none");
                const tempPart = (typeof tempC === "number") ? ` • ${tempC.toFixed(1)}°C` : "";
                if (batteryText) batteryText.textContent = `${batLevel}%${charging ? " Charging" : ""}${tempPart}`;
            } else {
                batteryInd.classList.add("d-none");
            }
        }

        const ramTot = tel.ram_total_bytes;
        const ramAvail = tel.ram_available_bytes;
        const diskAvail = tel.storage_available_bytes;

        if (ramText) {
            if (ramTot && ramAvail) {
                const used = ramTot - ramAvail;
                ramText.textContent = `RAM ${formatBytes(used)} / ${formatBytes(ramTot)}`;
                if (resProgress) resProgress.style.width = `${Math.min(100, Math.max(5, Math.round((used / ramTot) * 100)))}%`;
            } else {
                ramText.textContent = isConn ? "RAM: Active" : "RAM: Last known state";
                if (resProgress) resProgress.style.width = isConn ? "35%" : "0%";
            }
        }
        if (storageText) {
            storageText.textContent = diskAvail ? `Storage ${formatBytes(diskAvail)} free` : (isConn ? "Storage: Ready" : "Device Offline");
        }

        if (lockBtn) {
            lockBtn.classList.toggle("d-none", isAndroid);
            lockBtn.disabled = isAndroid || !isConn;
        }
        if (ringBtn) {
            ringBtn.classList.toggle("d-none", !isAndroid);
            ringBtn.disabled = !isAndroid || !isConn;
        }
        if (sendBtn) {
            sendBtn.classList.remove("d-none");
            sendBtn.disabled = !isConn;
            sendBtn.title = isConn ? "Send files to device" : "Device is offline";
        }
        if (capBtn) {
            capBtn.classList.toggle("d-none", !isAndroid);
            capBtn.disabled = !isAndroid || !isConn;
            capBtn.title = isConn ? "Capture phone screen" : "Device is offline";
        }

        if (offlineActions) offlineActions.classList.toggle("d-none", isConn);
        applyQuickActionsForTarget(device, isConn);
        applyOfflineUsbDimming(!isConn);
    }

    async function loadHomeWidgets() {
        const seq = ++homeWidgetsSeq;
        isHomeWidgetsInFlight = true;
        try {
        // 1. Shared Clipboard Preview (only fetch if legacy Home container exists)
        const clipContainer = document.getElementById("clipboard-items-container");
        const clipBadge = document.getElementById("clipboard-count-badge");
        const clipEmpty = document.getElementById("clipboard-empty-state");

        if (clipContainer) {
            const clipRes = await apiRequest("/api/clipboard/buffer");
            if (seq !== homeWidgetsSeq) return;
            const items = (clipRes && Array.isArray(clipRes.items)) ? clipRes.items : (clipRes?.data?.items || []);
            if (clipBadge) clipBadge.textContent = items.length;
            clipContainer.innerHTML = "";

            if (items.length === 0) {
                clipEmpty?.classList.remove("d-none");
            } else {
                clipEmpty?.classList.add("d-none");
                items.slice(0, 4).forEach(item => {
                    const id = item.item_id || item.id || "";
                    const type = item.content_type || item.type || "text";
                    const text = item.text_content || item.text || item.preview || item.preview_text || "";
                    const source = item.source_device_name || item.source_device || "Device";
                    const isImg = type === "image";

                    const row = document.createElement("div");
                    row.className = "clipboard-item-row";
                    const thumbHtml = isImg
                        ? `<img class="clipboard-thumb" src="/api/clipboard/image/${encodeURIComponent(id)}" alt="Clip" />`
                        : `<div class="island-icon-box"><svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path></svg></div>`;

                    row.innerHTML = `
                        <div class="flex items-center gap-2 min-w-0">
                            ${thumbHtml}
                            <div class="flex flex-col min-w-0">
                                <span class="text-xs font-semibold text-primary truncate">${escapeHtml(isImg ? `Image • ${source}` : (text || "Snippet"))}</span>
                                <span class="text-xs text-muted">${escapeHtml(source)} • ${formatBytes(item.size_bytes)}</span>
                            </div>
                        </div>
                        <div class="flex items-center gap-1">
                            <button class="icon-btn btn-copy-clip" style="width: 28px; height: 28px;" title="Copy & Apply">
                                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="13" rx="2" ry="2" width="13" x="9" y="9"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                            </button>
                            <button class="icon-btn btn-share-clip" style="width: 28px; height: 28px;" title="Share to Device">
                                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><circle cx="18" cy="5" r="3"></circle><circle cx="6" cy="12" r="3"></circle><circle cx="18" cy="19" r="3"></circle><line x1="8.59" x2="15.42" y1="13.51" y2="17.49"></line><line x1="15.41" x2="8.59" y1="6.51" y2="10.49"></line></svg>
                            </button>
                        </div>
                    `;
                    const homeThumb = row.querySelector("img.clipboard-thumb");
                    if (homeThumb) {
                        homeThumb.addEventListener("error", () => {
                            const fallback = document.createElement("div");
                            fallback.className = "island-icon-box";
                            fallback.title = "Image preview unavailable";
                            fallback.innerHTML = `<svg class="svg-icon svg-icon-sm text-muted" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><circle cx="8.5" cy="8.5" r="1.5"></circle><polyline points="21 15 16 10 5 21"></polyline></svg>`;
                            homeThumb.replaceWith(fallback);
                        }, { once: true });
                    }

                    row.querySelector(".btn-copy-clip").onclick = async (e) => {
                        await withButtonLoading(e.currentTarget, "", async () => {
                            const res = await apiRequest("/api/clipboard/buffer/apply", "POST", { item_id: id, target: "pc" });
                            if (res && res.success) {
                                if (navigator.clipboard && text) navigator.clipboard.writeText(text).catch(() => {});
                                showNotificationToast("Applied to PC clipboard!", "success");
                            } else {
                                showNotificationToast(res?.error || "Failed applying clipboard entry", "error");
                            }
                        });
                    };
                    row.querySelector(".btn-share-clip").onclick = async (e) => {
                        const targetDev = resolveTargetDeviceId();
                        if (!targetDev) {
                            showNotificationToast("Connect an eligible remote device first.", "warning");
                            return;
                        }
                        await withButtonLoading(e.currentTarget, "", async () => {
                            const res = await apiRequest("/api/clipboard/buffer/apply", "POST", { item_id: id, target: targetDev });
                            if (res && res.success) {
                                showNotificationToast("Pushed clipboard entry to target.", "success");
                            } else {
                                showNotificationToast(res?.error || "Failed pushing clipboard entry", "error");
                            }
                        });
                    };
                    clipContainer.appendChild(row);
                });
            }
        }

        // 2. Phone Notifications (only poll when a remote Android phone is connected)
        const notifContainer = document.getElementById("notifications-container");
        const notifBadge = document.getElementById("notifications-count-badge");
        const notifEmpty = document.getElementById("notifications-empty-state");
        const activeDevObj = getSelectedDeviceObj();
        const connectedPhone = registeredDevices.find(
            d => !isLocalNode(d) && isAndroidDevice(d) && d.is_connected === true
        );
        const notifTargetId = (activeDevObj && !isLocalNode(activeDevObj) && isAndroidDevice(activeDevObj) && activeDevObj.is_connected === true)
            ? activeDevObj.device_id
            : (connectedPhone ? connectedPhone.device_id : "");

        if (!notifTargetId) {
            activeNotifications = [];
            if (notifBadge) notifBadge.textContent = "0";
            if (notifContainer) notifContainer.replaceChildren();
            openNotificationReplyKeys.clear();
            notificationReplyDrafts.clear();
            notifEmpty?.classList.remove("d-none");
            return;
        }

        const notifUrl = "/api/notifications?device_id=" + encodeURIComponent(notifTargetId);
        const notifRes = await apiRequest(notifUrl);
        if (seq !== homeWidgetsSeq) return;

        if (notifContainer) {
            activeNotifications = (notifRes && Array.isArray(notifRes.notifications)) ? notifRes.notifications : [];
            if (notifBadge) notifBadge.textContent = activeNotifications.length;
            const visibleList = activeNotifications.slice(0, 6);

            if (visibleList.length === 0) {
                notifContainer.replaceChildren();
                openNotificationReplyKeys.clear();
                notificationReplyDrafts.clear();
                notifEmpty?.classList.remove("d-none");
            } else {
                notifEmpty?.classList.add("d-none");
                const desiredKeys = new Set();
                const existingCards = new Map();
                notifContainer.querySelectorAll(".notif-card[data-notif-key]").forEach(el => {
                    const k = el.dataset.notifKey || "";
                    if (k) existingCards.set(k, el);
                });

                const renderedEntries = visibleList.map((n, idx) => {
                    const rawKey = n.key || n.id || "";
                    const domKey = rawKey || `${n.app_name || "Android"}::${n.title || "Notification"}::${idx}`;
                    desiredKeys.add(domKey);
                    return { n, rawKey, domKey };
                });

                // Prune removed notifications without touching active reply composers
                existingCards.forEach((el, k) => {
                    if (!desiredKeys.has(k)) {
                        el.remove();
                        openNotificationReplyKeys.delete(k);
                        notificationReplyDrafts.delete(k);
                    }
                });
                Array.from(openNotificationReplyKeys).forEach(k => {
                    if (!desiredKeys.has(k)) openNotificationReplyKeys.delete(k);
                });
                Array.from(notificationReplyDrafts.keys()).forEach(k => {
                    if (!desiredKeys.has(k)) notificationReplyDrafts.delete(k);
                });

                const activeEl = document.activeElement;
                const focusedKey = activeEl && notifContainer.contains(activeEl) && activeEl.classList.contains("notif-reply-inp")
                    ? activeEl.closest(".notif-card[data-notif-key]")?.dataset?.notifKey
                    : null;
                const selStart = focusedKey ? activeEl.selectionStart : null;
                const selEnd = focusedKey ? activeEl.selectionEnd : null;

                renderedEntries.forEach(({ n, rawKey, domKey }, idx) => {
                    const titleText = n.title || n.app_name || "Notification";
                    const appLabel = n.app_name || "Android";
                    const bodyText = n.body || n.text || "";
                    const canReply = n.can_reply !== false;

                    let card = existingCards.get(domKey);
                    if (!card) {
                        card = document.createElement("div");
                        card.className = "notif-card";
                        card.dataset.notifKey = domKey;
                        card.dataset.notifActionKey = rawKey;
                        card.innerHTML = `
                            <div class="flex items-center justify-between gap-2">
                                <span class="text-xs font-bold text-primary truncate notif-title-text"></span>
                                <span class="chip chip-sm chip-cyan notif-app-chip"></span>
                            </div>
                            <span class="text-xs text-secondary notif-body-text"></span>
                            <div class="flex items-center justify-between gap-2 mt-1">
                                <div class="flex gap-2">
                                    <button class="btn btn-xs btn-primary btn-toggle-reply">Reply</button>
                                </div>
                            </div>
                            <div class="notif-inline-reply d-none">
                                <span class="text-xs text-muted">Replying as PC Host</span>
                                <div class="flex gap-2">
                                    <input type="text" class="form-input text-xs notif-reply-inp" placeholder="Type reply..." />
                                    <button class="btn btn-xs btn-tonal btn-reply-cancel">Cancel</button>
                                    <button class="btn btn-xs btn-primary btn-reply-send">Send</button>
                                </div>
                            </div>
                        `;

                        const inlineBox = card.querySelector(".notif-inline-reply");
                        const replyInp = card.querySelector(".notif-reply-inp");
                        const toggleBtn = card.querySelector(".btn-toggle-reply");

                        if (toggleBtn && inlineBox) {
                            toggleBtn.onclick = () => {
                                const cKey = card.dataset.notifKey || "";
                                const willShow = inlineBox.classList.contains("d-none");
                                inlineBox.classList.toggle("d-none", !willShow);
                                if (willShow) {
                                    openNotificationReplyKeys.add(cKey);
                                    replyingNotificationKey = cKey;
                                    if (replyInp) replyInp.focus();
                                } else {
                                    openNotificationReplyKeys.delete(cKey);
                                    if (replyingNotificationKey === cKey) replyingNotificationKey = "";
                                }
                            };
                        }

                        replyInp?.addEventListener("input", () => {
                            const cKey = card.dataset.notifKey || "";
                            notificationReplyDrafts.set(cKey, replyInp.value);
                        });

                        card.querySelector(".btn-reply-cancel")?.addEventListener("click", () => {
                            const cKey = card.dataset.notifKey || "";
                            inlineBox?.classList.add("d-none");
                            openNotificationReplyKeys.delete(cKey);
                            notificationReplyDrafts.delete(cKey);
                            if (replyInp) replyInp.value = "";
                            if (replyingNotificationKey === cKey) replyingNotificationKey = "";
                        });

                        const dispatchReply = async () => {
                            const cKey = card.dataset.notifKey || "";
                            const actKey = card.dataset.notifActionKey || cKey;
                            const txt = replyInp ? replyInp.value.trim() : "";
                            if (!txt || !actKey) return;
                            const r = await apiRequest("/api/notifications/reply", "POST", { key: actKey, text: txt, device_id: resolveTargetDeviceId() });
                            if (r && r.success) {
                                openNotificationReplyKeys.delete(cKey);
                                notificationReplyDrafts.delete(cKey);
                                if (replyInp) replyInp.value = "";
                                inlineBox?.classList.add("d-none");
                                if (replyingNotificationKey === cKey) replyingNotificationKey = "";
                                showNotificationToast("Reply sent to phone!", "success");
                                loadHomeWidgets();
                            } else {
                                showNotificationToast(r?.error || "Failed sending reply", "error");
                            }
                        };
                        card.querySelector(".btn-reply-send")?.addEventListener("click", dispatchReply);
                        replyInp?.addEventListener("keydown", (e) => {
                            if (e.key === "Enter") dispatchReply();
                        });
                    }

                    // Incremental field updates (never recreate active input)
                    card.dataset.notifActionKey = rawKey;
                    const titleEl = card.querySelector(".notif-title-text");
                    const appEl = card.querySelector(".notif-app-chip");
                    const bodyEl = card.querySelector(".notif-body-text");
                    const toggleBtnEl = card.querySelector(".btn-toggle-reply");
                    const inlineBoxEl = card.querySelector(".notif-inline-reply");
                    const replyInpEl = card.querySelector(".notif-reply-inp");

                    if (titleEl && titleEl.textContent !== titleText) titleEl.textContent = titleText;
                    if (appEl && appEl.textContent !== appLabel) appEl.textContent = appLabel;
                    if (bodyEl && bodyEl.textContent !== bodyText) bodyEl.textContent = bodyText;
                    if (toggleBtnEl) toggleBtnEl.classList.toggle("d-none", !canReply);

                    const isOpen = openNotificationReplyKeys.has(domKey);
                    if (inlineBoxEl) inlineBoxEl.classList.toggle("d-none", !isOpen);
                    if (replyInpEl && document.activeElement !== replyInpEl) {
                        const savedDraft = notificationReplyDrafts.get(domKey);
                        if (typeof savedDraft === "string" && replyInpEl.value !== savedDraft) {
                            replyInpEl.value = savedDraft;
                        }
                    }

                    // Preserve exact DOM slot without moving unchanged elements (prevents focus blur)
                    const currentAtIdx = notifContainer.children[idx];
                    if (currentAtIdx !== card) {
                        notifContainer.insertBefore(card, currentAtIdx || null);
                    }
                });

                if (focusedKey) {
                    const refCard = Array.from(notifContainer.querySelectorAll(".notif-card[data-notif-key]")).find(
                        el => el.dataset.notifKey === focusedKey
                    );
                    const refInp = refCard?.querySelector(".notif-reply-inp");
                    if (refInp && document.activeElement !== refInp) {
                        refInp.focus();
                        if (typeof selStart === "number" && typeof selEnd === "number") {
                            try { refInp.setSelectionRange(selStart, selEnd); } catch (e) {}
                        }
                    }
                }
            }
        }
        } finally {
            if (seq === homeWidgetsSeq) {
                isHomeWidgetsInFlight = false;
            }
        }
    }

    // =========================================================================
    // 7. View 2: Devices & Network
    // =========================================================================

    function initDevicesView() {
        document.getElementById("btn-filter-all")?.addEventListener("click", () => setDeviceFilter("all"));
        document.getElementById("btn-filter-pcs")?.addEventListener("click", () => setDeviceFilter("pcs"));
        document.getElementById("btn-filter-phones")?.addEventListener("click", () => setDeviceFilter("phones"));
        document.getElementById("btn-devices-connect-header")?.addEventListener("click", openConnectModal);

        const tabQr = document.getElementById("btn-pair-tab-qr");
        const tabApk = document.getElementById("btn-pair-tab-apk");
        const paneQr = document.getElementById("pair-pane-qr");
        const paneApk = document.getElementById("pair-pane-apk");

        if (tabQr && tabApk && paneQr && paneApk) {
            tabQr.onclick = () => {
                tabQr.classList.add("active");
                tabApk.classList.remove("active");
                paneQr.classList.remove("d-none");
                paneApk.classList.add("d-none");
                refreshPairingState();
            };
            tabApk.onclick = () => {
                tabApk.classList.add("active");
                tabQr.classList.remove("active");
                paneApk.classList.remove("d-none");
                paneQr.classList.add("d-none");
                loadApkQr();
            };
        }

        document.getElementById("btn-copy-pairing-snow-id")?.addEventListener("click", () => {
            const val = document.getElementById("pairing-snow-id")?.textContent?.trim() || canonicalSnowId;
            if (val && val !== "--") {
                navigator.clipboard?.writeText(val).catch(() => {});
                showNotificationToast(`Copied My SNOW ID: ${val}`, "success");
            }
        });
        document.getElementById("btn-pairing-refresh-live-qr")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Refreshing...", async () => {
                if (lastPairingSnapshotHasActivePin) {
                    await refreshPairingState();
                } else {
                    const res = await apiRequest("/api/pair/qr", "POST", { trust_tier: "owner", include_pin: false });
                    if (res && res.success) applyPairingState(res, false);
                    else await refreshPairingState();
                }
                showNotificationToast("Refreshed live pairing QR.", "info");
            });
        });
        document.getElementById("btn-pairing-refresh-qr")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Generating...", async () => {
                const ok = await loadPairingQR();
                if (ok) showNotificationToast("Generated 60s 6-digit pairing PIN.", "info");
            });
        });
        document.getElementById("btn-modal-generate-pin")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Generating...", async () => {
                const ok = await loadPairingQR();
                if (ok) showNotificationToast("Generated 60s 6-digit pairing PIN.", "info");
            });
        });
        document.getElementById("btn-pairing-cancel-pin")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Cancelling...", cancelPairingPin);
        });
        document.getElementById("btn-modal-cancel-pin")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Cancelling...", cancelPairingPin);
        });

        wireTwoStepPairingContext("pairing");

        // Remote Access Toggle (Zero-config Render Hub by default)
        const chkRelay = document.getElementById("chk-relay-tunnel-toggle");
        if (chkRelay) {
            chkRelay.addEventListener("change", async () => {
                chkRelay.disabled = true;
                try {
                    if (chkRelay.checked) {
                        const res = await apiRequest("/api/relay/tunnel/start", "POST", { provider: "render" });
                        if (res && res.success) {
                            showNotificationToast(
                                res.active ? "Render Hub Remote Access active!" : (res.message || "Render Hub Remote Access enabled."),
                                "success"
                            );
                            if (lastPairingSnapshotHasActivePin) loadPairingQR();
                            else refreshPairingState();
                        } else {
                            chkRelay.checked = false;
                            showNotificationToast(res?.error || "Remote Access unavailable", "error");
                        }
                    } else {
                        const res = await apiRequest("/api/relay/tunnel/stop", "POST", {});
                        if (res && res.success) {
                            showNotificationToast("Remote Access stopped.", "info");
                        } else {
                            showNotificationToast(res?.error || "Failed stopping Remote Access", "error");
                        }
                        if (lastPairingSnapshotHasActivePin) loadPairingQR();
                        else refreshPairingState();
                    }
                    await loadRelayTunnelStatus();
                } finally {
                    chkRelay.disabled = false;
                }
            });
        }

        document.getElementById("btn-usb-unlock-permissions")?.addEventListener("click", async () => {
            const btn = document.getElementById("btn-usb-unlock-permissions");
            const statusEl = document.getElementById("usb-unlock-status");
            if (btn) btn.disabled = true;
            if (statusEl) {
                statusEl.textContent = "Unlocking Android permissions over USB ADB...";
                statusEl.className = "text-xs text-cyan";
            }
            const res = await apiRequest("/api/usb/unlock-permissions", "POST", {});
            if (btn) btn.disabled = false;
            if (res && res.success) {
                if (statusEl) {
                    statusEl.textContent = res.message || "Permissions unlocked via USB.";
                    statusEl.className = "text-xs text-emerald";
                }
                showNotificationToast(res.message || "Phone permissions unlocked!", "success");
            } else {
                const errMsg = res?.error || res?.message || "USB permission unlock failed.";
                if (statusEl) {
                    statusEl.textContent = errMsg;
                    statusEl.className = "text-xs text-rose";
                }
                showNotificationToast(errMsg, "warning");
            }
        });

        initNetworkAndBridgeControls();
    }

    let selectedNetworkId = "";
    let activeJoinCodeExpiresAt = 0;
    let activeJoinCodeTimer = null;
    let activeJoinQrJson = "";
    let activeFedBridgeExpiresAt = 0;
    let activeFedBridgeTimer = null;

    function formatCountdownMmSs(secTotal) {
        const s = Math.max(0, Math.floor(secTotal));
        const mm = String(Math.floor(s / 60)).padStart(2, "0");
        const ss = String(s % 60).padStart(2, "0");
        return `${mm}:${ss}`;
    }

    function updateJoinCodeCountdown() {
        const el = document.getElementById("network-join-countdown");
        const box = document.getElementById("network-join-code-box");
        if (!el || !activeJoinCodeExpiresAt) return;
        const rem = Math.max(0, Math.ceil(activeJoinCodeExpiresAt - Date.now() / 1000));
        el.textContent = rem > 0 ? formatCountdownMmSs(rem) : "Expired";
        if (rem <= 0 && activeJoinCodeTimer) {
            clearInterval(activeJoinCodeTimer);
            activeJoinCodeTimer = null;
            if (box) box.classList.add("d-none");
        }
    }

    function updateFedBridgeCountdown() {
        const el = document.getElementById("fed-bridge-countdown");
        const box = document.getElementById("fed-bridge-code-box");
        const refBtn = document.getElementById("btn-fed-bridge-refresh");
        if (!el || !activeFedBridgeExpiresAt) return;
        const rem = Math.max(0, Math.ceil(activeFedBridgeExpiresAt - Date.now() / 1000));
        el.textContent = rem > 0 ? formatCountdownMmSs(rem) : "Expired";
        if (rem <= 0 && activeFedBridgeTimer) {
            clearInterval(activeFedBridgeTimer);
            activeFedBridgeTimer = null;
            if (box) box.classList.add("d-none");
            if (refBtn) refBtn.classList.add("d-none");
        }
    }

    function getSelectedActiveNetwork() {
        const nets = Array.isArray(window.__snowActiveNetworks) ? window.__snowActiveNetworks : [];
        if (nets.length === 0) return null;
        return nets.find(n => n.network_id === selectedNetworkId) || nets[0];
    }

    function renderMyNetworkAndBridges() {
        const nets = Array.isArray(window.__snowActiveNetworks) ? window.__snowActiveNetworks : [];
        const joinReqs = Array.isArray(window.__snowJoinRequests) ? window.__snowJoinRequests : [];
        const localDev = String(window.__snowLocalDeviceId || localHostDeviceId || "").trim();

        const standalonePanel = document.getElementById("my-network-standalone-panel");
        const activePanel = document.getElementById("my-network-active-panel");
        const idBadge = document.getElementById("my-network-id-badge");
        const roleBadge = document.getElementById("my-network-role-badge");
        const selEl = document.getElementById("my-network-select");
        const headLabelEl = document.getElementById("my-network-head-label");
        const membersListEl = document.getElementById("my-network-members-list");
        const headControlsEl = document.getElementById("my-network-head-controls");
        const reqBox = document.getElementById("network-join-requests-box");
        const reqList = document.getElementById("network-join-requests-list");

        const bridgeCreateSec = document.getElementById("fed-bridge-create-section");
        const bridgeNonHeadNote = document.getElementById("fed-bridge-nonhead-note");

        if (nets.length === 0) {
            standalonePanel?.classList.remove("d-none");
            activePanel?.classList.add("d-none");
            idBadge?.classList.add("d-none");
            if (roleBadge) {
                roleBadge.textContent = "Standalone";
                roleBadge.className = "chip chip-sm chip-neutral";
            }
            bridgeCreateSec?.classList.remove("d-none");
            bridgeNonHeadNote?.classList.add("d-none");
            return;
        }

        standalonePanel?.classList.add("d-none");
        activePanel?.classList.remove("d-none");
        const curNet = getSelectedActiveNetwork();
        if (!curNet) return;
        selectedNetworkId = String(curNet.network_id || "");

        if (selEl) {
            const existingVals = Array.from(selEl.options).map(o => o.value).join(",");
            const nextVals = nets.map(n => n.network_id).join(",");
            if (existingVals !== nextVals) {
                selEl.innerHTML = "";
                nets.forEach(n => {
                    const opt = document.createElement("option");
                    opt.value = String(n.network_id || "");
                    opt.textContent = `${n.network_name || n.network_id} (${n.network_id})`;
                    selEl.appendChild(opt);
                });
            }
            selEl.value = selectedNetworkId;
        }

        const headDevId = String(curNet.head_device_id || curNet.owner_device_id || "").trim();
        const isLocalHead = Boolean(localDev && headDevId && localDev === headDevId) || Boolean(curNet.is_head);
        if (idBadge) {
            idBadge.textContent = selectedNetworkId;
            idBadge.className = "chip chip-sm chip-cyan mono";
            idBadge.classList.remove("d-none");
        }
        if (roleBadge) {
            roleBadge.textContent = isLocalHead ? "Network Head" : "Member";
            roleBadge.className = `chip chip-sm ${isLocalHead ? "chip-emerald" : "chip-cyan"}`;
        }
        if (headLabelEl) {
            const hName = curNet.head_device_name || headDevId || "--";
            const hSnow = curNet.head_snow_id ? ` (${curNet.head_snow_id})` : "";
            headLabelEl.textContent = `Head: ${hName}${hSnow}`;
        }

        if (headControlsEl) {
            headControlsEl.classList.toggle("d-none", !isLocalHead);
        }
        if (bridgeCreateSec && bridgeNonHeadNote) {
            bridgeCreateSec.classList.toggle("d-none", !isLocalHead);
            bridgeNonHeadNote.classList.toggle("d-none", isLocalHead);
        }

        if (membersListEl) {
            membersListEl.innerHTML = "";
            const members = Array.isArray(curNet.members) ? curNet.members : [];
            members.forEach(m => {
                const mDev = String(m.device_id || "").trim();
                const mName = String(m.device_name || mDev || "Device");
                const mSnow = String(m.snow_id || "").trim();
                const isMemberHead = Boolean(m.is_head || (headDevId && mDev === headDevId));
                const row = document.createElement("div");
                row.className = "flex items-center justify-between gap-2 p-2 text-xs";
                row.style.background = "var(--snow-bg-elevated)";
                row.style.border = "1px solid var(--snow-border)";
                row.style.borderRadius = "var(--snow-radius-sm)";
                row.innerHTML = `
                    <div class="flex flex-col min-w-0 flex-1">
                        <div class="flex items-center gap-2">
                            <strong class="truncate text-primary">${escapeHtml(mName)}</strong>
                            ${isMemberHead ? '<span class="chip chip-sm chip-emerald">Network Head</span>' : ""}
                        </div>
                        <span class="mono text-muted truncate">${escapeHtml(mSnow || mDev)}</span>
                    </div>
                    <div class="flex items-center gap-1">
                        ${(isLocalHead && !isMemberHead) ? '<button class="btn btn-xs btn-tonal btn-transfer-head" type="button">Make Head</button><button class="btn btn-xs btn-danger btn-remove-member" type="button">Remove</button>' : ""}
                    </div>
                `;
                row.querySelector(".btn-transfer-head")?.addEventListener("click", async () => {
                    const tr = await apiRequest("/api/networks/transfer-head", "POST", {
                        network_id: selectedNetworkId,
                        new_head_device_id: mDev,
                    });
                    if (tr && tr.success) {
                        showNotificationToast(`Transferred Network Head to ${mName}.`, "success");
                        refreshAllData();
                    } else {
                        showNotificationToast(tr?.error || "Transfer Head failed", "error");
                    }
                });
                row.querySelector(".btn-remove-member")?.addEventListener("click", async () => {
                    const rr = await apiRequest("/api/networks/remove-member", "POST", {
                        network_id: selectedNetworkId,
                        target_device_id: mDev,
                    });
                    if (rr && rr.success) {
                        showNotificationToast(`Removed ${mName} from network.`, "info");
                        refreshAllData();
                    } else {
                        showNotificationToast(rr?.error || "Remove member failed", "error");
                    }
                });
                membersListEl.appendChild(row);
            });
        }

        const netReqs = joinReqs.filter(r => String(r.network_id || "") === selectedNetworkId);
        if (reqBox && reqList) {
            if (!isLocalHead || netReqs.length === 0) {
                reqBox.classList.add("d-none");
                reqList.innerHTML = "";
            } else {
                reqBox.classList.remove("d-none");
                reqList.innerHTML = "";
                netReqs.forEach(jr => {
                    const item = document.createElement("div");
                    item.className = "flex items-center justify-between gap-2 p-2 text-xs";
                    item.style.background = "var(--snow-bg-elevated)";
                    item.style.border = "1px solid var(--snow-border)";
                    item.style.borderRadius = "var(--snow-radius-sm)";
                    item.innerHTML = `
                        <div class="flex flex-col min-w-0 flex-1">
                            <strong class="truncate text-primary">${escapeHtml(jr.candidate_device_name || jr.candidate_device_id)}</strong>
                            <span class="mono text-muted truncate">${escapeHtml(jr.candidate_snow_id || jr.candidate_device_id)}</span>
                        </div>
                        <div class="flex gap-1">
                            <button class="btn btn-xs btn-primary btn-jr-approve" type="button">Approve</button>
                            <button class="btn btn-xs btn-danger btn-jr-deny" type="button">Deny</button>
                        </div>
                    `;
                    item.querySelector(".btn-jr-approve")?.addEventListener("click", async () => {
                        const r = await apiRequest("/api/networks/join-approve", "POST", { request_id: jr.request_id });
                        showNotificationToast(r?.success ? "Approved join request." : (r?.error || "Approve failed"), r?.success ? "success" : "error");
                        refreshAllData();
                    });
                    item.querySelector(".btn-jr-deny")?.addEventListener("click", async () => {
                        const r = await apiRequest("/api/networks/join-deny", "POST", { request_id: jr.request_id });
                        showNotificationToast(r?.success ? "Denied join request." : (r?.error || "Deny failed"), r?.success ? "info" : "error");
                        refreshAllData();
                    });
                    reqList.appendChild(item);
                });
            }
        }
    }

    function initNetworkAndBridgeControls() {
        document.getElementById("my-network-select")?.addEventListener("change", (e) => {
            selectedNetworkId = String(e.target.value || "").trim().toUpperCase();
            renderMyNetworkAndBridges();
        });

        document.getElementById("btn-my-network-create")?.addEventListener("click", async () => {
            const nameInp = document.getElementById("my-network-create-name");
            const networkName = (nameInp?.value || "").trim() || "My SNOW Network";
            const res = await apiRequest("/api/networks/create", "POST", { network_name: networkName });
            if (res && res.success) {
                if (nameInp) nameInp.value = "";
                if (res.network?.network_id) selectedNetworkId = res.network.network_id;
                showNotificationToast(`Created network ${selectedNetworkId} as Head.`, "success");
                refreshAllData();
            } else {
                showNotificationToast(res?.error || "Failed creating network", "error");
            }
        });

        document.getElementById("btn-my-network-leave")?.addEventListener("click", async () => {
            if (!selectedNetworkId) return;
            const res = await apiRequest("/api/networks/leave", "POST", { network_id: selectedNetworkId });
            if (res && res.success) {
                showNotificationToast("Left network cleanly.", "info");
                selectedNetworkId = "";
                refreshAllData();
            } else {
                showNotificationToast(res?.error || "Failed leaving network", "error");
            }
        });

        document.getElementById("btn-network-join-code")?.addEventListener("click", async () => {
            if (!selectedNetworkId) return;
            const res = await apiRequest("/api/networks/join-code", "POST", { network_id: selectedNetworkId });
            if (res && res.success) {
                const box = document.getElementById("network-join-code-box");
                const pinEl = document.getElementById("network-join-pin-value");
                const prevEl = document.getElementById("network-join-qr-preview");
                if (pinEl) pinEl.textContent = res.pin || "--";
                activeJoinQrJson = res.qr_payload ? JSON.stringify(res.qr_payload) : "";
                if (prevEl) prevEl.textContent = activeJoinQrJson || "QR ready";
                box?.classList.remove("d-none");
                activeJoinCodeExpiresAt = (Date.now() / 1000) + Number(res.expires_in || 120);
                if (activeJoinCodeTimer) clearInterval(activeJoinCodeTimer);
                updateJoinCodeCountdown();
                activeJoinCodeTimer = setInterval(updateJoinCodeCountdown, 1000);
                showNotificationToast("Generated 120s Join PIN & QR.", "success");
            } else {
                showNotificationToast(res?.error || "Failed generating join code", "error");
            }
        });

        document.getElementById("btn-copy-network-join-qr")?.addEventListener("click", () => {
            if (!activeJoinQrJson) return;
            navigator.clipboard?.writeText(activeJoinQrJson).catch(() => {});
            showNotificationToast("Copied Join Network QR JSON.", "success");
        });

        document.getElementById("btn-join-network-submit")?.addEventListener("click", async () => {
            const netInp = document.getElementById("join-net-id-input");
            const pinInp = document.getElementById("join-net-pin-input");
            const qrInp = document.getElementById("join-net-qr-input");
            const stEl = document.getElementById("join-network-status");
            const payload = {
                network_id: (netInp?.value || "").trim().toUpperCase(),
                pin: (pinInp?.value || "").trim(),
                qr_json: (qrInp?.value || "").trim() || null,
            };
            const res = await apiRequest("/api/networks/join", "POST", payload);
            if (stEl) {
                stEl.classList.remove("d-none");
                if (res && res.success) {
                    stEl.className = "text-xs text-emerald";
                    stEl.textContent = res.status === "PENDING_HEAD_APPROVAL"
                        ? "Join request sent — waiting for Network Head approval."
                        : `Joined network ${res.network_id || payload.network_id}.`;
                } else {
                    stEl.className = "text-xs text-rose";
                    stEl.textContent = res?.error || "Failed joining network.";
                }
            }
            if (res && res.success) {
                if (netInp) netInp.value = "";
                if (pinInp) pinInp.value = "";
                if (qrInp) qrInp.value = "";
                showNotificationToast(res.status === "PENDING_HEAD_APPROVAL" ? "Waiting on Head approval." : "Joined network.", "success");
                refreshAllData();
            } else {
                showNotificationToast(res?.error || "Failed joining network", "error");
            }
        });

        async function mintOrRefreshBridgeCode(refresh) {
            const tierSel = document.getElementById("fed-bridge-tier-select");
            const tier = tierSel?.value || "files_and_clipboard";
            const endpoint = refresh ? "/api/federation/bridge/refresh" : "/api/federation/bridge/create";
            const res = await apiRequest(endpoint, "POST", {
                network_id: selectedNetworkId,
                permission_tier: tier,
                ttl_seconds: 600,
                max_uses: 10,
            });
            if (res && res.success) {
                const box = document.getElementById("fed-bridge-code-box");
                const codeEl = document.getElementById("fed-bridge-code-display");
                const usesEl = document.getElementById("fed-bridge-uses-display");
                const refBtn = document.getElementById("btn-fed-bridge-refresh");
                if (codeEl) codeEl.textContent = res.code || "--";
                if (usesEl) usesEl.textContent = `${res.uses_count ?? 0} / ${res.max_uses ?? 10} uses`;
                box?.classList.remove("d-none");
                refBtn?.classList.remove("d-none");
                activeFedBridgeExpiresAt = (Date.now() / 1000) + Number(res.ttl_seconds || 600);
                if (activeFedBridgeTimer) clearInterval(activeFedBridgeTimer);
                updateFedBridgeCountdown();
                activeFedBridgeTimer = setInterval(updateFedBridgeCountdown, 1000);
                showNotificationToast(refresh ? "Refreshed 10-min Federation Bridge code." : "Generated 10-min Federation Bridge code.", "success");
            } else {
                showNotificationToast(res?.error || "Bridge code error", "error");
            }
        }

        document.getElementById("btn-fed-bridge-create")?.addEventListener("click", () => mintOrRefreshBridgeCode(false));
        document.getElementById("btn-fed-bridge-refresh")?.addEventListener("click", () => mintOrRefreshBridgeCode(true));

        document.getElementById("btn-fed-bridge-connect")?.addEventListener("click", async () => {
            const netInp = document.getElementById("fed-connect-net-id");
            const codeInp = document.getElementById("fed-connect-code");
            const targetNet = (netInp?.value || "").trim().toUpperCase();
            const code = (codeInp?.value || "").trim();
            const res = await apiRequest("/api/federation/bridge/connect", "POST", {
                target_network_id: targetNet,
                code: code,
            });
            if (res && res.success) {
                if (netInp) netInp.value = "";
                if (codeInp) codeInp.value = "";
                showNotificationToast(`Bridged to ${res.network_name || targetNet}.`, "success");
                refreshAllData();
            } else {
                showNotificationToast(res?.error || "Failed connecting federation bridge", "error");
            }
        });

        document.getElementById("btn-fed-kill-switch")?.addEventListener("click", async () => {
            const res = await apiRequest("/api/federation/kill-switch", "POST", { reason: "Kill Switch clicked in Web Dashboard" });
            if (res && res.success) {
                document.getElementById("fed-bridge-code-box")?.classList.add("d-none");
                document.getElementById("btn-fed-bridge-refresh")?.classList.add("d-none");
                if (activeFedBridgeTimer) {
                    clearInterval(activeFedBridgeTimer);
                    activeFedBridgeTimer = null;
                }
                showNotificationToast("All federation bridges terminated.", "warning");
                refreshAllData();
            } else {
                showNotificationToast(res?.error || "Kill switch failed", "error");
            }
        });
    }

    function openMergeDecisionModal(conflictData) {
        const modal = document.getElementById("network-merge-decision-modal");
        const summaryEl = document.getElementById("network-merge-modal-summary");
        if (!modal || !conflictData?.merge_tx_id) return;
        const txId = String(conflictData.merge_tx_id);
        const srcNet = String(conflictData.source_network_id || "Your Network");
        const dstNet = String(conflictData.target_network_id || "Peer Network");
        if (summaryEl) {
            summaryEl.textContent = `Separate SNOW networks detected (${srcNet} vs ${dstNet}). Merge requires mutual owner confirmation. Keeping separate isolates external peer trust cleanly.`;
        }
        const closeModal = () => modal.classList.add("d-none");
        const btnKeep = document.getElementById("btn-modal-keep-separate");
        const btnMerge = document.getElementById("btn-modal-merge-networks");
        if (btnKeep) {
            btnKeep.onclick = async () => {
                const res = await apiRequest("/api/network/merge/keep-separate", "POST", { tx_id: txId });
                closeModal();
                if (res && res.success) {
                    showNotificationToast("Kept networks separate (isolated external peer relationship).", "info");
                    refreshAllData();
                } else {
                    showNotificationToast(res?.error || "Failed keeping networks separate", "error");
                }
            };
        }
        if (btnMerge) {
            btnMerge.onclick = async () => {
                const res = await apiRequest("/api/network/merge/approve", "POST", { tx_id: txId });
                closeModal();
                if (res && res.success) {
                    showNotificationToast(
                        res.committed ? "Networks merged cleanly." : "Merge approved; waiting on peer owner confirmation.",
                        "success"
                    );
                    refreshAllData();
                } else {
                    showNotificationToast(res?.error || "Failed approving merge", "error");
                }
            };
        }
        modal.classList.remove("d-none");
    }

    const TWO_STEP_PAIRING_CFG = {
        pairing: {
            isModal: false,
            step1Box: "pairing-step1-container",
            inputId: "pairing-input",
            connectBtnId: "btn-pairing-connect",
            step1ErrId: "pairing-step1-error",
            step2Box: "pairing-step2-container",
            step2LabelId: "pairing-step2-label",
            pinInputId: "pairing-step2-pin",
            verifyBtnId: "btn-pairing-verify-pin",
            changeIdBtnId: "btn-pairing-change-id",
            step2ErrId: "pairing-step2-error",
        },
        modal: {
            isModal: true,
            step1Box: "modal-step1-container",
            inputId: "modal-connect-input",
            connectBtnId: "btn-modal-connect-submit",
            step1ErrId: "modal-step1-error",
            step2Box: "modal-step2-container",
            step2LabelId: "modal-step2-label",
            pinInputId: "modal-step2-pin",
            verifyBtnId: "btn-modal-verify-pin",
            changeIdBtnId: "btn-modal-change-id",
            step2ErrId: "modal-step2-error",
        },
    };

    function setTwoStepError(errId, msg) {
        const el = document.getElementById(errId);
        if (!el) return;
        if (msg) {
            el.textContent = msg;
            el.classList.remove("d-none");
        } else {
            el.textContent = "";
            el.classList.add("d-none");
        }
    }

    function resetTwoStepPairing(ctxKey, clearIdInput = false) {
        const cfg = TWO_STEP_PAIRING_CFG[ctxKey];
        if (!cfg) return;
        const inp = document.getElementById(cfg.inputId);
        const pinInp = document.getElementById(cfg.pinInputId);
        const step1Box = document.getElementById(cfg.step1Box);
        const step2Box = document.getElementById(cfg.step2Box);
        if (clearIdInput && inp) inp.value = "";
        if (pinInp) pinInp.value = "";
        setTwoStepError(cfg.step1ErrId, "");
        setTwoStepError(cfg.step2ErrId, "");
        step2Box?.classList.add("d-none");
        step1Box?.classList.remove("d-none");
        twoStepPairingState[ctxKey] = {
            snowId: clearIdInput ? "" : (inp?.value?.trim().toUpperCase() || ""),
            step: 1,
        };
    }

    function enterTwoStepPin(ctxKey, snowId) {
        const cfg = TWO_STEP_PAIRING_CFG[ctxKey];
        if (!cfg) return;
        const cleanId = String(snowId || "").trim().toUpperCase();
        const inp = document.getElementById(cfg.inputId);
        const pinInp = document.getElementById(cfg.pinInputId);
        const step1Box = document.getElementById(cfg.step1Box);
        const step2Box = document.getElementById(cfg.step2Box);
        const labelEl = document.getElementById(cfg.step2LabelId);
        if (inp) inp.value = cleanId;
        twoStepPairingState[ctxKey] = { snowId: cleanId, step: 2 };
        setTwoStepError(cfg.step1ErrId, "");
        setTwoStepError(cfg.step2ErrId, "");
        if (labelEl) labelEl.textContent = `Enter the 6-digit PIN shown on ${cleanId}`;
        if (pinInp) pinInp.value = "";
        step1Box?.classList.add("d-none");
        step2Box?.classList.remove("d-none");
        pinInp?.focus();
    }

    async function handleTwoStepResolve(ctxKey) {
        const cfg = TWO_STEP_PAIRING_CFG[ctxKey];
        if (!cfg) return;
        const inp = document.getElementById(cfg.inputId);
        const rawId = (inp?.value || "").trim().toUpperCase();
        if (inp) inp.value = rawId;
        setTwoStepError(cfg.step1ErrId, "");
        if (!rawId) {
            setTwoStepError(cfg.step1ErrId, "Enter a peer SNOW ID (e.g. SNW-A1B2-C3D4).");
            inp?.focus();
            return;
        }

        const res = await apiRequest(
            "/api/devices/connect-peer",
            "POST",
            { snow_id: rawId, step: "resolve" },
            { timeoutMs: 12000 }
        );

        const resolvedMembers = Array.isArray(res?.members) ? res.members : (Array.isArray(res?.data?.members) ? res.data.members : []);
        const resolvedMemberId = resolvedMembers.length > 0
            ? String(resolvedMembers[0].snow_id || resolvedMembers[0].device_id || "").trim().toUpperCase()
            : "";
        const targetSnowId = String(res?.snow_id || res?.data?.snow_id || resolvedMemberId || rawId).trim().toUpperCase();
        const requiresPin = Boolean(
            res && (
                res.requires_pin === true ||
                res.data?.requires_pin === true ||
                String(res.status || "").toUpperCase() === "PIN_REQUIRED" ||
                String(res.status || "").toUpperCase() === "CONNECTED_UNAUTHENTICATED"
            )
        );
        if (requiresPin) {
            if (res?.is_network && resolvedMembers.length > 0) {
                const names = resolvedMembers.map(m => m.device_name || m.snow_id || m.device_id).filter(Boolean).slice(0, 3);
                if (names.length > 0) {
                    showNotificationToast(`Network ${rawId}: ${names.join(", ")} available.`, "info");
                }
            }
            enterTwoStepPin(ctxKey, targetSnowId);
            return;
        }

        if (res && res.success) {
            const conflictData = res.data?.network_conflict ? res.data : (res.network_conflict ? res : null);
            resetTwoStepPairing(ctxKey, true);
            if (cfg.isModal) {
                document.getElementById("connect-modal")?.classList.add("d-none");
            }
            showNotificationToast(`Connected to ${targetSnowId}!`, "success");
            if (conflictData && conflictData.merge_tx_id) {
                openMergeDecisionModal(conflictData);
            }
            await refreshAllData();
            return;
        }

        const errMsg = res?.error || `Could not resolve or connect to ${rawId}.`;
        setTwoStepError(cfg.step1ErrId, errMsg);
        showNotificationToast(errMsg, "error");
    }

    async function handleTwoStepVerifyPin(ctxKey) {
        const cfg = TWO_STEP_PAIRING_CFG[ctxKey];
        if (!cfg) return;
        const inp = document.getElementById(cfg.inputId);
        const pinInp = document.getElementById(cfg.pinInputId);
        const snowId = (twoStepPairingState[ctxKey]?.snowId || inp?.value || "").trim().toUpperCase();
        const pin = (pinInp?.value || "").trim();
        setTwoStepError(cfg.step2ErrId, "");

        if (!snowId) {
            resetTwoStepPairing(ctxKey, false);
            return;
        }
        if (!/^\d{6}$/.test(pin)) {
            setTwoStepError(cfg.step2ErrId, "Enter the 6-digit numeric PIN shown on the peer device.");
            pinInp?.focus();
            return;
        }

        const res = await apiRequest(
            "/api/devices/connect-peer",
            "POST",
            { snow_id: snowId, pin },
            { timeoutMs: 12000 }
        );

        if (res && res.success) {
            const conflictData = res.data?.network_conflict ? res.data : (res.network_conflict ? res : null);
            const finalId = String(res.snow_id || res.data?.snow_id || snowId).trim().toUpperCase();
            resetTwoStepPairing(ctxKey, true);
            if (cfg.isModal) {
                document.getElementById("connect-modal")?.classList.add("d-none");
            }
            showNotificationToast(`Paired and connected to ${finalId}!`, "success");
            if (conflictData && conflictData.merge_tx_id) {
                openMergeDecisionModal(conflictData);
            }
            await refreshAllData();
            return;
        }

        // Keep Step 2 open with entered SNOW ID intact on wrong PIN / failure
        if (inp) inp.value = snowId;
        twoStepPairingState[ctxKey] = { snowId, step: 2 };
        const attemptsRem = res?.attempts_remaining
            ?? res?.remaining_attempts
            ?? res?.data?.attempts_remaining
            ?? res?.data?.remaining_attempts;
        let errMsg = res?.error || "Incorrect PIN. Please re-enter.";
        if (typeof attemptsRem === "number" && !Number.isNaN(attemptsRem)) {
            errMsg = `Incorrect PIN — ${attemptsRem} attempt${attemptsRem === 1 ? "" : "s"} remaining. Please re-enter.`;
        }
        setTwoStepError(cfg.step2ErrId, errMsg);
        showNotificationToast(errMsg, "error");
        pinInp?.focus();
    }

    function wireTwoStepPairingContext(ctxKey) {
        const cfg = TWO_STEP_PAIRING_CFG[ctxKey];
        if (!cfg) return;
        const connectBtn = document.getElementById(cfg.connectBtnId);
        const inp = document.getElementById(cfg.inputId);
        const verifyBtn = document.getElementById(cfg.verifyBtnId);
        const pinInp = document.getElementById(cfg.pinInputId);
        const changeBtn = document.getElementById(cfg.changeIdBtnId);

        if (connectBtn) {
            connectBtn.addEventListener("click", async () => {
                await withButtonLoading(connectBtn, "Connecting...", () => handleTwoStepResolve(ctxKey));
            });
        }
        if (inp) {
            inp.addEventListener("keydown", (e) => {
                if (e.key === "Enter") {
                    e.preventDefault();
                    connectBtn?.click();
                }
            });
        }
        if (verifyBtn) {
            verifyBtn.addEventListener("click", async () => {
                await withButtonLoading(verifyBtn, "Verifying...", () => handleTwoStepVerifyPin(ctxKey));
            });
        }
        if (pinInp) {
            pinInp.addEventListener("keydown", (e) => {
                if (e.key === "Enter") {
                    e.preventDefault();
                    verifyBtn?.click();
                }
            });
        }
        if (changeBtn) {
            changeBtn.addEventListener("click", () => {
                resetTwoStepPairing(ctxKey, false);
                document.getElementById(cfg.inputId)?.focus();
            });
        }
    }

    function setDeviceFilter(filter) {
        currentDeviceFilter = filter;
        const btnAll = document.getElementById("btn-filter-all");
        const btnPcs = document.getElementById("btn-filter-pcs");
        const btnPhones = document.getElementById("btn-filter-phones");
        if (btnAll) btnAll.className = `btn btn-sm ${filter === "all" ? "btn-primary" : "btn-tonal"}`;
        if (btnPcs) btnPcs.className = `btn btn-sm ${filter === "pcs" ? "btn-primary" : "btn-tonal"}`;
        if (btnPhones) btnPhones.className = `btn btn-sm ${filter === "phones" ? "btn-primary" : "btn-tonal"}`;
        renderDevicesView();
    }

    function renderDevicesView() {
        const container = document.getElementById("devices-list-container");
        if (!container) return;
        container.innerHTML = "";

        const remoteDevs = registeredDevices.filter(d => !isLocalNode(d));
        const remotePcs = remoteDevs.filter(d => !isAndroidDevice(d));
        const remotePhones = remoteDevs.filter(d => isAndroidDevice(d));

        const cAll = document.getElementById("filter-count-all");
        const cPcs = document.getElementById("filter-count-pcs");
        const cPhones = document.getElementById("filter-count-phones");
        if (cAll) cAll.textContent = String(1 + remoteDevs.length);
        if (cPcs) cPcs.textContent = String(1 + remotePcs.length);
        if (cPhones) cPhones.textContent = String(remotePhones.length);

        let filtered = remoteDevs;
        if (currentDeviceFilter === "pcs") filtered = remotePcs;
        else if (currentDeviceFilter === "phones") filtered = remotePhones;

        // Render Local Host Card
        if (currentDeviceFilter === "all" || currentDeviceFilter === "pcs") {
            const isHostActive = !activeDeviceId || activeDeviceId === "local";
            const hostCard = document.createElement("div");
            hostCard.className = "device-card";
            hostCard.innerHTML = `
                <div class="flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="island-icon-box">
                            <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="12" rx="2" width="20" x="2" y="4"></rect><line x1="2" x2="22" y1="20" y2="20"></line></svg>
                        </div>
                        <div class="flex flex-col">
                            <span class="text-sm font-bold text-primary">${escapeHtml(localHostIdentity)} (Host)</span>
                            <span class="text-xs text-muted">This PC • ${escapeHtml(canonicalSnowId)}</span>
                        </div>
                    </div>
                    <span class="chip chip-emerald">${isHostActive ? "Active Host" : "Host"}</span>
                </div>
            `;
            container.appendChild(hostCard);
        }

        if (filtered.length === 0 && currentDeviceFilter === "phones") {
            const emptyCard = document.createElement("div");
            emptyCard.className = "device-card empty-state";
            emptyCard.innerHTML = `<span class="text-sm text-muted">No paired phones found. Scan QR to pair your Android device.</span>`;
            container.appendChild(emptyCard);
        }

        filtered.forEach(dev => {
            const isConn = Boolean(dev.is_connected);
            const isSelected = dev.device_id === activeDeviceId;
            const transport = isConn ? resolveTransportLabel(dev) : "Offline";
            const tState = dev.transport_state || null;
            const rawMode = String(dev.ui_mode || dev.effective_mode || tState?.mode || dev.connection_mode || "auto").trim().toLowerCase();
            const effMode = rawMode === "local_only"
                ? "auto"
                : ((rawMode === "remote_relay" || rawMode === "remote_only" || rawMode === "remote")
                    ? "remote"
                    : ((rawMode === "wifi_lan" || rawMode === "wifi") ? "wifi" : rawMode));
            const activeBadge = isConn ? (tState?.active_badge || dev.transport_badge || getTransferRouteBadgeInfo(dev).text) : "Disconnected";
            const permProf = dev.permission_profile || "full_control";
            const isExternalNet = String(dev.relationship || "member").toLowerCase() === "external_network";
            const batVal = dev.telemetry?.battery_level ?? dev.battery?.level ?? dev.battery_level;
            const iconSvg = isAndroidDevice(dev)
                ? `<svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="20" rx="2" ry="2" width="14" x="5" y="2"></rect><line x1="12" x2="12.01" y1="18" y2="18"></line></svg>`
                : `<svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="12" rx="2" width="20" x="2" y="4"></rect><line x1="2" x2="22" y1="20" y2="20"></line></svg>`;

            const relayConfigured = Boolean(window.__snowRelayConfigured);
            const routeOptions = [
                { key: "auto", label: "Auto", verified: true, active: effMode === "auto", reason: null },
                ...[
                    { ui: "usb", raw: "usb", label: "USB" },
                    { ui: "wifi", raw: "wifi_lan", label: "Wi-Fi" },
                    { ui: "hotspot", raw: "hotspot", label: "Hotspot" },
                    { ui: "remote", raw: "remote_relay", label: "Remote" },
                ].map(spec => {
                    const entry = (tState?.routes || []).find(r => r.transport === spec.raw || r.transport === spec.ui);
                    const fallbackVerified = (spec.ui === "usb" && transport === "USB")
                        || (spec.ui === "hotspot" && transport === "Hotspot")
                        || (spec.ui === "wifi" && transport === "Wi-Fi")
                        || (spec.ui === "remote" && (transport === "Remote" || relayConfigured));
                    const verifiedFlag = spec.ui === "remote"
                        ? Boolean(relayConfigured || (entry && entry.verified) || fallbackVerified)
                        : (entry ? Boolean(entry.verified) : fallbackVerified);
                    return {
                        key: spec.ui,
                        label: spec.label,
                        verified: verifiedFlag,
                        active: effMode === spec.ui || (effMode === "auto" && entry?.active),
                        reason: entry?.last_failure_reason || null,
                    };
                }),
            ];

            const routePillsHtml = routeOptions.map(opt => {
                const isPinnedMode = effMode === opt.key;
                const disabledAttr = (!opt.verified && opt.key !== "auto") ? `disabled title="${escapeHtml(opt.reason || `${opt.label} not verified`)}"` : "";
                const cls = isPinnedMode ? "btn-primary" : (opt.active ? "btn-tonal" : "btn-ghost");
                return `<button type="button" class="btn btn-xs ${cls} dev-route-pill" data-route="${opt.key}" ${disabledAttr}>${opt.label}</button>`;
            }).join("");

            const card = document.createElement("div");
            card.className = "device-card";
            card.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-3 min-w-0">
                        <div class="island-icon-box">${iconSvg}</div>
                        <div class="flex flex-col min-w-0">
                            <span class="text-sm font-bold text-primary truncate">${escapeHtml(dev.device_name || "Device")}</span>
                            <span class="text-xs text-muted">${isConn ? `Connected • ${escapeHtml(activeBadge)}` : "Disconnected"}${batVal != null ? ` • ${batVal}%` : ""} • ${escapeHtml(dev.snow_id || "Pending ID")}${isExternalNet ? " • External Network" : ""}</span>
                        </div>
                    </div>
                    <div class="flex items-center gap-1">
                        ${tState?.switching ? `<span class="chip chip-sm chip-amber">Switching…</span>` : ""}
                        ${isExternalNet ? `<span class="chip chip-sm chip-amber">External</span>` : ""}
                        <span class="chip ${isConn ? (transport === "Remote" ? "chip-amber" : "chip-cyan") : "chip-amber"}">${escapeHtml(transport)}</span>
                    </div>
                </div>

                <div class="flex items-center gap-1 flex-wrap mt-2">
                    ${routePillsHtml}
                </div>

                <div class="flex items-center justify-between gap-2 flex-wrap mt-2">
                    <div class="flex items-center gap-2">
                        <select class="form-input text-xs dev-profile-select" style="width: auto; padding: 5px 8px;" title="Permission Profile">
                            <option value="full_control" ${permProf === "full_control" ? "selected" : ""}>Full Control</option>
                            <option value="files_and_clipboard" ${permProf === "files_and_clipboard" ? "selected" : ""}>Files &amp; Clipboard</option>
                            <option value="files_only" ${permProf === "files_only" ? "selected" : ""}>Files Only</option>
                            <option value="clipboard_only" ${permProf === "clipboard_only" ? "selected" : ""}>Clipboard Only</option>
                            <option value="not_allowed" ${permProf === "not_allowed" ? "selected" : ""}>Not Allowed</option>
                        </select>
                        <select class="form-input text-xs dev-connmode-select" style="width: auto; padding: 5px 8px;" title="Transport Mode">
                            <option value="auto" ${effMode === "auto" ? "selected" : ""}>Auto</option>
                            <option value="usb" ${effMode === "usb" ? "selected" : ""} ${routeOptions.find(o => o.key === "usb")?.verified ? "" : "disabled"}>USB</option>
                            <option value="wifi" ${effMode === "wifi" ? "selected" : ""} ${routeOptions.find(o => o.key === "wifi")?.verified ? "" : "disabled"}>Wi-Fi</option>
                            <option value="hotspot" ${effMode === "hotspot" ? "selected" : ""} ${routeOptions.find(o => o.key === "hotspot")?.verified ? "" : "disabled"}>Hotspot</option>
                            <option value="remote" ${effMode === "remote" ? "selected" : ""} ${routeOptions.find(o => o.key === "remote")?.verified ? "" : "disabled"}>Remote</option>
                        </select>
                    </div>
                    <div class="flex items-center gap-2">
                        <button class="btn btn-xs ${isSelected ? "btn-primary" : "btn-tonal"} btn-dev-select">${isSelected ? "Active" : "Switch"}</button>
                        ${isConn
                            ? `<button class="btn btn-xs btn-tonal btn-dev-disconnect">Disconnect</button>`
                            : `<button class="btn btn-xs btn-primary btn-dev-reconnect">Reconnect</button>`}
                        <button class="btn btn-xs btn-danger btn-dev-revoke">Revoke</button>
                    </div>
                </div>
            `;

            const applyTransportSwitch = async (targetMode) => {
                card.querySelectorAll(".dev-route-pill").forEach(b => { b.disabled = true; });
                const selectEl = card.querySelector(".dev-connmode-select");
                if (selectEl) selectEl.disabled = true;
                const res = await apiRequest("/api/devices/transport", "POST", { device_id: dev.device_id, mode: targetMode });
                if (res && res.success) {
                    showNotificationToast(`Switched transport for ${dev.device_name || "device"} to ${res.data?.active_transport || targetMode}.`, "success");
                } else {
                    showNotificationToast(res?.error || `Cannot switch to ${targetMode}: route not verified.`, "error");
                }
                refreshAllData();
            };

            card.querySelectorAll(".dev-route-pill").forEach(btn => {
                btn.onclick = () => applyTransportSwitch(btn.dataset.route);
            });

            card.querySelector(".dev-profile-select").onchange = async (e) => {
                const res = await apiRequest("/api/devices/permission-profile", "POST", { device_id: dev.device_id, profile: e.target.value });
                if (res && res.success) showNotificationToast(`Updated profile for ${dev.device_name || "device"}.`, "success");
                else showNotificationToast(res?.error || "Failed updating permission profile", "error");
            };

            card.querySelector(".dev-connmode-select").onchange = async (e) => {
                await applyTransportSwitch(e.target.value);
            };

            card.querySelector(".btn-dev-select").onclick = () => {
                selectActiveDevice(dev.device_id, true);
                showNotificationToast(`Switched active target to ${dev.device_name || "device"}.`, "info");
            };

            const disconnectBtn = card.querySelector(".btn-dev-disconnect");
            if (disconnectBtn) {
                disconnectBtn.onclick = async () => {
                    disconnectBtn.disabled = true;
                    const res = await apiRequest("/api/devices/disconnect", "POST", { device_id: dev.device_id });
                    if (res && res.success) {
                        showNotificationToast(`Disconnected ${dev.device_name || "device"}. Pairing preserved.`, "info");
                        refreshAllData();
                    } else {
                        disconnectBtn.disabled = false;
                        showNotificationToast(res?.error || "Could not disconnect device", "error");
                    }
                };
            }

            const reconnectBtn = card.querySelector(".btn-dev-reconnect");
            if (reconnectBtn) {
                reconnectBtn.onclick = async () => {
                    reconnectBtn.disabled = true;
                    const res = await apiRequest("/api/devices/reconnect", "POST", { device_id: dev.device_id });
                    if (res && res.success) {
                        showNotificationToast(
                            res.is_connected
                                ? `Reconnected ${dev.device_name || "device"}!`
                                : `Reconnect authorized for ${dev.device_name || "device"}.`,
                            res.is_connected ? "success" : "info"
                        );
                        refreshAllData();
                    } else {
                        reconnectBtn.disabled = false;
                        showNotificationToast(res?.error || "Reconnect failed", "error");
                    }
                };
            }

            card.querySelector(".btn-dev-revoke").onclick = async () => {
                const res = await apiRequest("/api/devices/revoke", "POST", { device_id: dev.device_id });
                if (res && res.success) {
                    showNotificationToast(`Revoked ${dev.device_name || "device"}.`, "warning");
                    if (activeDeviceId === dev.device_id) activeDeviceId = "local";
                    refreshAllData();
                } else {
                    showNotificationToast(res?.error || "Could not revoke device", "error");
                }
            };

            container.appendChild(card);
        });

        const netIdEl = document.getElementById("devices-net-id");
        const netIpsEl = document.getElementById("devices-net-ips");
        const netStatusEl = document.getElementById("devices-net-status");
        if (netIdEl) netIdEl.textContent = canonicalSnowId;
        if (netIpsEl) {
            const ips = Array.isArray(lastStatusSnapshot?.lan_ips) ? lastStatusSnapshot.lan_ips : [];
            netIpsEl.textContent = ips.length > 0 ? ips.join(", ") : "127.0.0.1 (Loopback)";
        }
        if (netStatusEl) {
            const usbOk = Boolean(lastStatusSnapshot?.usb_connected);
            netStatusEl.textContent = `${isCoreOnline ? "Core Online" : "Core Offline"} • ${usbOk ? "USB Connected" : "USB Idle"}`;
        }

        refreshPairingState();
    }

    function renderIdlePairingState(label = "No active PIN", countdownText = "--", preserveQr = true) {
        lastPairingSnapshotHasActivePin = false;
        if (qrCountdownTimer) {
            clearInterval(qrCountdownTimer);
            qrCountdownTimer = null;
        }
        const qrBox = document.getElementById("pairing-qr-box");
        const modalQrBox = document.getElementById("modal-qr-container");
        const pinEl = document.getElementById("pairing-pin-display");
        const modalPinEl = document.getElementById("modal-pairing-pin");
        const countdownEl = document.getElementById("pairing-countdown-display");
        const modalCountdownEl = document.getElementById("modal-countdown-display");
        const cancelBtn = document.getElementById("btn-pairing-cancel-pin");
        const modalCancelBtn = document.getElementById("btn-modal-cancel-pin");
        const progWrap = document.getElementById("pairing-countdown-progress-wrap");
        const progFill = document.getElementById("pairing-countdown-progress");
        const modalProgWrap = document.getElementById("modal-pin-progress-wrap");
        const modalProgFill = document.getElementById("modal-pin-progress");

        if (!preserveQr) {
            const idleMsg = `<span class="text-xs text-muted text-center">Preparing live QR...</span>`;
            if (qrBox) {
                qrBox.classList.remove("qr-active");
                qrBox.innerHTML = idleMsg;
            }
            if (modalQrBox) {
                modalQrBox.classList.remove("qr-active");
                modalQrBox.innerHTML = idleMsg;
            }
        }
        if (pinEl) pinEl.textContent = label;
        if (modalPinEl) modalPinEl.textContent = label;
        if (countdownEl) countdownEl.textContent = countdownText;
        if (modalCountdownEl) modalCountdownEl.textContent = countdownText;
        cancelBtn?.classList.add("d-none");
        modalCancelBtn?.classList.add("d-none");
        progWrap?.classList.add("d-none");
        modalProgWrap?.classList.add("d-none");
        if (progFill) progFill.style.width = "0%";
        if (modalProgFill) modalProgFill.style.width = "0%";
    }

    function applyPairingState(res, isActiveGeneration = false) {
        const qrBox = document.getElementById("pairing-qr-box");
        const modalQrBox = document.getElementById("modal-qr-container");
        const snowIdEl = document.getElementById("pairing-snow-id");
        const modalSnowEl = document.getElementById("modal-snow-id");
        const netIdEl = document.getElementById("pairing-network-id");
        const modalNetEl = document.getElementById("modal-network-id");
        const pinEl = document.getElementById("pairing-pin-display");
        const modalPinEl = document.getElementById("modal-pairing-pin");
        const countdownEl = document.getElementById("pairing-countdown-display");
        const modalCountdownEl = document.getElementById("modal-countdown-display");
        const cancelBtn = document.getElementById("btn-pairing-cancel-pin");
        const modalCancelBtn = document.getElementById("btn-modal-cancel-pin");
        const progWrap = document.getElementById("pairing-countdown-progress-wrap");
        const progFill = document.getElementById("pairing-countdown-progress");
        const modalProgWrap = document.getElementById("modal-pin-progress-wrap");
        const modalProgFill = document.getElementById("modal-pin-progress");

        const dataObj = res?.data || res || {};
        const effectiveSnowId = dataObj?.snow_id || canonicalSnowId;
        const effectiveNetId = dataObj?.network_id || activeMeshNetworkId || "Standalone";
        if (snowIdEl) snowIdEl.textContent = effectiveSnowId;
        if (modalSnowEl) modalSnowEl.textContent = effectiveSnowId;
        if (netIdEl) netIdEl.textContent = effectiveNetId;
        if (modalNetEl) modalNetEl.textContent = effectiveNetId;

        const fpVal = res?.data?.fp || res?.fp || res?.data?.cert_fingerprint || res?.cert_fingerprint || "";
        const svgMarkup = res?.svg || res?.qr_svg || res?.data?.svg;
        if (res && res.success === false && !svgMarkup) {
            if (qrBox) {
                qrBox.classList.remove("qr-active");
                qrBox.innerHTML = `<span class="text-xs text-muted text-center">Core Offline</span>`;
            }
            if (modalQrBox) {
                modalQrBox.classList.remove("qr-active");
                modalQrBox.innerHTML = `<span class="text-xs text-muted text-center">Core Offline</span>`;
            }
            renderIdlePairingState("Unavailable", "--", true);
            return;
        }

        if (svgMarkup) {
            if (qrBox) {
                qrBox.classList.add("qr-active");
                qrBox.innerHTML = svgMarkup;
            }
            if (modalQrBox) {
                modalQrBox.classList.add("qr-active");
                modalQrBox.innerHTML = svgMarkup;
            }
        } else if (fpVal) {
            qrBox?.classList.remove("qr-active");
            modalQrBox?.classList.remove("qr-active");
        }

        const pinVal = res?.data?.pin || res?.pin || "";
        const hasActivePin = Boolean(
            pinVal && (isActiveGeneration || dataObj?.has_active_pin === true)
        );

        if (!hasActivePin) {
            renderIdlePairingState("No active PIN", "--", true);
            return;
        }

        lastPairingSnapshotHasActivePin = true;
        const fmtPin = pinVal.length === 6 ? `${pinVal.slice(0, 3)} ${pinVal.slice(3)}` : pinVal;
        if (pinEl) pinEl.textContent = fmtPin;
        if (modalPinEl) modalPinEl.textContent = fmtPin;
        cancelBtn?.classList.remove("d-none");
        modalCancelBtn?.classList.remove("d-none");
        progWrap?.classList.remove("d-none");
        modalProgWrap?.classList.remove("d-none");

        let remaining = Number.isFinite(Number(dataObj?.remaining_seconds))
            ? Math.max(1, Math.round(Number(dataObj.remaining_seconds)))
            : 60;
        const setProgressWidth = (sec) => {
            const pct = Math.max(0, Math.min(100, (sec / 60) * 100));
            if (progFill) progFill.style.width = `${pct.toFixed(1)}%`;
            if (modalProgFill) modalProgFill.style.width = `${pct.toFixed(1)}%`;
            if (countdownEl) countdownEl.textContent = `${Math.max(0, sec)}s`;
            if (modalCountdownEl) modalCountdownEl.textContent = `${Math.max(0, sec)}s`;
        };
        setProgressWidth(remaining);
        if (qrCountdownTimer) clearInterval(qrCountdownTimer);
        qrCountdownTimer = setInterval(() => {
            remaining--;
            setProgressWidth(remaining);
            if (remaining <= 0) {
                clearInterval(qrCountdownTimer);
                qrCountdownTimer = null;
                renderIdlePairingState("No active PIN", "--", true);
                refreshPairingState().catch(() => {});
            }
        }, 1000);
    }

    async function refreshPairingState() {
        const res = await apiRequest("/api/pair/state");
        applyPairingState(res, false);
    }

    async function cancelPairingPin() {
        const res = await apiRequest("/api/pair/cancel", "POST", {});
        renderIdlePairingState("No active PIN", "--", true);
        if (res && res.success) {
            showNotificationToast("Pairing PIN cancelled.", "info");
        }
        await refreshPairingState();
    }

    async function loadPairingQR() {
        const snowIdEl = document.getElementById("pairing-snow-id");
        const modalSnowEl = document.getElementById("modal-snow-id");
        const netIdEl = document.getElementById("pairing-network-id");
        const modalNetEl = document.getElementById("modal-network-id");
        if (snowIdEl) snowIdEl.textContent = canonicalSnowId;
        if (modalSnowEl) modalSnowEl.textContent = canonicalSnowId;
        if (netIdEl) netIdEl.textContent = activeMeshNetworkId || "Standalone";
        if (modalNetEl) modalNetEl.textContent = activeMeshNetworkId || "Standalone";

        const res = await apiRequest("/api/pair/qr", "POST", { trust_tier: "owner" });
        const svgMarkup = res?.svg || res?.qr_svg || res?.data?.svg;
        const pinVal = res?.data?.pin || res?.pin;
        const fpVal = res?.data?.fp || res?.data?.cert_fingerprint || res?.fp || res?.cert_fingerprint;
        if (res && res.success && (svgMarkup || pinVal || fpVal)) {
            applyPairingState(res, true);
            return true;
        }
        applyPairingState(res, false);
        showNotificationToast(res?.error || "Failed generating pairing PIN & QR", "error");
        return false;
    }

    async function loadApkQr() {
        const apkBox = document.getElementById("apk-qr-box");
        const apkUrlEl = document.getElementById("apk-download-url");
        const dlBtn = document.getElementById("btn-devices-download-apk");
        const res = await apiRequest("/api/app/apk-info");
        const svgMarkup = res?.svg || res?.qr_svg;

        if (res && res.success) {
            if (svgMarkup && apkBox) {
                apkBox.classList.add("qr-active");
                apkBox.innerHTML = svgMarkup;
            } else if (apkBox) {
                apkBox.classList.remove("qr-active");
                apkBox.innerHTML = `<span class="text-xs text-muted text-center">QR unavailable</span>`;
            }
            if (res.apk_available) {
                if (apkUrlEl) apkUrlEl.textContent = res.download_url || "Ready for LAN download";
                if (dlBtn) {
                    dlBtn.href = res.local_download_url || res.download_url || "#";
                    dlBtn.textContent = `Download ${res.file_name || "SNOW-Mobile.apk"} (${res.version || "7.1.1"})`;
                    dlBtn.classList.remove("d-none");
                }
            } else {
                if (apkUrlEl) apkUrlEl.textContent = "APK binary not yet built (run gradlew assembleRelease)";
                dlBtn?.classList.add("d-none");
            }
        }
    }

    async function loadRelayTunnelStatus() {
        const badge = document.getElementById("relay-tunnel-badge");
        const detail = document.getElementById("relay-tunnel-detail");
        const chkRelay = document.getElementById("chk-relay-tunnel-toggle");
        const res = await apiRequest("/api/relay/tunnel/status");

        const isVerifiedActive = Boolean(
            isCoreOnline &&
            res &&
            res.success &&
            res.active &&
            res.public_url
        );
        const isEnabledConnecting = Boolean(
            isCoreOnline &&
            res &&
            res.success &&
            res.enabled &&
            !isVerifiedActive
        );
        if (chkRelay) chkRelay.checked = isVerifiedActive || isEnabledConnecting;
        if (isVerifiedActive) {
            if (badge) {
                badge.textContent = res.provider === "render" ? "Active • Render Hub" : "Active";
                badge.className = "chip chip-sm chip-emerald";
            }
            if (detail) {
                detail.textContent = `Remote relay access active via ${res.public_url}.`;
            }
        } else if (isEnabledConnecting) {
            const errText = res?.last_error ? String(res.last_error).trim() : "";
            if (badge) {
                badge.textContent = errText ? "Reconnecting" : "Connecting...";
                badge.className = "chip chip-sm chip-amber";
            }
            if (detail) {
                detail.textContent = errText
                    ? `Retrying Render Hub connection (${errText})`
                    : (res.public_url ? `Establishing Render Hub connection (${res.public_url})...` : "Establishing Render Hub connection...");
            }
        } else {
            if (badge) {
                badge.textContent = isCoreOnline ? "Offline" : "Unavailable";
                badge.className = "chip chip-sm chip-neutral";
            }
            if (detail) {
                const errText = (isCoreOnline && res?.last_error) ? String(res.last_error).trim() : "";
                detail.textContent = isCoreOnline
                    ? (errText ? `Off-network relay offline (${errText})` : "Off-network relay is stopped.")
                    : "Core offline — Remote Access disabled.";
            }
        }
    }

    function renderFederationGrants() {
        const container = document.getElementById("federation-grants-container");
        if (!container) return;
        if (container.contains(document.activeElement)) return;
        const sig = JSON.stringify((federationGrants || []).map(g => [g.grant_id, g.status, g.permission_tier]));
        if (window.__snowFedGrantsSig === sig && container.childElementCount > 0) return;
        window.__snowFedGrantsSig = sig;
        container.innerHTML = "";

        if (federationGrants.length > 0) {
            federationGrants.forEach(g => {
                const row = document.createElement("div");
                row.className = "flex items-center justify-between text-xs p-2 gap-2";
                row.style.background = "var(--snow-bg-elevated)";
                row.style.borderRadius = "var(--snow-radius-sm)";
                row.style.border = "1px solid var(--snow-border)";
                const label = g.network_name || g.peer_node_name || g.peer_node_id || g.grant_id;
                const status = g.status || "ACTIVE";
                const curTier = g.permission_tier || "files_and_clipboard";
                const netSub = g.network_id ? `${g.network_id} • ` : "";
                row.innerHTML = `
                    <div class="flex flex-col min-w-0 flex-1">
                        <strong class="truncate text-primary">${escapeHtml(label)}</strong>
                        <span class="text-muted truncate">${escapeHtml(netSub + (g.direction || "INBOUND") + " • " + status)}</span>
                    </div>
                    ${status === "ACTIVE" ? `
                        <select class="form-input text-xs fed-tier-select" style="width: auto; padding: 3px 6px;" title="Grant Permission Tier">
                            <option value="full_control" ${curTier === "full_control" ? "selected" : ""}>Full Control</option>
                            <option value="files_and_clipboard" ${curTier === "files_and_clipboard" ? "selected" : ""}>Files &amp; Clipboard</option>
                            <option value="files_only" ${curTier === "files_only" ? "selected" : ""}>Files Only</option>
                            <option value="clipboard_only" ${curTier === "clipboard_only" ? "selected" : ""}>Clipboard Only</option>
                            <option value="not_allowed" ${curTier === "not_allowed" ? "selected" : ""}>Not Allowed</option>
                        </select>
                        <button class="btn btn-xs btn-danger btn-revoke-grant" type="button">Revoke</button>
                    ` : `<span class="chip chip-sm chip-neutral">${escapeHtml(status)}</span>`}
                `;
                row.querySelector(".fed-tier-select")?.addEventListener("change", async (e) => {
                    const tierRes = await apiRequest("/api/federation/tier", "POST", {
                        grant_id: g.grant_id,
                        permission_tier: e.target.value,
                    });
                    if (tierRes && tierRes.success) {
                        showNotificationToast(`Updated federation tier to ${e.target.value}.`, "success");
                        window.__snowFedGrantsSig = "";
                        refreshAllData();
                    } else {
                        showNotificationToast(tierRes?.error || "Failed updating federation tier", "error");
                    }
                });
                row.querySelector(".btn-revoke-grant")?.addEventListener("click", async () => {
                    await apiRequest("/api/federation/revoke", "POST", { grant_id: g.grant_id });
                    showNotificationToast("Federation grant revoked.", "info");
                    window.__snowFedGrantsSig = "";
                    refreshAllData();
                });
                container.appendChild(row);
            });
        } else {
            container.innerHTML = `<span class="text-xs text-muted">No active federation grants.</span>`;
        }
    }

    async function loadFederationGrants() {
        const res = await apiRequest("/api/federation/grants");
        federationGrants = (res && Array.isArray(res.grants)) ? res.grants : [];
        window.__snowFedGrantsSig = "";
        renderFederationGrants();
    }

    // =========================================================================
    // 8. View 3: Files & Apps
    // =========================================================================

    function initFilesView() {
        const tabFiles = document.getElementById("tab-seg-files");
        const tabApps = document.getElementById("tab-seg-apps");

        if (tabFiles && tabApps) {
            tabFiles.onclick = () => focusFilesSegment("files");
            tabApps.onclick = () => focusFilesSegment("apps");
        }

        const filesDevSelect = document.getElementById("files-device-select");
        if (filesDevSelect) {
            filesDevSelect.onchange = () => selectActiveDevice(filesDevSelect.value, true);
        }

        document.getElementById("files-search-input")?.addEventListener("input", filterFileRows);
        document.getElementById("apps-search-input")?.addEventListener("input", filterAppTiles);
        document.getElementById("chk-hide-hidden")?.addEventListener("change", () => loadFiles(currentSubpath));
        document.getElementById("btn-change-transfers-folder")?.addEventListener("click", async () => {
            const pickBtn = document.getElementById("btn-change-transfers-folder");
            if (pickBtn) pickBtn.disabled = true;
            try {
                const pickRes = await apiRequest("/api/files/pick-destination", "POST", {}, { timeoutMs: 120000 });
                if (!pickRes || !pickRes.success) {
                    showNotificationToast(pickRes?.error || "Unable to open folder picker", "error");
                    return;
                }
                if (pickRes.cancelled || !pickRes.selected || !pickRes.path) {
                    return;
                }
                const setRes = await apiRequest("/api/files/destination", "POST", { path: pickRes.path });
                if (setRes && setRes.success && setRes.pc_transfers_dir) {
                    pcTransfersDestDir = setRes.pc_transfers_dir;
                    const destEl = document.getElementById("files-destination-path");
                    if (destEl) {
                        destEl.textContent = setRes.pc_transfers_dir;
                        destEl.title = setRes.pc_transfers_dir;
                    }
                    showNotificationToast(`Incoming folder updated to ${setRes.pc_transfers_dir}`, "success");
                } else {
                    showNotificationToast(setRes?.error || "Could not update destination folder", "error");
                }
            } finally {
                if (pickBtn) pickBtn.disabled = false;
            }
        });
        document.getElementById("btn-open-transfers-folder")?.addEventListener("click", (e) => openTransfersFolder(e.currentTarget));

        document.getElementById("btn-file-up")?.addEventListener("click", () => {
            if (currentStorageMode === "desktop_remote") {
                if (currentRemoteParent !== null && currentRemoteParent !== undefined && currentRemoteParent !== currentSubpath) {
                    loadFiles(currentRemoteParent);
                }
                return;
            }
            if (currentSubpath) {
                const parts = currentSubpath.replace(/\\/g, "/").split("/").filter(Boolean);
                parts.pop();
                currentSubpath = parts.join("/");
                loadFiles(currentSubpath);
            }
        });

        const fileInput = document.getElementById("file-upload-input");
        document.getElementById("btn-trigger-upload")?.addEventListener("click", () => fileInput?.click());

        if (fileInput) {
            fileInput.onchange = (e) => {
                if (e.target.files && e.target.files.length > 0) {
                    uploadFiles(e.target.files);
                    e.target.value = "";
                }
            };
        }
    }

    function focusFilesSegment(seg) {
        currentFilesSegment = (seg === "apps") ? "apps" : "files";
        document.getElementById("tab-seg-files")?.classList.toggle("active", currentFilesSegment === "files");
        document.getElementById("tab-seg-apps")?.classList.toggle("active", currentFilesSegment === "apps");

        const subFiles = document.getElementById("subpanel-files");
        const subApps = document.getElementById("subpanel-apps");
        const layout = document.querySelector(".files-v5-layout");

        if (window.innerWidth <= 1024) {
            subFiles?.classList.toggle("d-none", currentFilesSegment !== "files");
            subApps?.classList.toggle("d-none", currentFilesSegment !== "apps");
        } else {
            subFiles?.classList.remove("d-none");
            subApps?.classList.remove("d-none");
            if (currentFilesSegment === "apps") {
                subApps?.scrollIntoView({ behavior: "smooth", block: "nearest" });
            }
        }
        if (layout) layout.dataset.focus = currentFilesSegment;
    }

    function getTransferRouteBadgeInfo(devObj) {
        if (!devObj) return { text: "Wi-Fi • Zero Data", cls: "chip chip-sm chip-cyan" };
        const explicitBadge = String(devObj.transport_badge || "").trim();
        if (explicitBadge) {
            const low = explicitBadge.toLowerCase();
            if (low.includes("usb") || low.includes("hotspot")) return { text: explicitBadge, cls: "chip chip-sm chip-emerald" };
            if (low.includes("remote")) return { text: explicitBadge, cls: "chip chip-sm chip-amber" };
            return { text: explicitBadge, cls: "chip chip-sm chip-cyan" };
        }
        const raw = String(
            devObj.active_transport || devObj.transport || devObj.connection_mode || devObj.remote_address || ""
        ).toLowerCase();
        if (raw.includes("usb") || raw.includes("adb") || raw.includes("127.0.0.1")) {
            return { text: "USB • Zero Data", cls: "chip chip-sm chip-emerald" };
        }
        if (raw.includes("hotspot") || raw.startsWith("192.168.43.") || raw.startsWith("192.168.49.") || raw.startsWith("192.168.137.") || raw.startsWith("172.20.10.")) {
            return { text: "Hotspot • Zero Data", cls: "chip chip-sm chip-emerald" };
        }
        if (raw.includes("relay") || raw.includes("remote") || raw.includes("tunnel")) {
            return { text: "Remote • Uses Data", cls: "chip chip-sm chip-amber" };
        }
        return { text: "Wi-Fi • Zero Data", cls: "chip chip-sm chip-cyan" };
    }

    function nextClientTransferId(prefix = "tx") {
        transferClientCounter += 1;
        return `${prefix}-${transferClientCounter}-${Date.now()}`;
    }

    function renderTransferRowList(rowsContainer, entries) {
        if (!rowsContainer) return;
        const desiredIds = new Set(entries.map(e => e.id));
        const existingMap = new Map();
        rowsContainer.querySelectorAll(".transfer-row[data-transfer-id]").forEach(el => {
            const eid = el.dataset.transferId || "";
            if (!desiredIds.has(eid)) {
                el.remove();
            } else {
                existingMap.set(eid, el);
            }
        });

        entries.forEach((entry, idx) => {
            let row = existingMap.get(entry.id);
            if (!row) {
                row = document.createElement("div");
                row.className = "transfer-row";
                row.dataset.transferId = entry.id;
                row.innerHTML = `
                    <div class="transfer-row-header">
                        <div class="transfer-row-meta">
                            <span class="chip chip-sm chip-neutral transfer-row-dir"></span>
                            <span class="transfer-row-name truncate"></span>
                            <span class="transfer-row-route"></span>
                            <span class="chip chip-sm chip-neutral mono transfer-row-speed"></span>
                        </div>
                        <button type="button" class="btn btn-xs btn-danger btn-transfer-row-cancel">Cancel</button>
                    </div>
                    <div class="progress-track">
                        <div class="progress-fill transfer-row-progress" style="width: 0%;"></div>
                    </div>
                    <div class="flex items-center justify-between text-xs text-muted">
                        <span class="transfer-row-bytes"></span>
                        <span class="transfer-row-pct"></span>
                    </div>
                `;
                row.querySelector(".btn-transfer-row-cancel").addEventListener("click", () => {
                    cancelTransferById(entry.id);
                });
            }

            const isQueued = entry.status === "queued";
            const dirEl = row.querySelector(".transfer-row-dir");
            const nameEl = row.querySelector(".transfer-row-name");
            const routeEl = row.querySelector(".transfer-row-route");
            const speedEl = row.querySelector(".transfer-row-speed");
            const barEl = row.querySelector(".transfer-row-progress");
            const bytesEl = row.querySelector(".transfer-row-bytes");
            const pctEl = row.querySelector(".transfer-row-pct");

            if (dirEl) dirEl.textContent = entry.stageLabel || (entry.direction === "download" ? "Download" : "Upload");
            if (nameEl) {
                nameEl.textContent = entry.filename || "File";
                nameEl.title = entry.filename || "File";
            }
            if (routeEl && entry.routeBadge) {
                routeEl.textContent = entry.routeBadge.text;
                routeEl.className = `transfer-row-route ${entry.routeBadge.cls}`;
            }
            if (speedEl) {
                speedEl.textContent = isQueued
                    ? "Queued"
                    : (entry.speedBps > 0 ? `${formatBytes(entry.speedBps)}/s` : (entry.indeterminate ? "HTTPS :8766" : "0 KB/s"));
            }
            if (barEl) {
                barEl.classList.toggle("indeterminate", Boolean(!isQueued && entry.indeterminate));
                if (!entry.indeterminate || isQueued) {
                    const w = isQueued ? 0 : Math.max(0, Math.min(100, Number(entry.pct || 0)));
                    barEl.style.width = `${w}%`;
                }
            }
            if (bytesEl) {
                bytesEl.textContent = isQueued
                    ? (entry.total > 0 ? `Queued (${formatBytes(entry.total)})` : "Queued")
                    : (entry.total > 0
                        ? `${formatBytes(entry.loaded || 0)} / ${formatBytes(entry.total)}`
                        : (entry.loaded > 0 ? formatBytes(entry.loaded) : "Streaming over HTTPS..."));
            }
            if (pctEl) {
                pctEl.textContent = isQueued ? "Queued" : (entry.indeterminate ? "In Progress" : `${entry.pct || 0}%`);
            }

            const curAtIdx = rowsContainer.children[idx];
            if (curAtIdx !== row) {
                rowsContainer.insertBefore(row, curAtIdx || null);
            }
        });
    }

    function renderActiveTransfers() {
        const allEntries = [...activeTransfers.values(), ...queuedTransfers];
        const visible = allEntries.length > 0;
        const primary = allEntries[0] || null;

        const topbarChip = document.getElementById("topbar-active-transfer-chip");
        if (topbarChip) {
            topbarChip.classList.toggle("d-none", !visible);
            if (visible) {
                const activeCount = activeTransfers.size;
                const queuedCount = queuedTransfers.length;
                topbarChip.textContent = queuedCount > 0
                    ? `${activeCount} Active • ${queuedCount} Queued`
                    : `${activeCount} Active Transfer${activeCount === 1 ? "" : "s"}`;
            }
        }

        const surfaces = [
            {
                card: document.getElementById("active-transfer-container"),
                rows: document.getElementById("active-transfer-rows"),
                name: document.getElementById("active-transfer-name"),
                badge: document.getElementById("active-transfer-route-badge"),
                speed: document.getElementById("active-transfer-speed"),
                bar: document.getElementById("active-transfer-progress"),
                bytes: document.getElementById("active-transfer-bytes"),
                pctEl: document.getElementById("active-transfer-percent"),
            },
            {
                card: document.getElementById("files-active-transfer-card"),
                rows: document.getElementById("files-active-transfer-rows"),
                name: document.getElementById("files-transfer-name"),
                badge: document.getElementById("files-transfer-route-badge"),
                speed: document.getElementById("files-transfer-speed"),
                bar: document.getElementById("files-transfer-progress"),
                bytes: document.getElementById("files-transfer-bytes"),
                pctEl: document.getElementById("files-transfer-percent"),
            },
        ];

        surfaces.forEach(s => {
            if (!s.card) return;
            s.card.classList.toggle("d-none", !visible);
            renderTransferRowList(s.rows, allEntries);
            if (!visible || !primary) {
                if (s.bar) {
                    s.bar.classList.remove("indeterminate");
                    s.bar.style.width = "0%";
                }
                return;
            }
            if (s.name) {
                const baseLabel = `${primary.direction === "download" ? "Downloading" : "Sending"} ${primary.filename}`;
                s.name.textContent = primary.stageLabel ? `${baseLabel} • ${primary.stageLabel}` : baseLabel;
            }
            if (s.badge && primary.routeBadge) {
                s.badge.textContent = primary.routeBadge.text;
                s.badge.className = primary.routeBadge.cls;
            }
            if (s.bar) {
                s.bar.classList.toggle("indeterminate", Boolean(primary.indeterminate));
                if (!primary.indeterminate) s.bar.style.width = `${Math.max(0, Math.min(100, primary.pct || 0))}%`;
            }
            if (s.pctEl) s.pctEl.textContent = primary.indeterminate ? "In Progress" : `${primary.pct || 0}%`;
            if (s.bytes) {
                s.bytes.textContent = primary.total > 0
                    ? `${formatBytes(primary.loaded || 0)} / ${formatBytes(primary.total)}`
                    : "Streaming over HTTPS...";
            }
            if (s.speed) {
                s.speed.textContent = primary.speedBps > 0 ? `${formatBytes(primary.speedBps)}/s` : "0 KB/s";
            }
        });
    }

    function finishTransferEntry(tid, opts = {}) {
        if (!activeTransfers.has(tid)) return;
        activeTransfers.delete(tid);
        pumpTransferQueue();
        if (opts.reloadFiles && activeTransfers.size === 0 && queuedTransfers.length === 0 && currentTab === "files") {
            loadFiles(currentSubpath);
        }
    }

    async function cancelTransferById(tid) {
        const qIdx = queuedTransfers.findIndex(q => q.id === tid);
        if (qIdx !== -1) {
            const [removed] = queuedTransfers.splice(qIdx, 1);
            if (removed) removed.cancelled = true;
            renderActiveTransfers();
            showNotificationToast(`Cancelled ${removed?.filename || "queued transfer"}.`, "warning");
            return true;
        }

        const entry = activeTransfers.get(tid);
        if (!entry) return false;
        entry.cancelled = true;
        entry.status = "cancelled";
        const serverTid = entry.serverTransferId || "";
        const devId = entry.deviceId || "";
        const kind = entry.kind;
        activeTransfers.delete(tid);

        try {
            if (entry.xhr) entry.xhr.abort();
        } catch (e) {}
        try {
            if (entry.abortController) entry.abortController.abort();
        } catch (e) {}

        const cancelTid = serverTid || (kind === "download" ? tid : "");
        if (cancelTid) {
            apiRequest("/api/files/transfer/cancel", "POST", { transfer_id: cancelTid, device_id: devId }).catch(() => {});
        }
        pumpTransferQueue();
        showNotificationToast(`Cancelled ${entry.filename}.`, "warning");
        return true;
    }

    async function cancelActiveTransfer() {
        const ids = [
            ...Array.from(activeTransfers.keys()),
            ...queuedTransfers.map(q => q.id),
        ];
        if (ids.length === 0) return;
        for (const id of ids) {
            await cancelTransferById(id);
        }
    }

    function runUploadTransfer(entry) {
        const devObj = registeredDevices.find(d => d.device_id === entry.deviceId);
        const devLabel = devObj?.device_name || entry.deviceId || "Device";

        const formData = new FormData();
        formData.append("device_id", entry.deviceId);
        formData.append("async_transfer", "true");
        formData.append("file", entry.file);

        const startTime = performance.now();
        const xhr = new XMLHttpRequest();
        entry.xhr = xhr;
        entry.stageLabel = "Staging on PC";
        xhr.open("POST", "/api/files/upload?async=1", true);
        if (csrfToken) xhr.setRequestHeader("X-CSRF-Token", csrfToken);

        xhr.upload.onprogress = (e) => {
            if (entry.cancelled || !activeTransfers.has(entry.id)) return;
            if (e.lengthComputable) {
                const pct = Math.min(15, Math.round((e.loaded / e.total) * 15));
                const elapsedSec = Math.max(0.1, (performance.now() - startTime) / 1000);
                entry.loaded = e.loaded;
                entry.total = e.total;
                entry.pct = Math.max(entry.pct || 0, pct);
                entry.stageLabel = "Staging on PC";
                entry.speedBps = e.loaded / elapsedSec;
                entry.indeterminate = false;
                renderActiveTransfers();
            }
        };

        xhr.onload = async () => {
            entry.xhr = null;
            if (entry.cancelled) {
                finishTransferEntry(entry.id);
                return;
            }
            let reload = false;
            try {
                const data = JSON.parse(xhr.responseText || "{}");
                const initBadge = data.transport_badge || data.route_badge || data.data?.transport_badge || data.data?.route_badge || "";
                if (initBadge || data.transport || data.data?.transport) {
                    entry.routeBadge = getTransferRouteBadgeInfo({
                        transport_badge: initBadge,
                        transport: data.transport || data.data?.transport || "",
                    });
                    renderActiveTransfers();
                }
                const serverTid = data.transfer_id || data.data?.transfer_id;
                if ((xhr.status === 202 || data.status === "ACCEPTED") && serverTid) {
                    entry.serverTransferId = serverTid;
                    entry.status = "delivering";
                    entry.stageLabel = `Delivering to ${devLabel}`;
                    entry.pct = Math.max(entry.pct || 0, 15);
                    renderActiveTransfers();
                    while (!entry.cancelled && activeTransfers.has(entry.id)) {
                        await new Promise(r => setTimeout(r, 750));
                        if (entry.cancelled || !activeTransfers.has(entry.id)) break;
                        const st = await apiRequest(`/api/files/transfer/${encodeURIComponent(serverTid)}/status`);
                        if (entry.cancelled || !activeTransfers.has(entry.id)) break;
                        const stData = st?.data || {};
                        const pollBadge = stData.transport_badge || stData.route_badge || "";
                        if (pollBadge || stData.transport) {
                            entry.routeBadge = getTransferRouteBadgeInfo({
                                transport_badge: pollBadge,
                                transport: stData.transport || "",
                            });
                        }
                        const state = String(stData.state || stData.transfer_status || "").toUpperCase();
                        if (state === "COMPLETED") {
                            entry.stageLabel = "Completed";
                            entry.pct = 100;
                            entry.loaded = entry.total || Number(stData.file_size || entry.loaded || 0);
                            entry.indeterminate = false;
                            renderActiveTransfers();
                            showNotificationToast(`Sent ${entry.filename}!`, "success");
                            reload = true;
                            break;
                        } else if (state === "CANCELLED" || state === "FAILED" || !st?.success) {
                            renderActiveTransfers();
                            showNotificationToast(stData.error_message || st?.error || `Failed sending ${entry.filename}`, "error");
                            break;
                        } else {
                            const curOff = Number(stData.current_offset || 0);
                            const tot = Number(stData.file_size || entry.total || 0);
                            entry.loaded = curOff;
                            entry.total = tot;
                            const mapped = tot > 0 ? Math.min(99, 15 + Math.round((curOff / tot) * 84)) : 50;
                            entry.pct = Math.max(entry.pct || 15, mapped);
                            entry.stageLabel = `Delivering to ${devLabel}`;
                            entry.indeterminate = tot === 0;
                            renderActiveTransfers();
                        }
                    }
                } else if (xhr.status >= 200 && xhr.status < 300 && data.success) {
                    entry.stageLabel = "Completed";
                    entry.pct = 100;
                    entry.indeterminate = false;
                    renderActiveTransfers();
                    const savedPath = data.data?.saved_path || data.saved_path;
                    showNotificationToast(
                        savedPath ? `Sent ${entry.filename} -> ${savedPath}` : `Sent ${entry.filename}!`,
                        "success"
                    );
                    reload = true;
                } else {
                    showNotificationToast(data.error || `Failed sending ${entry.filename}`, "error");
                }
            } catch (e) {
                if (!entry.cancelled) {
                    showNotificationToast(`Failed sending ${entry.filename}`, "error");
                }
            } finally {
                finishTransferEntry(entry.id, { reloadFiles: reload });
            }
        };

        xhr.onerror = () => {
            entry.xhr = null;
            if (!entry.cancelled) {
                showNotificationToast(`Network error uploading ${entry.filename}`, "error");
            }
            finishTransferEntry(entry.id);
        };

        xhr.onabort = () => {
            entry.xhr = null;
            finishTransferEntry(entry.id);
        };

        xhr.send(formData);
    }

    async function runDownloadTransfer(entry) {
        const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
        entry.abortController = controller;
        entry.indeterminate = true;
        renderActiveTransfers();
        showNotificationToast(`Downloading ${entry.filename} to PC transfers...`, "info");
        try {
            const headers = { "Content-Type": "application/json" };
            if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
            const resp = await fetch("/api/files/download", {
                method: "POST",
                headers,
                signal: controller ? controller.signal : undefined,
                body: JSON.stringify({
                    file_name: entry.filename,
                    subpath: entry.subpath,
                    device_id: entry.deviceId,
                    client_transfer_id: entry.id,
                }),
            });
            const dlRes = await resp.json().catch(() => ({}));
            if (entry.cancelled) return;
            const dlBadge = dlRes?.transport_badge || dlRes?.route_badge || dlRes?.data?.transport_badge || dlRes?.data?.route_badge || "";
            if (dlBadge || dlRes?.transport || dlRes?.data?.transport) {
                entry.routeBadge = getTransferRouteBadgeInfo({
                    transport_badge: dlBadge,
                    transport: dlRes?.transport || dlRes?.data?.transport || "",
                });
                renderActiveTransfers();
            }
            if (resp.ok && dlRes && dlRes.success) {
                const savedDir = dlRes.destination_dir || pcTransfersDestDir || "PC Transfers";
                showNotificationToast(`Downloaded ${entry.filename} to ${savedDir}`, "success");
            } else {
                showNotificationToast(dlRes?.error || `Download failed for ${entry.filename}`, "error");
            }
        } catch (err) {
            if (!entry.cancelled && (!err || err.name !== "AbortError")) {
                showNotificationToast(err?.message || `Download failed for ${entry.filename}`, "error");
            }
        } finally {
            entry.abortController = null;
            finishTransferEntry(entry.id);
        }
    }

    function pumpTransferQueue() {
        while (activeTransfers.size < MAX_CONCURRENT_TRANSFERS && queuedTransfers.length > 0) {
            const next = queuedTransfers.shift();
            if (!next || next.cancelled) continue;
            next.status = "running";
            activeTransfers.set(next.id, next);
            if (next.kind === "upload") {
                runUploadTransfer(next);
            } else {
                runDownloadTransfer(next);
            }
        }
        renderActiveTransfers();
    }

    async function refreshFileDestinations() {
        const destEl = document.getElementById("files-destination-path");
        if (!destEl) return;
        const res = await apiRequest("/api/files/destinations");
        if (res && res.success && res.pc_transfers_dir) {
            pcTransfersDestDir = res.pc_transfers_dir;
            destEl.textContent = res.pc_transfers_dir;
            destEl.title = res.pc_transfers_dir;
        }
    }

    function filterFileRows() {
        const q = (document.getElementById("files-search-input")?.value || "").trim().toLowerCase();
        document.querySelectorAll("#file-table-body tr[data-filename]").forEach(tr => {
            const fname = tr.getAttribute("data-filename") || "";
            tr.style.display = (!q || fname.includes(q)) ? "" : "none";
        });
    }

    async function loadFiles(subpath = "") {
        const seq = ++filesLoadSeq;
        currentSubpath = subpath;
        refreshFileDestinations();
        const breadcrumbEl = document.getElementById("file-breadcrumbs");
        const targetLabel = document.getElementById("files-transfer-target-label");
        const tbody = document.getElementById("file-table-body");
        const emptyState = document.getElementById("file-empty-state");
        const emptyMsg = document.getElementById("file-empty-message");
        const uploadBtn = document.getElementById("btn-trigger-upload");
        const upBtn = document.getElementById("btn-file-up");

        if (breadcrumbEl) breadcrumbEl.textContent = subpath ? (subpath.startsWith("/") || subpath.includes(":\\") ? subpath : `/${subpath}`) : "/";
        const devObj = getSelectedDeviceObj();
        const isLocalTarget = !devObj || isLocalNode(devObj);
        const isAndroid = Boolean(devObj && isAndroidDevice(devObj));
        const isTargetOnline = Boolean(devObj && devObj.is_connected);

        if (uploadBtn) uploadBtn.disabled = isLocalTarget || !isTargetOnline || !isAndroid;
        if (upBtn) upBtn.disabled = isLocalTarget || !isTargetOnline || (!subpath && !currentRemoteParent);

        if (targetLabel) {
            if (isLocalTarget) {
                targetLabel.textContent = "Local Windows Host active — select a connected device above to browse remote files or transfer files.";
            } else if (!isTargetOnline) {
                targetLabel.textContent = `${devObj.device_name || "Device"} is offline — reconnect to browse or transfer files over HTTPS (port 8766).`;
            } else {
                const routeInfo = getTransferRouteBadgeInfo(devObj);
                targetLabel.textContent = `Encrypted HTTPS transfer to ${devObj.device_name || "Device"} (${routeInfo.text})`;
            }
        }
        if (!tbody) return;

        if (isLocalTarget) {
            tbody.innerHTML = "";
            if (emptyMsg) {
                emptyMsg.textContent = "Local Windows PC mode: Use Quick Launch Apps on the right for desktop tools, or select a connected device above to browse remote files.";
            }
            emptyState?.classList.remove("d-none");
            return;
        }

        if (!isTargetOnline) {
            tbody.innerHTML = "";
            if (emptyMsg) {
                emptyMsg.textContent = `${devObj.device_name || "Device"} is currently offline. Reconnect to browse remote files.`;
            }
            emptyState?.classList.remove("d-none");
            return;
        }

        const targetId = devObj.device_id;
        const hideHidden = document.getElementById("chk-hide-hidden")?.checked ?? true;
        const devTypeHint = isAndroid ? "android" : "windows";
        tbody.innerHTML = `<tr><td colspan="4" class="text-muted text-center" style="padding: 20px;">Loading files...</td></tr>`;
        emptyState?.classList.add("d-none");

        const res = await apiRequest(
            `/api/files?subpath=${encodeURIComponent(subpath)}&hide_hidden=${hideHidden}&device_id=${encodeURIComponent(targetId)}&device_type=${encodeURIComponent(devTypeHint)}`,
            "GET",
            null,
            { timeoutMs: 15000 }
        );
        if (seq !== filesLoadSeq) return;

        const items = res?.items || res?.files || res?.data?.items || [];
        currentStorageMode = res?.storage_mode || (isAndroid ? "saf_tree" : "desktop_remote");
        currentRemoteParent = res?.parent || "";
        if (res?.destination_dir) {
            pcTransfersDestDir = res.destination_dir;
            const destEl = document.getElementById("files-destination-path");
            if (destEl) destEl.textContent = res.destination_dir;
        }
        if (currentStorageMode === "desktop_remote" && res?.directory && breadcrumbEl) {
            breadcrumbEl.textContent = res.directory;
        }
        if (upBtn) {
            upBtn.disabled = isLocalTarget || !isTargetOnline || (currentStorageMode === "desktop_remote" ? !currentRemoteParent : !subpath);
        }

        if (!res || !res.success) {
            tbody.innerHTML = "";
            if (emptyMsg) emptyMsg.textContent = res?.error || "Unable to browse files on selected device.";
            emptyState?.classList.remove("d-none");
            return;
        }

        tbody.innerHTML = "";
        if (!Array.isArray(items) || items.length === 0) {
            if (emptyMsg) emptyMsg.textContent = "Empty directory";
            emptyState?.classList.remove("d-none");
            return;
        }

        items.forEach(f => {
            const rawType = String(f.type || "").toLowerCase();
            const isDir = Boolean(f.is_dir || f.is_directory || rawType === "directory" || rawType === "dir");
            const rawSize = f.size_bytes ?? f.size ?? f.bytes;
            const rawMod = f.last_modified ?? f.modified_at ?? f.modified ?? f.modified_time;
            const modTime = formatTimestamp(rawMod) || "--";
            const row = document.createElement("tr");
            row.setAttribute("data-filename", String(f.name || "").toLowerCase());

            row.innerHTML = `
                <td>
                    <div class="flex items-center gap-2 cursor-pointer file-row-open">
                        <svg class="svg-icon svg-icon-sm ${isDir ? "text-cyan" : "text-muted"}" viewBox="0 0 24 24">
                            ${isDir ? '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>' : '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>'}
                        </svg>
                        <span class="${isDir ? "text-primary font-semibold" : "text-secondary"}">${escapeHtml(f.name)}</span>
                    </div>
                </td>
                <td class="text-xs text-muted mono">${isDir ? "--" : (f.size_formatted || formatBytes(rawSize))}</td>
                <td class="text-xs text-muted">${escapeHtml(modTime)}</td>
                <td style="text-align: right;">
                    ${isDir ? `<button class="btn btn-xs btn-tonal btn-open-dir">Open</button>` : `<button class="btn btn-xs btn-primary btn-dl-file">Download</button>`}
                </td>
            `;

            if (isDir) {
                const enterDir = () => {
                    const nextTarget = currentStorageMode === "desktop_remote"
                        ? (f.path || (subpath ? `${subpath}/${f.name}` : f.name))
                        : (subpath ? `${subpath}/${f.name}` : f.name);
                    loadFiles(nextTarget);
                };
                row.querySelector(".btn-open-dir").onclick = enterDir;
                row.querySelector(".file-row-open").onclick = enterDir;
            } else {
                row.querySelector(".btn-dl-file").onclick = () => {
                    const routeBadge = getTransferRouteBadgeInfo(devObj);
                    queuedTransfers.push({
                        id: nextClientTransferId("dl"),
                        kind: "download",
                        direction: "download",
                        serverTransferId: null,
                        filename: f.name,
                        subpath,
                        deviceId: targetId,
                        loaded: 0,
                        total: Number(rawSize || 0),
                        pct: 0,
                        speedBps: 0,
                        indeterminate: true,
                        routeBadge,
                        status: "queued",
                        xhr: null,
                        abortController: null,
                        cancelled: false,
                    });
                    pumpTransferQueue();
                };
            }
            tbody.appendChild(row);
        });
        filterFileRows();
    }

    function uploadFiles(files) {
        if (!files || files.length === 0) return;
        const targetId = resolveTargetDeviceId();
        if (!targetId) {
            showNotificationToast("Connect or select a remote device to send files.", "warning");
            return;
        }
        const devObj = registeredDevices.find(d => d.device_id === targetId) || getSelectedDeviceObj();
        const routeBadge = getTransferRouteBadgeInfo(devObj);

        Array.from(files).forEach(file => {
            queuedTransfers.push({
                id: nextClientTransferId("up"),
                kind: "upload",
                direction: "upload",
                serverTransferId: null,
                file,
                filename: file.name,
                deviceId: targetId,
                loaded: 0,
                total: file.size || 0,
                pct: 0,
                speedBps: 0,
                indeterminate: false,
                routeBadge,
                status: "queued",
                xhr: null,
                abortController: null,
                cancelled: false,
            });
        });
        pumpTransferQueue();
    }

    function filterAppTiles() {
        const q = (document.getElementById("apps-search-input")?.value || "").trim().toLowerCase();
        document.querySelectorAll("#apps-grid-container .app-tile").forEach(tile => {
            const label = tile.getAttribute("data-appname") || "";
            tile.style.display = (!q || label.includes(q)) ? "flex" : "none";
        });
    }

    async function loadRemoteApps() {
        const container = document.getElementById("apps-grid-container");
        const emptyState = document.getElementById("apps-empty-state");
        const appsTitle = document.getElementById("apps-panel-title");
        const appsChip = document.getElementById("apps-panel-scope-chip");
        if (!container) return;
        container.innerHTML = "";

        const chosen = getSelectedDeviceObj();
        const isAndroid = chosen ? isAndroidDevice(chosen) : false;
        if (appsTitle) appsTitle.textContent = isAndroid ? "Remote Phone Apps" : "Quick Launch Apps (Windows)";
        if (appsChip) {
            appsChip.textContent = isAndroid ? "Android Launcher" : "Windows Allowlist";
            appsChip.className = isAndroid ? "chip chip-sm chip-cyan" : "chip chip-sm chip-emerald";
        }
        const endpoint = isAndroid
            ? `/api/apps/android?device_id=${encodeURIComponent(chosen.device_id)}`
            : "/api/apps/windows";

        const res = await apiRequest(endpoint);
        const apps = res?.apps || res?.data?.apps || [];

        if (res && res.success && Array.isArray(apps) && apps.length > 0) {
            emptyState?.classList.add("d-none");
            apps.forEach(rawApp => {
                const app = (typeof rawApp === "string") ? { name: rawApp, app_name: rawApp } : rawApp;
                const displayName = app.label || app.app_name || app.name || app.package_name || "Application";
                const tile = document.createElement("div");
                tile.className = "app-tile";
                tile.setAttribute("data-appname", displayName.toLowerCase());
                tile.innerHTML = `
                    <div class="island-icon-box" style="width:28px;height:28px;">
                        <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect height="18" rx="2" ry="2" width="18" x="3" y="3"></rect></svg>
                    </div>
                    <div class="flex flex-col min-w-0" style="flex:1;">
                        <span class="text-sm font-semibold text-primary truncate">${escapeHtml(displayName)}</span>
                        <span class="text-xs text-muted truncate">${escapeHtml(isAndroid ? "Android App" : "Windows Allowlist")}</span>
                    </div>
                    <button class="btn btn-xs btn-tonal btn-launch-app">Launch</button>
                `;

                tile.querySelector(".btn-launch-app").onclick = async () => {
                    showNotificationToast(`Launching ${displayName}...`, "info");
                    let launchRes;
                    if (isAndroid) {
                        launchRes = await apiRequest("/api/apps/android/launch", "POST", {
                            package_name: app.package_name || app.name,
                            device_id: chosen.device_id,
                        });
                    } else {
                        launchRes = await apiRequest("/api/apps/windows/launch", "POST", {
                            app_name: app.name || app.app_name || displayName,
                        });
                    }
                    if (launchRes && launchRes.success) {
                        showNotificationToast(`Launched ${displayName}!`, "success");
                    } else {
                        showNotificationToast(launchRes?.error || `Failed launching ${displayName}`, "error");
                    }
                };
                container.appendChild(tile);
            });
            filterAppTiles();
        } else {
            emptyState?.classList.remove("d-none");
        }
    }

    // =========================================================================
    // 9. View 4: Shared Clipboard
    // =========================================================================

    function getClipboardTargetEligibility() {
        const targetId = resolveTargetDeviceId();
        if (!targetId) {
            return { eligible: false, targetId: "", reason: "Connect a target device to send clipboard items" };
        }
        const dev = registeredDevices.find(d => d.device_id === targetId);
        if (!dev || !dev.is_connected) {
            return { eligible: false, targetId: "", reason: "Selected target device is offline" };
        }
        const prof = String(dev.permission_profile || "full_control").toLowerCase();
        if (prof === "not_allowed" || prof === "files_only") {
            return {
                eligible: false,
                targetId,
                reason: `Target permission profile (${prof.replace(/_/g, " ")}) blocks clipboard push`,
            };
        }
        return { eligible: true, targetId, reason: `Send to ${dev.device_name || targetId}` };
    }

    function initClipboardView() {
        const clipSyncToggle = document.getElementById("clipview-instant-sync-toggle");
        if (clipSyncToggle) {
            clipSyncToggle.addEventListener("change", async () => {
                const homeToggle = document.getElementById("clipboard-instant-sync-toggle");
                if (homeToggle) homeToggle.checked = clipSyncToggle.checked;
                const res = await apiRequest("/api/clipboard/sync", "POST", { direction: "both" });
                if (res && res.success) {
                    showNotificationToast("Clipboard synchronized.", "success");
                } else {
                    showNotificationToast(res?.error || "Clipboard sync unavailable", "warning");
                }
            });
        }

        document.getElementById("btn-clip-add-note")?.addEventListener("click", () => openTextModal("clipboard"));

        document.getElementById("btn-clipboard-clear-unpinned")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Clearing...", async () => {
                const res = await apiRequest("/api/clipboard/buffer/clear", "POST", { unpinned_only: true });
                if (res && res.success) {
                    showNotificationToast("Cleared unpinned clipboard entries.", "info");
                    await loadClipboardItems();
                } else {
                    showNotificationToast(res?.error || "Failed clearing clipboard entries", "error");
                }
            });
        });

        document.getElementById("clipview-search-input")?.addEventListener("input", () => loadClipboardItems());
    }

    async function loadClipboardItems() {
        const container = document.getElementById("clipview-grid-container");
        const emptyState = document.getElementById("clipview-empty-state");
        const badge = document.getElementById("clipview-count-badge");
        if (!container) return;

        const res = await apiRequest("/api/clipboard/buffer?limit=15");
        const rawItems = (res && Array.isArray(res.items)) ? res.items : (res?.data?.items || []);
        container.innerHTML = "";

        let items = rawItems;
        const q = document.getElementById("clipview-search-input")?.value?.trim().toLowerCase();
        if (q) {
            items = items.filter(it => {
                const manifestNames = Array.isArray(it.file_manifest)
                    ? it.file_manifest.map(f => `${f.name || f.file_name || ""} ${f.mime_type || ""}`).join(" ")
                    : "";
                const t = `${it.text_content || ""} ${it.text || ""} ${it.preview || ""} ${it.preview_text || ""} ${it.source_device_name || ""} ${manifestNames}`;
                return t.toLowerCase().includes(q);
            });
        }

        if (badge) badge.textContent = `${items.length} Items`;
        if (items.length === 0) {
            emptyState?.classList.remove("d-none");
            return;
        }
        emptyState?.classList.add("d-none");

        const targetElig = getClipboardTargetEligibility();

        items.forEach(it => {
            const id = it.item_id || it.id || "";
            const rawType = String(it.content_type || it.type || "text").toLowerCase();
            const type = (rawType === "image" || rawType === "file" || rawType === "file_bundle") ? rawType : "text";
            const text = it.text_content || it.text || it.preview || it.preview_text || "";
            const source = it.source_device_name || it.source_device || "Device";
            const pinned = it.is_pinned !== undefined ? Boolean(it.is_pinned) : Boolean(it.pinned);
            const manifest = Array.isArray(it.file_manifest) ? it.file_manifest : [];
            const seqLabel = (it.seq !== undefined && it.seq !== null) ? `#${it.seq}` : "";
            const sizeLabel = formatBytes(it.size_bytes);
            const isExplicitUnavailable = it.available === false || it.is_available === false || it.complete === false;
            const isIncompleteFile = (type === "file" || type === "file_bundle") && (isExplicitUnavailable || manifest.length === 0);
            const isItemActionable = Boolean(id) && !isIncompleteFile;

            const card = document.createElement("div");
            card.className = "clipboard-card";
            card.dataset.itemType = type;
            card.dataset.itemId = id;

            let typeBadgeText = "Text";
            let typeBadgeCls = "chip-cyan";
            let bodyHtml = "";

            if (type === "image") {
                typeBadgeText = "Image";
                const dimInfo = (it.width && it.height) ? `${it.width}×${it.height}` : "";
                const mimeLabel = it.mime_type || "image/png";
                bodyHtml = `
                    <div class="clipboard-image-wrap flex items-center justify-center p-2" style="background-color: var(--snow-bg-nested); border-radius: var(--snow-radius-md); overflow: hidden; min-height: 96px;">
                        <img class="clipboard-preview-img" loading="lazy" src="/api/clipboard/image/${encodeURIComponent(id)}" alt="Clipboard Image Preview" style="max-height: 150px; max-width: 100%; object-fit: contain; border-radius: var(--snow-radius-sm);" />
                    </div>
                    <div class="clipboard-meta-row">
                        <span class="mono">${escapeHtml(mimeLabel)}</span>
                        ${dimInfo ? `<span>• ${escapeHtml(dimInfo)}</span>` : ""}
                        ${sizeLabel !== "--" ? `<span>• ${escapeHtml(sizeLabel)}</span>` : ""}
                    </div>
                `;
            } else if (type === "file") {
                typeBadgeText = "File";
                typeBadgeCls = "chip-emerald";
                const f0 = manifest[0] || {};
                const fname = f0.name || f0.file_name || text || "Unnamed file";
                const fmime = f0.mime_type || it.mime_type || "application/octet-stream";
                const fsize = formatBytes(f0.size_bytes ?? it.size_bytes);
                bodyHtml = `
                    <div class="clipboard-manifest-list">
                        <div class="clipboard-file-row">
                            <div class="flex items-center gap-2 min-w-0">
                                <svg class="svg-icon svg-icon-sm text-emerald" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>
                                <span class="clipboard-file-name" title="${escapeHtml(fname)}">${escapeHtml(fname)}</span>
                            </div>
                            <span class="chip chip-sm ${isIncompleteFile ? "chip-rose" : "chip-neutral"}">${isIncompleteFile ? "Unavailable" : escapeHtml(fsize)}</span>
                        </div>
                        <div class="clipboard-meta-row">
                            <span class="mono">${escapeHtml(fmime)}</span>
                            ${f0.sha256 ? `<span class="chip chip-sm chip-emerald">SHA-256 Verified</span>` : ""}
                        </div>
                    </div>
                `;
            } else if (type === "file_bundle") {
                const fileCount = Number(it.file_count || manifest.length || 0);
                typeBadgeText = `Bundle • ${fileCount} Files`;
                typeBadgeCls = isIncompleteFile ? "chip-amber" : "chip-emerald";
                const rowsHtml = manifest.slice(0, 5).map(entry => {
                    const en = entry.name || entry.file_name || "file";
                    const em = entry.mime_type || "file";
                    const es = formatBytes(entry.size_bytes);
                    return `
                        <div class="clipboard-file-row">
                            <div class="flex items-center gap-2 min-w-0">
                                <svg class="svg-icon svg-icon-sm text-cyan" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path></svg>
                                <span class="clipboard-file-name" title="${escapeHtml(en)}">${escapeHtml(en)}</span>
                            </div>
                            <span class="text-muted mono" style="flex-shrink:0;">${escapeHtml(em)} • ${escapeHtml(es)}</span>
                        </div>
                    `;
                }).join("");
                bodyHtml = `
                    <div class="clipboard-manifest-list">
                        ${rowsHtml || `<span class="text-xs text-rose">Bundle manifest unavailable or incomplete</span>`}
                        <div class="clipboard-meta-row">
                            <span>Total: ${escapeHtml(sizeLabel)}</span>
                            <span>• ${fileCount} file${fileCount === 1 ? "" : "s"}</span>
                            ${isIncompleteFile ? `<span class="chip chip-sm chip-rose">Incomplete</span>` : `<span class="chip chip-sm chip-emerald">SHA-256 Verified</span>`}
                        </div>
                    </div>
                `;
            } else {
                bodyHtml = `
                    <p class="text-xs text-secondary mono" style="white-space: pre-wrap; word-break: break-word; max-height: 140px; overflow-y: auto;">${escapeHtml(text)}</p>
                    <div class="clipboard-meta-row">
                        <span class="mono">${escapeHtml(it.mime_type || "text/plain")}</span>
                        ${sizeLabel !== "--" ? `<span>• ${escapeHtml(sizeLabel)}</span>` : ""}
                    </div>
                `;
            }

            const applyLabel = (type === "file" || type === "file_bundle") ? "Apply to PC" : "Apply / Copy";

            card.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-2 min-w-0">
                        <span class="chip chip-sm ${typeBadgeCls}">${escapeHtml(typeBadgeText)}</span>
                        <span class="text-xs text-muted truncate">${seqLabel ? `${escapeHtml(seqLabel)} • ` : ""}${escapeHtml(source)} • ${formatTimestamp(it.timestamp)}</span>
                    </div>
                    <div class="flex items-center gap-1">
                        ${pinned ? `<span class="chip chip-sm chip-emerald">Pinned</span>` : ""}
                        <button class="icon-btn btn-pin-clip" style="width: 26px; height: 26px;" title="${pinned ? "Unpin" : "Pin"}">
                            <svg class="svg-icon svg-icon-sm ${pinned ? "text-cyan" : ""}" viewBox="0 0 24 24"><line x1="12" x2="12" y1="17" y2="22"></line><path d="M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z"></path></svg>
                        </button>
                        <button class="icon-btn btn-del-clip text-rose" style="width: 26px; height: 26px;" title="Delete">
                            <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                        </button>
                    </div>
                </div>
                ${bodyHtml}
                <div class="flex items-center justify-between gap-2 pt-2" style="border-top: 1px solid var(--snow-border);">
                    <button class="btn btn-xs btn-primary btn-radius-md btn-copy-act" ${isItemActionable ? "" : "disabled"}>${applyLabel}</button>
                    <button class="btn btn-xs btn-tonal btn-radius-md btn-share-act" ${(isItemActionable && targetElig.eligible) ? "" : "disabled"} title="${escapeHtml(targetElig.reason)}">Send to Target</button>
                </div>
            `;
            const previewImg = card.querySelector("img.clipboard-preview-img");
            if (previewImg) {
                previewImg.addEventListener("error", () => {
                    const wrap = card.querySelector(".clipboard-image-wrap");
                    if (wrap) {
                        wrap.innerHTML = `<div class="flex items-center gap-2 text-xs text-muted" style="padding: 12px;"><svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><circle cx="8.5" cy="8.5" r="1.5"></circle><polyline points="21 15 16 10 5 21"></polyline></svg><span>Image preview unavailable</span></div>`;
                    }
                }, { once: true });
            }

            card.querySelector(".btn-copy-act").onclick = async (e) => {
                if (!isItemActionable) return;
                await withButtonLoading(e.currentTarget, "Applying...", async () => {
                    const applyRes = await apiRequest("/api/clipboard/buffer/apply", "POST", { item_id: id, target: "pc" });
                    if (applyRes && applyRes.success) {
                        if (type === "text" && navigator.clipboard && text) {
                            navigator.clipboard.writeText(text).catch(() => {});
                        }
                        showNotificationToast(
                            type === "file" || type === "file_bundle"
                                ? "Files committed and copied to PC clipboard!"
                                : "Applied to PC clipboard!",
                            "success"
                        );
                    } else {
                        showNotificationToast(applyRes?.error || "Failed applying item to PC", "error");
                    }
                });
            };
            card.querySelector(".btn-share-act").onclick = async (e) => {
                const elig = getClipboardTargetEligibility();
                if (!elig.eligible) {
                    showNotificationToast(elig.reason, "warning");
                    return;
                }
                await withButtonLoading(e.currentTarget, "Sending...", async () => {
                    const pushRes = await apiRequest("/api/clipboard/buffer/apply", "POST", { item_id: id, target: elig.targetId });
                    if (pushRes && pushRes.success) {
                        showNotificationToast("Delivered clipboard entry to target device!", "success");
                    } else {
                        showNotificationToast(pushRes?.error || "Failed sending clipboard entry to target", "error");
                    }
                });
            };
            card.querySelector(".btn-pin-clip").onclick = async (e) => {
                await withButtonLoading(e.currentTarget, "", async () => {
                    const action = pinned ? "/api/clipboard/buffer/unpin" : "/api/clipboard/buffer/pin";
                    const pRes = await apiRequest(action, "POST", { item_id: id });
                    if (pRes && pRes.success) {
                        await loadClipboardItems();
                    } else {
                        showNotificationToast(pRes?.error || "Unable to update pin state", "error");
                    }
                });
            };
            card.querySelector(".btn-del-clip").onclick = async (e) => {
                await withButtonLoading(e.currentTarget, "", async () => {
                    const dRes = await apiRequest("/api/clipboard/buffer/delete", "POST", { item_id: id });
                    if (dRes && dRes.success) {
                        await loadClipboardItems();
                    } else {
                        showNotificationToast(dRes?.error || "Unable to delete clipboard item", "error");
                    }
                });
            };

            container.appendChild(card);
        });
    }

    // =========================================================================
    // 10. View 5: AI & Settings
    // =========================================================================

    function clearRevealedRecoveryKey() {
        const revealBox = document.getElementById("recovery-key-reveal-box");
        const secretOut = document.getElementById("recovery-key-secret-output");
        const copyBtn = document.getElementById("btn-recovery-copy-manual");
        const revealBtn = document.getElementById("btn-recovery-reveal-confirm");
        if (secretOut) secretOut.textContent = "";
        revealBox?.classList.add("d-none");
        copyBtn?.classList.add("d-none");
        revealBtn?.classList.remove("d-none");
    }

    function initAiSettingsView() {
        document.getElementById("btn-mcp-test-local")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Testing...", async () => {
                const res = await apiRequest("/api/mcp/test-local", "POST", {});
                if (res && res.success) {
                    showNotificationToast(`All ${res.tools_count || 70} FastMCP tools verified! (${res.latency_ms?.toFixed(1) || "OK"} ms)`, "success");
                } else {
                    showNotificationToast(res?.error || "MCP self-test failed", "error");
                }
            });
        });

        const hostMappings = [
            { id: "btn-setup-claude", host: "claude" },
            { id: "btn-setup-chatgpt", host: "chatgpt" },
            { id: "btn-setup-gemini", host: "gemini" },
            { id: "btn-setup-antigravity", host: "antigravity" },
        ];
        hostMappings.forEach(({ id, host }) => {
            document.getElementById(id)?.addEventListener("click", async (e) => {
                await withButtonLoading(e.currentTarget, "Configuring...", async () => {
                    const res = await apiRequest("/api/mcp/setup", "POST", { host });
                    if (res && res.success) {
                        showNotificationToast(`Configured ${host} successfully!`, "success");
                    } else {
                        showNotificationToast(res?.error || `Failed configuring ${host}.`, "error");
                    }
                    await loadAiHostStatus();
                });
            });
        });

        // Top-Level Remote AI Link Toggle (ON by default)
        const chkMcpTunnel = document.getElementById("chk-mcp-tunnel-toggle");
        chkMcpTunnel?.addEventListener("change", async () => {
            chkMcpTunnel.disabled = true;
            try {
                if (chkMcpTunnel.checked) {
                    const provider = document.getElementById("mcp-tunnel-provider")?.value || "render";
                    const domain = document.getElementById("mcp-tunnel-permanent-input")?.value.trim() || undefined;
                    const payload = { provider };
                    if (domain) payload.custom_url = domain;
                    const res = await apiRequest("/api/mcp/tunnel/start", "POST", payload, { timeoutMs: 15000 });
                    if (res && res.success) {
                        showNotificationToast("Remote AI Link active!", "success");
                    } else {
                        showNotificationToast(res?.error || "Remote AI Link waiting on Render Hub", "warning");
                    }
                } else {
                    const res = await apiRequest("/api/mcp/tunnel/stop", "POST", {});
                    if (res && res.success) {
                        showNotificationToast("Remote AI Link turned off.", "info");
                    } else {
                        chkMcpTunnel.checked = true;
                        showNotificationToast(res?.error || "Failed stopping Remote AI Link", "error");
                    }
                }
                await loadAiTunnelStatus();
            } finally {
                chkMcpTunnel.disabled = false;
            }
        });

        document.getElementById("btn-mcp-copy-url")?.addEventListener("click", () => {
            const inp = document.getElementById("mcp-tunnel-url-display");
            const activeUrl = inp ? inp.value.trim() : "";
            if (activeUrl) {
                navigator.clipboard?.writeText(activeUrl).catch(() => {});
                showNotificationToast("Copied Remote AI Link!", "success");
            } else {
                showNotificationToast("Remote AI Link URL is not ready yet.", "warning");
            }
        });

        document.getElementById("btn-refresh-oauth-clients")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Refreshing...", loadAuthorizedOAuthClients);
        });

        document.getElementById("btn-revoke-all-oauth-clients")?.addEventListener("click", () => {
            openOAuthRevokeAllConfirmModal();
        });

        // Recovery Modals Openers
        document.getElementById("btn-recovery-open-export")?.addEventListener("click", () => {
            clearRevealedRecoveryKey();
            document.getElementById("recovery-key-modal")?.classList.remove("d-none");
        });
        document.getElementById("btn-recovery-open-backup")?.addEventListener("click", () => {
            const passInp = document.getElementById("recovery-backup-passphrase");
            if (passInp) passInp.value = "";
            document.getElementById("recovery-backup-modal")?.classList.remove("d-none");
        });
        document.getElementById("btn-recovery-open-restore")?.addEventListener("click", () => {
            const inp = document.getElementById("recovery-restore-input");
            const pass = document.getElementById("recovery-restore-passphrase");
            const chk = document.getElementById("chk-recovery-restore-confirm");
            if (inp) inp.value = "";
            if (pass) pass.value = "";
            if (chk) chk.checked = false;
            document.getElementById("recovery-restore-modal")?.classList.remove("d-none");
        });

        document.getElementById("btn-mcp-tunnel-save")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Saving...", async () => {
                const provider = document.getElementById("mcp-tunnel-provider")?.value || "render";
                const domain = document.getElementById("mcp-tunnel-permanent-input")?.value.trim() || "";
                const tokenInp = document.getElementById("mcp-tunnel-token-input");
                const rawToken = tokenInp ? tokenInp.value.trim() : "";

                if (provider === "render") {
                    const hubRes = await apiRequest("/api/settings/hub", "POST", { default_hub_url: domain });
                    if (!hubRes || !hubRes.success) {
                        showNotificationToast(hubRes?.error || "Invalid Hub URL", "error");
                        return;
                    }
                }

                const payload = {
                    provider,
                    mcp_public_url: provider === "render" ? null : (domain || null),
                    default_hub_url: provider === "render" ? (domain || null) : undefined,
                };
                if (rawToken && !rawToken.includes("***") && rawToken !== "[REDACTED]") {
                    if (provider === "render") {
                        payload.relay_ticket = rawToken;
                    } else {
                        payload.mcp_cloudflare_token = rawToken;
                    }
                }
                const res = await apiRequest("/api/mcp/tunnel/config", "POST", payload);
                if (res && res.success) {
                    if (tokenInp) tokenInp.value = "";
                    showNotificationToast("Saved tunnel override configuration.", "success");
                    await loadAiTunnelStatus();
                } else {
                    showNotificationToast(res?.error || "Failed saving tunnel configuration", "error");
                }
            });
        });

        document.getElementById("btn-mcp-tunnel-token-clear")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Clearing...", async () => {
                const res = await apiRequest("/api/mcp/tunnel/config", "POST", {
                    mcp_cloudflare_token: null,
                    cloudflare_token: null,
                    relay_ticket: null,
                });
                if (res && res.success) {
                    const tokenInp = document.getElementById("mcp-tunnel-token-input");
                    if (tokenInp) tokenInp.value = "";
                    showNotificationToast("Cleared persisted tunnel token.", "info");
                    await loadAiTunnelStatus();
                } else {
                    showNotificationToast(res?.error || "Failed clearing tunnel token", "error");
                }
            });
        });

        const qrModal = document.getElementById("mcp-qr-modal");
        document.getElementById("btn-mcp-tunnel-show-qr")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Loading...", async () => {
                const res = await apiRequest("/api/mcp/tunnel/qr");
                const container = document.getElementById("mcp-qr-svg-container");
                if (res && res.success && res.svg && qrModal) {
                    if (container) {
                        container.classList.add("qr-active");
                        container.innerHTML = res.svg;
                    }
                    document.getElementById("mcp-qr-link-input").value = res.url || "";
                    qrModal.classList.remove("d-none");
                } else {
                    if (container) {
                        container.classList.remove("qr-active");
                        container.innerHTML = `<span class="text-xs text-muted text-center">No active QR</span>`;
                    }
                    showNotificationToast(res?.error || "Remote AI Link QR unavailable.", "warning");
                }
            });
        });
        document.getElementById("btn-close-mcp-qr")?.addEventListener("click", () => qrModal?.classList.add("d-none"));
        document.getElementById("btn-mcp-modal-copy")?.addEventListener("click", () => {
            const inp = document.getElementById("mcp-qr-link-input");
            if (inp && inp.value) {
                navigator.clipboard?.writeText(inp.value).catch(() => {});
                showNotificationToast("Copied MCP link!", "success");
            }
        });

        // Diagnostics & Owner IPC Secret
        document.getElementById("btn-copy-diag-snow-id")?.addEventListener("click", () => {
            const val = document.getElementById("diag-my-snow-id")?.textContent?.trim() || "";
            if (val && val !== "--") {
                navigator.clipboard?.writeText(val).catch(() => {});
                showNotificationToast("Copied My SNOW ID!", "success");
            }
        });
        document.getElementById("btn-copy-diag-network-id")?.addEventListener("click", () => {
            const val = document.getElementById("diag-my-network-id")?.textContent?.trim() || "";
            if (val && val !== "--") {
                navigator.clipboard?.writeText(val).catch(() => {});
                showNotificationToast("Copied My Network ID!", "success");
            }
        });

        document.getElementById("btn-ipc-secret-toggle")?.addEventListener("click", async () => {
            const inp = document.getElementById("diag-ipc-secret-value");
            const btn = document.getElementById("btn-ipc-secret-toggle");
            if (revealedIpcSecret) {
                clearRevealedIpcSecret();
                return;
            }
            if (btn) btn.disabled = true;
            try {
                const res = await apiRequest("/api/system/ipc-secret");
                if (res && res.success && res.ipc_secret) {
                    revealedIpcSecret = res.ipc_secret;
                    if (inp) {
                        inp.type = "text";
                        inp.value = revealedIpcSecret;
                    }
                    if (btn) btn.textContent = "Hide";
                } else {
                    showNotificationToast(res?.error || "Unable to fetch IPC secret", "error");
                }
            } finally {
                if (btn) btn.disabled = false;
            }
        });
        document.getElementById("btn-ipc-secret-copy")?.addEventListener("click", async () => {
            let secretToCopy = revealedIpcSecret;
            if (!secretToCopy) {
                const res = await apiRequest("/api/system/ipc-secret");
                if (res && res.success && res.ipc_secret) {
                    secretToCopy = res.ipc_secret;
                } else {
                    showNotificationToast(res?.error || "Unable to fetch IPC secret", "error");
                    return;
                }
            }
            if (navigator.clipboard && secretToCopy) {
                navigator.clipboard.writeText(secretToCopy).catch(() => {});
                showNotificationToast("Copied IPC Secret to clipboard!", "success");
            }
            secretToCopy = "";
        });
        window.addEventListener("beforeunload", clearRevealedIpcSecret);

        document.getElementById("btn-diag-update-check")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Checking...", async () => {
                const banner = document.getElementById("update-status-banner");
                const applyBtn = document.getElementById("btn-diag-update-apply");
                const res = await apiRequest("/api/system/update-check");
                if (res && res.success && (res.available || res.update_available)) {
                    pendingUpdateMeta = res;
                    if (banner) {
                        banner.textContent = `Update v${res.latest_version} available (${res.update_type})`;
                        banner.classList.remove("d-none");
                    }
                    applyBtn?.classList.remove("d-none");
                    showNotificationToast(`Update v${res.latest_version} available!`, "success");
                } else {
                    pendingUpdateMeta = null;
                    applyBtn?.classList.add("d-none");
                    if (banner) {
                        banner.textContent = res && res.success
                            ? `Current version ${res?.current_version || "7.1.1"} is up to date.`
                            : (res?.error || "Update check failed.");
                        banner.classList.remove("d-none");
                    }
                    showNotificationToast(res && res.success ? "SNOW is up to date." : (res?.error || "Update check failed"), res && res.success ? "info" : "error");
                }
            });
        });
        document.getElementById("btn-diag-update-apply")?.addEventListener("click", async (e) => {
            if (!pendingUpdateMeta) return;
            await withButtonLoading(e.currentTarget, "Applying...", async () => {
                const res = await apiRequest("/api/system/update-apply", "POST", {
                    update_type: pendingUpdateMeta.update_type,
                    url: pendingUpdateMeta.url,
                    sha256: pendingUpdateMeta.sha256,
                });
                if (res && res.success) {
                    showNotificationToast(res.message || "Update applied!", "success");
                    setTimeout(() => window.location.reload(), 1200);
                } else {
                    showNotificationToast(res?.error || "Update failed", "error");
                }
            });
        });
        document.getElementById("btn-diag-reset-override")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Resetting...", async () => {
                const res = await apiRequest("/api/web-ui/reset-override", "POST", {});
                if (res && res.success) {
                    showNotificationToast("Reset to bundled Web UI. Reloading...", "info");
                    setTimeout(() => window.location.reload(), 900);
                } else {
                    showNotificationToast(res?.error || "Reset failed", "error");
                }
            });
        });
    }

    async function loadAiSettingsView() {
        await Promise.all([
            loadAiHostStatus(),
            loadAiTunnelStatus(),
            loadRelayTunnelStatus(),
            loadApprovals(),
            loadAuthorizedOAuthClients(),
        ]);
    }

    async function loadAuthorizedOAuthClients() {
        const container = document.getElementById("oauth-clients-list-container");
        const emptyState = document.getElementById("oauth-clients-empty-state");
        const badge = document.getElementById("oauth-clients-count-badge");
        const btnRevokeAll = document.getElementById("btn-revoke-all-oauth-clients");
        const res = await apiRequest("/api/mcp/oauth/clients");
        const clients = (res && res.success && Array.isArray(res.clients)) ? res.clients : [];

        if (badge) badge.textContent = String(clients.length);
        if (btnRevokeAll) btnRevokeAll.classList.toggle("d-none", clients.length === 0);
        if (!container) return;
        container.innerHTML = "";
        if (clients.length === 0) {
            emptyState?.classList.remove("d-none");
            return;
        }
        emptyState?.classList.add("d-none");

        clients.forEach(c => {
            const row = document.createElement("div");
            row.className = "notif-card";
            const cid = String(c.client_id || "");
            const cname = String(c.client_name || cid || "AI Client");
            const scopeStr = String(c.scope || "snow:mcp");
            const tokCnt = Number(c.active_token_count || 0);
            row.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-bold text-primary truncate">${escapeHtml(cname)}</span>
                    <span class="chip chip-sm ${tokCnt > 0 ? "chip-emerald" : "chip-neutral"}">${tokCnt} active token${tokCnt === 1 ? "" : "s"}</span>
                </div>
                <span class="text-xs text-muted mono truncate">${escapeHtml(scopeStr)} • ${escapeHtml(cid)}</span>
                <div class="flex justify-end mt-1">
                    <button class="btn btn-xs btn-danger btn-radius-md btn-revoke-oauth-client" type="button">Revoke</button>
                </div>
            `;
            row.querySelector(".btn-revoke-oauth-client").onclick = () => {
                openOAuthRevokeConfirmModal(cid, cname);
            };
            container.appendChild(row);
        });
    }

    async function loadAiHostStatus() {
        const res = await apiRequest("/api/mcp-gateway/status");
        if (res && res.success && res.data && Array.isArray(res.data.ai_hosts)) {
            res.data.ai_hosts.forEach(h => {
                const badge = document.getElementById(`badge-status-${h.host}`);
                if (badge) {
                    badge.textContent = h.is_configured ? "Configured" : "Ready";
                    badge.className = h.is_configured ? "chip chip-sm chip-emerald" : "chip chip-sm chip-neutral";
                }
            });
        }
    }

    async function loadAiTunnelStatus() {
        const [statusRes, cfgRes, hubRes, devIdRes] = await Promise.all([
            apiRequest("/api/mcp/tunnel/status"),
            apiRequest("/api/mcp/tunnel/config"),
            apiRequest("/api/settings/hub"),
            apiRequest("/api/identity/device"),
        ]);
        const statusBadge = document.getElementById("mcp-tunnel-status");
        const detailEl = document.getElementById("mcp-tunnel-detail");
        const chkTunnel = document.getElementById("chk-mcp-tunnel-toggle");
        const btnCopy = document.getElementById("btn-mcp-copy-url");
        const btnShowQr = document.getElementById("btn-mcp-tunnel-show-qr");
        const urlInput = document.getElementById("mcp-tunnel-url-display");
        const providerSel = document.getElementById("mcp-tunnel-provider");
        const permUrlInput = document.getElementById("mcp-tunnel-permanent-input");
        const tokenStatusBadge = document.getElementById("mcp-tunnel-token-status");

        const cfg = cfgRes?.config || {};
        const selectedProvider = cfg.provider || "render";
        if (providerSel) providerSel.value = selectedProvider;
        if (devIdRes?.snow_id) canonicalSnowId = devIdRes.snow_id;
        const diagSnowEl = document.getElementById("diag-my-snow-id");
        const diagNetEl = document.getElementById("diag-my-network-id");
        if (diagSnowEl) diagSnowEl.textContent = canonicalSnowId || "--";
        if (diagNetEl) diagNetEl.textContent = activeMeshNetworkFormed && activeMeshNetworkId ? activeMeshNetworkId : "Standalone";

        const statusOk = Boolean(statusRes && statusRes.success);
        const configuredRenderRoute = (statusOk ? statusRes.configured_render_url : "") || devIdRes?.permanent_mcp_url || "";
        const isPrefEnabled = Boolean(statusOk && statusRes.enabled === true);
        const isActive = Boolean(statusOk && statusRes.active === true);
        const isReconnecting = Boolean(statusOk && statusRes.reconnecting === true);
        const lastError = statusOk && statusRes.last_error ? String(statusRes.last_error).trim() : "";
        const rawPublic = statusOk ? (statusRes.mcp_endpoint || statusRes.public_url) : "";
        const activeEndpointPreview = (isActive && rawPublic)
            ? (statusRes.mcp_endpoint || `${String(statusRes.public_url).replace(/\/$/, "")}/mcp`)
            : configuredRenderRoute;

        if (chkTunnel) {
            chkTunnel.checked = isPrefEnabled;
        }
        if (permUrlInput && document.activeElement !== permUrlInput) {
            permUrlInput.value = cfg.default_hub_url || cfg.mcp_public_url || cfg.public_url || "";
        }
        if (tokenStatusBadge) {
            const maskedToken = cfg.mcp_cloudflare_token || cfg.cloudflare_token || cfg.relay_ticket || "";
            if (maskedToken) {
                tokenStatusBadge.textContent = `Configured: ${maskedToken}`;
                tokenStatusBadge.className = "chip chip-sm chip-emerald mono";
            } else {
                tokenStatusBadge.textContent = "No Token Saved";
                tokenStatusBadge.className = "chip chip-sm chip-neutral";
            }
        }

        if (isActive) {
            if (statusBadge) {
                statusBadge.textContent = "Active • 70 Tools Ready";
                statusBadge.className = "chip chip-emerald";
            }
            if (detailEl) {
                detailEl.textContent = activeEndpointPreview
                    ? `Connected via Render Hub (${activeEndpointPreview})`
                    : "Connected to Render Hub.";
            }
        } else if (isPrefEnabled) {
            if (statusBadge) {
                statusBadge.textContent = lastError
                    ? "Reconnecting"
                    : (isReconnecting ? "Connecting..." : "Starting...");
                statusBadge.className = "chip chip-amber";
            }
            if (detailEl) {
                detailEl.textContent = lastError
                    ? `Retrying Render Hub connection (${lastError})`
                    : (isReconnecting ? "Connecting to Render Hub..." : "Starting Remote AI Link...");
            }
        } else {
            if (statusBadge) {
                statusBadge.textContent = "Off";
                statusBadge.className = "chip chip-neutral";
            }
            if (detailEl) {
                detailEl.textContent = lastError
                    ? `Remote AI Link off (${lastError})`
                    : "Remote AI Link is off.";
            }
        }

        if (urlInput) {
            urlInput.value = activeEndpointPreview || "";
            urlInput.placeholder = configuredRenderRoute || "https://snow-relay.onrender.com/u/SNW-.../mcp";
        }
        if (btnCopy) btnCopy.disabled = !activeEndpointPreview;
        if (btnShowQr) btnShowQr.disabled = !activeEndpointPreview;
    }

    async function loadApprovals() {
        const container = document.getElementById("approvals-list-container");
        const emptyState = document.getElementById("approvals-empty-state");
        const badge = document.getElementById("approvals-count-badge");
        const topbarBadge = document.getElementById("topbar-approvals-badge");

        const [capRes, oauthRes, memberPropRes] = await Promise.all([
            apiRequest("/api/approvals"),
            apiRequest("/api/mcp/oauth/pending"),
            apiRequest("/api/network/proposals"),
        ]);

        const capApprovals = capRes?.requests || capRes?.approvals || capRes?.pending || [];
        const oauthPending = (oauthRes && Array.isArray(oauthRes.pending)) ? oauthRes.pending : [];
        const memberPending = (memberPropRes && Array.isArray(memberPropRes.proposals)) ? memberPropRes.proposals : [];
        const total = capApprovals.length + oauthPending.length + memberPending.length;

        if (badge) badge.textContent = `${total} Pending`;
        if (topbarBadge) {
            topbarBadge.textContent = String(total);
            topbarBadge.classList.toggle("d-none", total === 0);
        }

        if (!container) return;
        container.innerHTML = "";
        if (total === 0) {
            emptyState?.classList.remove("d-none");
            return;
        }
        emptyState?.classList.add("d-none");

        // Render Capability Approvals
        capApprovals.forEach(appr => {
            const reqId = appr.request_id || appr.id;
            const remSec = appr.time_remaining_seconds !== undefined ? Math.max(0, Math.round(Number(appr.time_remaining_seconds))) : null;
            const card = document.createElement("div");
            card.className = "notif-card";
            card.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-bold text-primary truncate">${escapeHtml(appr.principal || appr.client_name || "AI Assistant")}</span>
                    <span class="chip chip-sm chip-amber">${escapeHtml(appr.risk_level || "CONFIRM")}${remSec !== null ? ` • ${remSec}s` : ""}</span>
                </div>
                <span class="text-xs text-secondary">${escapeHtml(appr.action || appr.tool_name || "Execute capability")} • ${escapeHtml(appr.target_device || "Device")}</span>
                <div class="flex gap-2 mt-1">
                    <button class="btn btn-xs btn-primary btn-appr-accept w-full">Approve</button>
                    <button class="btn btn-xs btn-danger btn-appr-deny w-full">Deny</button>
                </div>
            `;
            card.querySelector(".btn-appr-accept").onclick = async () => {
                await apiRequest("/api/approvals/resolve", "POST", { request_id: reqId, decision: "approve", status: "APPROVED" });
                showNotificationToast("Capability approved.", "success");
                loadApprovals();
            };
            card.querySelector(".btn-appr-deny").onclick = async () => {
                await apiRequest("/api/approvals/resolve", "POST", { request_id: reqId, decision: "deny", status: "REJECTED" });
                showNotificationToast("Capability denied.", "warning");
                loadApprovals();
            };
            container.appendChild(card);
        });

        // Render OAuth 2.1 Approvals
        oauthPending.forEach(oa => {
            const card = document.createElement("div");
            card.className = "notif-card";
            card.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-bold text-primary truncate">${escapeHtml(oa.client_name || oa.client_id || "Remote AI Client")}</span>
                    <span class="chip chip-sm chip-cyan">OAuth 2.1</span>
                </div>
                <span class="text-xs text-secondary">Requested scope: ${escapeHtml(oa.scope || "snow:mcp")}</span>
                <div class="flex gap-2 mt-1">
                    <button class="btn btn-xs btn-primary btn-oa-approve w-full">Approve</button>
                    <button class="btn btn-xs btn-danger btn-oa-reject w-full">Reject</button>
                </div>
            `;
            card.querySelector(".btn-oa-approve").onclick = async () => {
                await apiRequest("/api/mcp/oauth/approve", "POST", { request_id: oa.request_id });
                showNotificationToast("OAuth client authorized.", "success");
                loadApprovals();
            };
            card.querySelector(".btn-oa-reject").onclick = async () => {
                await apiRequest("/api/mcp/oauth/reject", "POST", { request_id: oa.request_id });
                showNotificationToast("OAuth client rejected.", "warning");
                loadApprovals();
            };
            container.appendChild(card);
        });

        // Render Multi-Network Membership Consent Proposals
        memberPending.forEach(prop => {
            const propId = String(prop.proposal_id || "");
            const netName = prop.network_name || prop.target_network_id || "SNOW Network";
            const candName = prop.candidate_device_name || prop.candidate_device_id || "Peer";
            const candSnow = prop.candidate_snow_id ? ` (${prop.candidate_snow_id})` : "";
            const sponsor = prop.sponsor_device_id || "Member";
            const actionLabel = prop.action_type === "invite_peers"
                ? "Peer Invite"
                : (prop.action_type === "form_network"
                    ? "New Network Consent"
                    : (prop.action_type === "merge_networks" ? "Merge Networks Consent" : "Network Join Request"));
            const card = document.createElement("div");
            card.className = "notif-card";
            card.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-bold text-primary truncate">${escapeHtml(netName)}</span>
                    <span class="chip chip-sm chip-amber">${escapeHtml(actionLabel)}</span>
                </div>
                <span class="text-xs text-secondary">Candidate: <strong>${escapeHtml(candName)}</strong>${escapeHtml(candSnow)}</span>
                <span class="text-xs text-muted">Sponsor: ${escapeHtml(sponsor)} • Per-Member Consent</span>
                <div class="flex gap-2 mt-1">
                    <button class="btn btn-xs btn-primary btn-nmp-approve w-full">Approve</button>
                    <button class="btn btn-xs btn-danger btn-nmp-deny w-full">Deny</button>
                </div>
            `;
            card.querySelector(".btn-nmp-approve").onclick = async () => {
                const res = await apiRequest("/api/network/proposals/vote", "POST", { proposal_id: propId, decision: "approve" });
                if (res && res.success) {
                    const st = String(res.proposal?.status || "");
                    const toastMsg = st === "APPROVED_FULL"
                        ? `Approved! ${candName} joined ${netName}.`
                        : (st === "APPROVED_SUBSET"
                            ? `Partial consent formed overlapping network ${res.proposal?.resulting_network_id || ""}.`
                            : "Vote recorded; waiting for remaining member votes.");
                    showNotificationToast(toastMsg, "success");
                } else {
                    showNotificationToast(res?.error || "Failed recording network vote", "error");
                }
                loadApprovals();
                refreshAllData();
            };
            card.querySelector(".btn-nmp-deny").onclick = async () => {
                const res = await apiRequest("/api/network/proposals/vote", "POST", { proposal_id: propId, decision: "reject" });
                if (res && res.success) {
                    showNotificationToast("Network admission vote recorded (rejected).", "info");
                } else {
                    showNotificationToast(res?.error || "Failed rejecting network proposal", "error");
                }
                loadApprovals();
                refreshAllData();
            };
            container.appendChild(card);
        });
    }

    function formatActivityEvent(ev) {
        const rawAction = String(ev.capability || ev.action || ev.event_type || "activity").trim();
        const key = rawAction.toLowerCase().replace(/^snow_/, "");
        const actionLabels = {
            "desktop_status": "Checked Windows PC status and telemetry",
            "windows_system_info": "Checked Windows PC system information",
            "windows_battery": "Checked Windows battery status",
            "windows_launch_app": "Launched allowlisted Windows application",
            "desktop_app_launch": "Launched Windows application",
            "windows_file_list": "Listed authorized Windows folder",
            "desktop_file_list": "Listed authorized Windows folder",
            "windows_file_read": "Read file from authorized Windows directory",
            "windows_file_write": "Wrote file to authorized Windows directory",
            "windows_terminal_exec": "Executed Windows terminal command",
            "desktop_exec": "Executed Windows terminal command",
            "windows_clipboard_get": "Read Windows clipboard",
            "windows_clipboard_set": "Updated Windows clipboard",
            "desktop_clipboard_set": "Updated Windows clipboard",
            "clipboard_buffer_add": "Saved item to shared clipboard buffer",
            "clipboard_buffer_pin": "Pinned shared clipboard item",
            "clipboard_buffer_unpin": "Unpinned shared clipboard item",
            "clipboard_buffer_delete": "Deleted shared clipboard item",
            "clipboard_buffer_clear": "Cleared shared clipboard buffer",
            "clipboard_buffer_apply": "Applied shared clipboard item to device",
            "media_control": "Adjusted media playback or volume",
            "windows_media_control": "Adjusted Windows media playback or volume",
            "share_link": "Shared link or note to device",
            "windows_share_link": "Opened shared link on Windows",
            "youtube_play": "Opened YouTube playback or search",
            "web_open": "Opened URL in browser",
            "windows_list_windows": "Listed open Windows desktop windows",
            "windows_focus_window": "Focused a Windows desktop window",
            "system_volume_set": "Set system audio volume",
            "federation_peers": "Listed federation peers and grants",
            "android_screenshot": "Captured Android screen",
            "android_camera_capture": "Captured Android camera photo",
            "android_ring": "Triggered Find My Phone ringer",
            "android_file_list": "Listed Android device files",
            "android_file_send": "Sent file to Android device",
            "android_file_receive": "Downloaded file from Android device",
            "android_apps_launch": "Launched Android application",
            "pair_success": "Paired trusted device",
            "auth_success": "Authenticated device session",
            "auth_failed": "Blocked invalid authentication attempt",
            "system_pause": "Paused SNOW background automation",
            "system_resume": "Resumed SNOW background automation",
        };
        const title = actionLabels[key] || rawAction.replace(/[._-]+/g, " ").replace(/\b\w/g, c => c.toUpperCase());

        const rawPrincipal = String(ev.principal || ev.actor || "").toUpperCase();
        const principalLabel = rawPrincipal.includes("OWNER")
            ? "Owner"
            : (rawPrincipal.includes("AI") || rawPrincipal.includes("MCP") ? "AI Assistant" : (ev.principal || "System"));

        const rawOutcome = String(ev.outcome || ev.status || "OK").toUpperCase();
        const outcomeLabel = (rawOutcome === "OK" || rawOutcome === "SUCCESS" || rawOutcome === "ALLOWED")
            ? "Completed"
            : (rawOutcome.includes("DENIED") || rawOutcome.includes("BLOCK") || rawOutcome.includes("REJECT") ? "Blocked" : rawOutcome);

        const targetPart = ev.target_device ? ` on ${ev.target_device}` : "";
        return {
            title,
            subtitle: `${principalLabel}${targetPart} • ${outcomeLabel}`,
        };
    }

    async function loadActivityTimeline() {
        const container = document.getElementById("activity-timeline-container");
        const res = await apiRequest("/api/activity?limit=25");
        const events = res?.events || res?.records || res?.activities || [];

        if (!container) return;
        container.innerHTML = "";
        if (!res || !res.success) {
            container.innerHTML = `<span class="text-xs text-muted">Activity history unavailable while Core is offline.</span>`;
            return;
        }
        if (events.length === 0) {
            container.innerHTML = `<span class="text-xs text-muted">No recorded audit events yet.</span>`;
            return;
        }

        events.slice(0, 15).forEach(ev => {
            const fmt = formatActivityEvent(ev);
            const row = document.createElement("div");
            row.className = "flex items-center justify-between gap-2 text-xs p-2";
            row.style.background = "var(--snow-bg-elevated)";
            row.style.borderRadius = "var(--snow-radius-sm)";
            row.innerHTML = `
                <div class="flex flex-col min-w-0">
                    <span class="font-medium text-primary truncate">${escapeHtml(fmt.title)}</span>
                    <span class="text-muted truncate">${escapeHtml(fmt.subtitle)}</span>
                </div>
                <span class="text-muted mono" style="flex-shrink:0;">${escapeHtml(formatTimestamp(ev.timestamp))}</span>
            `;
            container.appendChild(row);
        });
    }

    // =========================================================================
    // 11. Command Palette (Ctrl+K)
    // =========================================================================

    function initCommandPalette() {
        const overlay = document.getElementById("command-palette-overlay");
        const trigger = document.getElementById("btn-topbar-command-palette");
        const input = document.getElementById("command-palette-input");
        const results = document.getElementById("command-palette-results");

        function openPalette() {
            if (overlay && input) {
                overlay.classList.remove("d-none");
                input.value = "";
                filterResults("");
                input.focus();
            }
        }
        function closePalette() {
            overlay?.classList.add("d-none");
        }

        if (trigger) trigger.onclick = openPalette;

        window.addEventListener("keydown", (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
                const tag = document.activeElement ? document.activeElement.tagName.toLowerCase() : "";
                if (tag !== "input" && tag !== "textarea") {
                    e.preventDefault();
                    openPalette();
                }
            } else if (e.key === "Escape") {
                closePalette();
                document.getElementById("connect-modal")?.classList.add("d-none");
                document.getElementById("poweroff-modal")?.classList.add("d-none");
                document.getElementById("media-preview-modal")?.classList.add("d-none");
                document.getElementById("notif-reply-modal")?.classList.add("d-none");
                document.getElementById("share-link-modal")?.classList.add("d-none");
                document.getElementById("mcp-qr-modal")?.classList.add("d-none");
                document.getElementById("oauth-revoke-modal")?.classList.add("d-none");
                document.getElementById("network-merge-decision-modal")?.classList.add("d-none");
                document.getElementById("recovery-key-modal")?.classList.add("d-none");
                document.getElementById("recovery-backup-modal")?.classList.add("d-none");
                document.getElementById("recovery-restore-modal")?.classList.add("d-none");
                clearRevealedRecoveryKey();
                document.getElementById("device-island-container")?.classList.add("d-none");
            }
        });

        overlay?.addEventListener("click", (e) => {
            if (e.target === overlay) closePalette();
        });

        function filterResults(q) {
            results?.querySelectorAll(".palette-item").forEach(it => {
                it.style.display = (!q || it.textContent.toLowerCase().includes(q)) ? "flex" : "none";
            });
        }

        input?.addEventListener("input", () => filterResults(input.value.trim().toLowerCase()));

        results?.querySelectorAll(".palette-item").forEach(it => {
            it.onclick = async () => {
                const action = it.getAttribute("data-action");
                closePalette();
                if (action === "nav-overview") switchTab("overview");
                else if (action === "nav-devices") switchTab("devices");
                else if (action === "nav-files") switchTab("files");
                else if (action === "nav-clipboard") switchTab("clipboard");
                else if (action === "nav-settings") switchTab("settings");
                else if (action === "act-ring") triggerRingPhone();
                else if (action === "act-capture-phone") triggerScreenCapture();
                else if (action === "act-capture-workflow") {
                    showNotificationToast("Running capture_pc_to_phone workflow...", "info");
                    await apiRequest("/api/workflows/run", "POST", { workflow_id: "capture_pc_to_phone" });
                } else if (action === "act-sync-clip") {
                    await apiRequest("/api/clipboard/sync", "POST", { direction: "both" });
                    showNotificationToast("Clipboard synchronized.", "success");
                }
            };
        });
    }

    // =========================================================================
    // 12. Global Modals (Connect, Peer Host, Share/Add Note, Media, Reply)
    // =========================================================================

    let pendingOAuthRevokeClient = null;

    function openOAuthRevokeConfirmModal(clientId, clientName) {
        pendingOAuthRevokeClient = { clientId, clientName, revokeAll: false };
        const modal = document.getElementById("oauth-revoke-modal");
        const msgEl = document.getElementById("oauth-revoke-message");
        if (msgEl) {
            msgEl.textContent = `Revoking ${clientName} (${clientId}) immediately invalidates all issued access tokens, refresh tokens, and token families.`;
        }
        modal?.classList.remove("d-none");
    }

    function openOAuthRevokeAllConfirmModal() {
        pendingOAuthRevokeClient = { revokeAll: true };
        const modal = document.getElementById("oauth-revoke-modal");
        const msgEl = document.getElementById("oauth-revoke-message");
        if (msgEl) {
            msgEl.textContent = "Revoking ALL authorized AI clients immediately removes every client registration and invalidates all active OAuth access and refresh tokens.";
        }
        modal?.classList.remove("d-none");
    }

    function initModals() {
        const connectModal = document.getElementById("connect-modal");
        document.getElementById("btn-close-connect-modal")?.addEventListener("click", () => connectModal?.classList.add("d-none"));

        document.getElementById("btn-copy-modal-snowid")?.addEventListener("click", () => {
            const val = document.getElementById("modal-snow-id")?.textContent || canonicalSnowId;
            if (val && val !== "--") {
                navigator.clipboard?.writeText(val).catch(() => {});
                showNotificationToast(`Copied My SNOW ID: ${val}`, "success");
            }
        });

        document.getElementById("btn-copy-modal-netid")?.addEventListener("click", () => {
            const val = document.getElementById("modal-network-id")?.textContent || activeMeshNetworkId || "Standalone";
            navigator.clipboard?.writeText(val).catch(() => {});
            showNotificationToast(`Copied ${val}`, "success");
        });

        wireTwoStepPairingContext("modal");

        document.getElementById("btn-close-merge-modal")?.addEventListener("click", () => {
            document.getElementById("network-merge-decision-modal")?.classList.add("d-none");
        });

        // OAuth Client Revoke Modal
        const closeOAuthRevoke = () => {
            pendingOAuthRevokeClient = null;
            document.getElementById("oauth-revoke-modal")?.classList.add("d-none");
        };
        document.getElementById("btn-close-oauth-revoke")?.addEventListener("click", closeOAuthRevoke);
        document.getElementById("btn-oauth-revoke-cancel")?.addEventListener("click", closeOAuthRevoke);
        document.getElementById("btn-oauth-revoke-confirm")?.addEventListener("click", async (e) => {
            if (!pendingOAuthRevokeClient) return;
            const target = pendingOAuthRevokeClient;
            await withButtonLoading(e.currentTarget, "Revoking...", async () => {
                const res = target.revokeAll
                    ? await apiRequest("/api/mcp/oauth/clients/revoke-all", "POST", { confirm: true })
                    : await apiRequest("/api/mcp/oauth/clients/revoke", "POST", {
                        client_id: target.clientId,
                        confirm: true,
                    });
                closeOAuthRevoke();
                if (res && res.success) {
                    const msg = target.revokeAll
                        ? `Revoked ${Number(res.revoked_count || 0)} OAuth client(s).`
                        : `Revoked OAuth client ${target.clientName}.`;
                    showNotificationToast(msg, "warning");
                } else {
                    showNotificationToast(res?.error || "Failed revoking OAuth client", "error");
                }
                await loadAuthorizedOAuthClients();
                await loadApprovals();
                await loadAiTunnelStatus();
            });
        });

        // Cryptographic Identity Recovery Modals (Never auto-copy or store secret key)
        const closeRecoveryKeyModal = () => {
            clearRevealedRecoveryKey();
            document.getElementById("recovery-key-modal")?.classList.add("d-none");
        };
        document.getElementById("btn-close-recovery-key-modal")?.addEventListener("click", closeRecoveryKeyModal);
        document.getElementById("btn-recovery-close-key")?.addEventListener("click", closeRecoveryKeyModal);
        document.getElementById("btn-recovery-reveal-confirm")?.addEventListener("click", async (e) => {
            await withButtonLoading(e.currentTarget, "Exporting...", async () => {
                const res = await apiRequest("/api/identity/recovery/export", "POST", { confirm: true });
                if (res && res.success && res.recovery_key) {
                    const revealBox = document.getElementById("recovery-key-reveal-box");
                    const out = document.getElementById("recovery-key-secret-output");
                    const copyBtn = document.getElementById("btn-recovery-copy-manual");
                    if (out) out.textContent = res.recovery_key;
                    revealBox?.classList.remove("d-none");
                    copyBtn?.classList.remove("d-none");
                    document.getElementById("btn-recovery-reveal-confirm")?.classList.add("d-none");
                } else {
                    showNotificationToast(res?.error || "Recovery key export failed.", "error");
                }
            });
        });
        document.getElementById("btn-recovery-copy-manual")?.addEventListener("click", () => {
            const keyVal = document.getElementById("recovery-key-secret-output")?.textContent?.trim() || "";
            if (keyVal) {
                navigator.clipboard?.writeText(keyVal).catch(() => {});
                showNotificationToast("Copied recovery key to clipboard. Store offline immediately.", "warning");
            }
        });
        window.addEventListener("beforeunload", clearRevealedRecoveryKey);
        document.addEventListener("visibilitychange", () => {
            if (document.hidden) clearRevealedRecoveryKey();
        });

        const closeBackupModal = () => {
            const passInp = document.getElementById("recovery-backup-passphrase");
            if (passInp) passInp.value = "";
            document.getElementById("recovery-backup-modal")?.classList.add("d-none");
        };
        document.getElementById("btn-close-recovery-backup-modal")?.addEventListener("click", closeBackupModal);
        document.getElementById("btn-recovery-backup-cancel")?.addEventListener("click", closeBackupModal);
        document.getElementById("btn-recovery-backup-download")?.addEventListener("click", async (e) => {
            const passInp = document.getElementById("recovery-backup-passphrase");
            const passphrase = passInp ? passInp.value : "";
            if (!passphrase || passphrase.length < 10) {
                showNotificationToast("Passphrase must be at least 10 characters.", "warning");
                return;
            }
            await withButtonLoading(e.currentTarget, "Encrypting...", async () => {
                const res = await apiRequest("/api/identity/recovery/export", "POST", {
                    confirm: true,
                    passphrase,
                });
                if (res && res.success && res.encrypted_backup_json) {
                    const blob = new Blob([res.encrypted_backup_json + "\n"], { type: "application/json" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `${res.snow_id || canonicalSnowId || "snow-device"}-backup.snowkey.json`;
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    URL.revokeObjectURL(url);
                    closeBackupModal();
                    showNotificationToast(`Downloaded encrypted backup for ${res.snow_id || canonicalSnowId}.`, "success");
                } else {
                    showNotificationToast(res?.error || "Encrypted backup export failed.", "error");
                }
            });
        });

        const closeRestoreModal = () => {
            const inp = document.getElementById("recovery-restore-input");
            const pass = document.getElementById("recovery-restore-passphrase");
            const chk = document.getElementById("chk-recovery-restore-confirm");
            if (inp) inp.value = "";
            if (pass) pass.value = "";
            if (chk) chk.checked = false;
            document.getElementById("recovery-restore-modal")?.classList.add("d-none");
        };
        document.getElementById("btn-close-recovery-restore-modal")?.addEventListener("click", closeRestoreModal);
        document.getElementById("btn-recovery-restore-cancel")?.addEventListener("click", closeRestoreModal);
        document.getElementById("btn-recovery-restore-submit")?.addEventListener("click", async (e) => {
            const rawIn = document.getElementById("recovery-restore-input")?.value.trim() || "";
            const pass = document.getElementById("recovery-restore-passphrase")?.value || "";
            const confirmed = Boolean(document.getElementById("chk-recovery-restore-confirm")?.checked);
            if (!confirmed) {
                showNotificationToast("Confirm trust reset checkbox before restoring identity.", "warning");
                return;
            }
            if (!rawIn) {
                showNotificationToast("Paste a SNW-REC-V1 recovery key or encrypted backup JSON.", "warning");
                return;
            }
            await withButtonLoading(e.currentTarget, "Restoring...", async () => {
                const payload = rawIn.startsWith("{")
                    ? { backup_json: rawIn, passphrase: pass, confirm: true }
                    : { recovery_key: rawIn, confirm: true };
                const res = await apiRequest("/api/identity/recovery/restore", "POST", payload);
                if (res && res.success) {
                    closeRestoreModal();
                    if (res.snow_id) canonicalSnowId = res.snow_id;
                    showNotificationToast(
                        `Restored identity ${res.snow_id}. Prior trust wiped (${res.gateway_takeover || "OK"}).`,
                        "success"
                    );
                    await refreshAllData();
                    await loadAiTunnelStatus();
                    await loadAuthorizedOAuthClients();
                } else {
                    showNotificationToast(res?.error || "Identity restore failed.", "error");
                }
            });
        });

        document.getElementById("btn-close-media-preview")?.addEventListener("click", closeMediaPreview);
        document.getElementById("btn-lightbox-close")?.addEventListener("click", closeMediaPreview);
        document.getElementById("btn-lightbox-stop-stream")?.addEventListener("click", async () => {
            await stopRemoteScreenStream();
            document.getElementById("btn-lightbox-stop-stream")?.classList.add("d-none");
            document.getElementById("media-preview-stream-badge")?.classList.add("d-none");
        });
        document.getElementById("media-preview-modal")?.addEventListener("click", (e) => {
            if (e.target && e.target.id === "media-preview-modal") {
                closeMediaPreview();
            }
        });
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                const mediaModal = document.getElementById("media-preview-modal");
                if (mediaModal && !mediaModal.classList.contains("d-none")) {
                    closeMediaPreview();
                }
                closeRecoveryKeyModal();
                closeBackupModal();
                closeRestoreModal();
                closeOAuthRevoke();
                document.getElementById("network-merge-decision-modal")?.classList.add("d-none");
                document.getElementById("connect-modal")?.classList.add("d-none");
            }
        });

        // Share Link / Add Clipboard Note Modal
        const shareModal = document.getElementById("share-link-modal");
        const closeShare = () => shareModal?.classList.add("d-none");
        document.getElementById("btn-close-share-modal")?.addEventListener("click", closeShare);
        document.getElementById("btn-share-modal-cancel")?.addEventListener("click", closeShare);
        document.getElementById("btn-share-modal-submit")?.addEventListener("click", async () => {
            const txt = document.getElementById("share-modal-input")?.value.trim() || "";
            if (!txt) {
                showNotificationToast("Please enter text or URL.", "warning");
                return;
            }
            closeShare();
            if (modalPurposeMode === "clipboard") {
                const res = await apiRequest("/api/clipboard/buffer/add", "POST", { text: txt, is_pinned: false });
                if (res && res.success) {
                    showNotificationToast("Added note to shared clipboard!", "success");
                    loadClipboardItems();
                    loadHomeWidgets();
                } else {
                    showNotificationToast(res?.error || "Failed adding clipboard item", "error");
                }
            } else {
                const isUrl = txt.startsWith("http://") || txt.startsWith("https://");
                const targetId = resolveTargetDeviceId();
                const res = await apiRequest("/api/share", "POST", {
                    target: targetId ? "phone" : "windows",
                    device_id: targetId,
                    url: isUrl ? txt : "",
                    text: isUrl ? "" : txt,
                });
                if (res && res.success) showNotificationToast("Shared successfully!", "success");
                else showNotificationToast(res?.error || "Failed sharing content", "error");
            }
        });
    }

    function openConnectModal() {
        const modal = document.getElementById("connect-modal");
        if (modal) {
            resetTwoStepPairing("modal", false);
            modal.classList.remove("d-none");
            refreshPairingState();
        }
    }

    function openTextModal(mode) {
        modalPurposeMode = mode;
        const modal = document.getElementById("share-link-modal");
        const title = document.getElementById("share-modal-title");
        const inp = document.getElementById("share-modal-input");
        if (title) title.textContent = mode === "clipboard" ? "Add Clipboard Note" : "Share Link or Note";
        if (inp) {
            inp.value = "";
            setTimeout(() => inp.focus(), 50);
        }
        modal?.classList.remove("d-none");
    }

    function closeMediaPreview() {
        const modal = document.getElementById("media-preview-modal");
        modal?.classList.add("d-none");
        if (lastFocusedBeforeLightbox && typeof lastFocusedBeforeLightbox.focus === "function") {
            try { lastFocusedBeforeLightbox.focus(); } catch (e) {}
            lastFocusedBeforeLightbox = null;
        }
    }

    function openMediaPreview(src, title = "Media Preview", isLiveStream = false) {
        const modal = document.getElementById("media-preview-modal");
        const img = document.getElementById("media-preview-img");
        const titleEl = document.getElementById("media-preview-title");
        const dlBtn = document.getElementById("btn-download-preview");
        const streamBadge = document.getElementById("media-preview-stream-badge");
        const stopStreamBtn = document.getElementById("btn-lightbox-stop-stream");
        if (modal && img) {
            if (!lastFocusedBeforeLightbox) {
                lastFocusedBeforeLightbox = document.activeElement;
            }
            img.src = src;
            if (titleEl) titleEl.textContent = title;
            if (dlBtn) dlBtn.href = src;
            streamBadge?.classList.toggle("d-none", !isLiveStream);
            stopStreamBtn?.classList.toggle("d-none", !isLiveStream);
            modal.classList.remove("d-none");
            document.getElementById("btn-close-media-preview")?.focus();
        }
    }

    // =========================================================================
    // 13. Background Polling & Non-Overwriting State Synchronization
    // =========================================================================

    function renderNetworkIdentityAndMerges() {
        const netChipEl = document.getElementById("pairing-network-status");
        const modalNetEl = document.getElementById("modal-network-id");
        const diagNetEl = document.getElementById("diag-my-network-id");
        const netDisplay = activeMeshNetworkId || "Standalone (not in a shared network yet)";
        if (netChipEl) {
            netChipEl.textContent = activeMeshNetworkId || "Standalone";
            netChipEl.className = `chip chip-sm mono ${activeMeshNetworkId ? "chip-cyan" : "chip-neutral"}`;
        }
        if (modalNetEl) {
            modalNetEl.textContent = activeMeshNetworkId || "Standalone";
        }
        if (diagNetEl) {
            diagNetEl.textContent = netDisplay;
        }

        const mergeCard = document.getElementById("network-merge-card");
        const mergeListEl = document.getElementById("network-merge-proposals-container");
        if (!mergeCard || !mergeListEl) return;
        const pending = Array.isArray(pendingNetworkMergeProposals) ? pendingNetworkMergeProposals : [];
        const networksList = Array.isArray(window.__snowActiveNetworks) ? window.__snowActiveNetworks : [];
        const memberProps = Array.isArray(window.__snowMembershipProposals) ? window.__snowMembershipProposals : [];
        if (pending.length === 0 && networksList.length === 0 && memberProps.length === 0) {
            mergeCard.classList.add("d-none");
            mergeListEl.innerHTML = "";
            return;
        }
        mergeCard.classList.remove("d-none");
        mergeListEl.innerHTML = "";

        networksList.forEach(net => {
            const nid = String(net.network_id || "");
            const nname = String(net.network_name || nid || "SNOW Network");
            const memberCount = Array.isArray(net.member_ids) ? net.member_ids.length : 1;
            const nCard = document.createElement("div");
            nCard.className = "p-2 flex flex-col gap-2";
            nCard.style = "background: var(--snow-bg-elevated); border: 1px solid var(--snow-border); border-radius: var(--snow-radius-md);";
            nCard.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <div class="min-w-0">
                        <div class="text-xs font-bold text-primary truncate">${escapeHtml(nname)}</div>
                        <div class="text-xs mono text-cyan">${escapeHtml(nid)} • ${memberCount} member${memberCount === 1 ? "" : "s"}</div>
                    </div>
                    <span class="chip chip-sm chip-cyan">Per-Member Consent</span>
                </div>
            `;
            mergeListEl.appendChild(nCard);
        });

        memberProps.forEach(prop => {
            const propId = String(prop.proposal_id || "");
            const card = document.createElement("div");
            card.className = "p-2 flex flex-col gap-2";
            card.style = "background: var(--snow-bg-elevated); border: 1px solid var(--snow-border); border-radius: var(--snow-radius-md);";
            card.innerHTML = `
                <div class="text-xs text-primary">
                    Network admission request for <strong class="mono text-cyan">${escapeHtml(prop.network_name || prop.target_network_id)}</strong>
                </div>
                <div class="text-xs text-muted">
                    Candidate: <strong>${escapeHtml(prop.candidate_device_name || prop.candidate_device_id)}</strong> ${prop.candidate_snow_id ? `(${escapeHtml(prop.candidate_snow_id)})` : ""} • Sponsor: ${escapeHtml(prop.sponsor_device_id || "Member")}
                </div>
                <div class="flex gap-2">
                    <button class="btn btn-xs btn-primary btn-nmp-yes">Approve</button>
                    <button class="btn btn-xs btn-danger btn-nmp-no">Deny</button>
                </div>
            `;
            card.querySelector(".btn-nmp-yes").onclick = async () => {
                const res = await apiRequest("/api/network/proposals/vote", "POST", { proposal_id: propId, decision: "approve" });
                showNotificationToast(res?.success ? "Vote recorded." : (res?.error || "Vote failed"), res?.success ? "success" : "error");
                refreshAllData();
            };
            card.querySelector(".btn-nmp-no").onclick = async () => {
                const res = await apiRequest("/api/network/proposals/vote", "POST", { proposal_id: propId, decision: "reject" });
                showNotificationToast(res?.success ? "Proposal vote recorded (rejected)." : (res?.error || "Vote failed"), res?.success ? "info" : "error");
                refreshAllData();
            };
            mergeListEl.appendChild(card);
        });

        pending.forEach(prop => {
            const txId = String(prop.tx_id || "");
            const srcNet = String(prop.source_network_id || "");
            const dstNet = String(prop.target_network_id || "");
            const card = document.createElement("div");
            card.className = "p-2 flex flex-col gap-2";
            card.style = "background: var(--snow-bg-elevated); border: 1px solid var(--snow-border); border-radius: var(--snow-radius-md);";
            card.innerHTML = `
                <div class="text-xs text-primary">
                    Separate SNOW networks detected: <strong class="mono text-cyan">${escapeHtml(srcNet)}</strong> vs <strong class="mono text-cyan">${escapeHtml(dstNet)}</strong>
                </div>
                <div class="text-xs text-muted">
                    Merge requires mutual owner confirmation. Keep Separate isolates peer trust (non-transitive).
                </div>
                <div class="flex gap-2">
                    <button class="btn btn-xs btn-primary btn-merge-approve">Merge Networks</button>
                    <button class="btn btn-xs btn-tonal btn-merge-separate">Keep Separate</button>
                </div>
            `;
            card.querySelector(".btn-merge-approve").onclick = async () => {
                const res = await apiRequest("/api/network/merge/approve", "POST", { tx_id: txId });
                if (res && res.success) {
                    showNotificationToast(res.committed ? "Networks merged cleanly." : "Merge approved; waiting on peer owner confirmation.", "success");
                    refreshAllData();
                } else {
                    showNotificationToast(res?.error || "Failed approving merge", "error");
                }
            };
            card.querySelector(".btn-merge-separate").onclick = async () => {
                const res = await apiRequest("/api/network/merge/keep-separate", "POST", { tx_id: txId });
                if (res && res.success) {
                    showNotificationToast("Networks kept separate (external peer relationship).", "info");
                    refreshAllData();
                } else {
                    showNotificationToast(res?.error || "Failed keeping networks separate", "error");
                }
            };
            mergeListEl.appendChild(card);
        });
    }

    async function pollStateUpdates() {
        if (isPageTearingDown || isPollStateInFlight) return;
        clearDashboardPollTimer();
        isPollStateInFlight = true;
        const myPollSeq = ++pollStateSeq;
        let pollRecorded = false;
        try {
            // 1. System status, Core health, Network identity & Pending merges/proposals
            const [statusRes, sysStatus, fedRes, netRes, mergeRes, netsRes, memberPropsRes] = await Promise.all([
                apiRequest("/api/status"),
                apiRequest("/api/system/status"),
                apiRequest("/api/federation/grants"),
                apiRequest("/api/network/identity"),
                apiRequest("/api/network/merge/pending"),
                apiRequest("/api/networks"),
                apiRequest("/api/network/proposals"),
            ]);
            if (myPollSeq !== pollStateSeq || isPageTearingDown) return;

            if (netRes && netRes.success && netRes.identity) {
                activeMeshNetworkId = netRes.identity.network_id || null;
                activeMeshNetworkFormed = Boolean(netRes.identity.network_formed && activeMeshNetworkId);
            }
            if (mergeRes && mergeRes.success && Array.isArray(mergeRes.proposals)) {
                pendingNetworkMergeProposals = mergeRes.proposals;
            } else {
                pendingNetworkMergeProposals = [];
            }
            window.__snowActiveNetworks = (netsRes && netsRes.success && Array.isArray(netsRes.networks)) ? netsRes.networks : [];
            window.__snowJoinRequests = (netsRes && netsRes.success && Array.isArray(netsRes.join_requests)) ? netsRes.join_requests : [];
            if (netsRes && netsRes.local_device_id) {
                window.__snowLocalDeviceId = netsRes.local_device_id;
            }
            window.__snowMembershipProposals = (memberPropsRes && memberPropsRes.success && Array.isArray(memberPropsRes.proposals)) ? memberPropsRes.proposals : [];
            renderNetworkIdentityAndMerges();
            renderMyNetworkAndBridges();

            const statusOk = Boolean(statusRes && statusRes.success && (statusRes.daemon_online ?? true));
            if (statusRes && statusRes.success) {
                lastStatusSnapshot = statusRes;
                if (statusRes.snow_id) canonicalSnowId = statusRes.snow_id;
                if (statusRes.device_id) localHostDeviceId = statusRes.device_id;
                if (statusRes.device_name) localHostIdentity = statusRes.device_name;
                if (statusRes.telemetry && Object.keys(statusRes.telemetry).length > 0) {
                    localHostTelemetry = statusRes.telemetry;
                }
                const coreIdEl = document.getElementById("core-canonical-id");
                if (coreIdEl) coreIdEl.textContent = canonicalSnowId;
                const diagSnowEl = document.getElementById("diag-my-snow-id");
                if (diagSnowEl && canonicalSnowId && canonicalSnowId !== "--") {
                    diagSnowEl.textContent = canonicalSnowId;
                }
            }

            if (statusOk) {
                consecutiveCoreOfflinePolls = 0;
                consecutivePollFailures = 0;
                isCoreOnline = true;
            } else {
                consecutiveCoreOfflinePolls++;
                consecutivePollFailures++;
                if (consecutiveCoreOfflinePolls >= 3) {
                    isCoreOnline = false;
                }
            }
            pollRecorded = true;

            if (sysStatus && sysStatus.success) {
                isCorePaused = Boolean(sysStatus.is_paused ?? sysStatus.data?.is_paused);
            }
            updateCoreStatusBadge();

            if (fedRes && Array.isArray(fedRes.grants)) {
                federationGrants = fedRes.grants;
                renderFederationGrants();
            }

            // 2. Registered & Connected Devices (preserve non-empty telemetry across transient misses)
            const devRes = await apiRequest("/api/devices");
            if (myPollSeq !== pollStateSeq || isPageTearingDown) return;
            if (devRes && typeof devRes.relay_configured === "boolean") {
                window.__snowRelayConfigured = devRes.relay_configured;
            }
            if (devRes && Array.isArray(devRes.devices)) {
                const prevById = new Map(registeredDevices.map(d => [d.device_id, d]));
                const normalized = [];
                const seenIds = new Set();
                let seenLocal = false;

                devRes.devices.forEach(rawDev => {
                    const isLocal = isLocalNode(rawDev);
                    if (isLocal) {
                        if (seenLocal) return;
                        seenLocal = true;
                    } else if (rawDev.device_id) {
                        if (seenIds.has(rawDev.device_id)) return;
                        seenIds.add(rawDev.device_id);
                    }
                    const prev = prevById.get(rawDev.device_id);
                    const hasNewTel = rawDev.telemetry && Object.keys(rawDev.telemetry).length > 0;
                    const mergedTel = hasNewTel ? rawDev.telemetry : (rawDev.is_connected && prev?.telemetry ? prev.telemetry : rawDev.telemetry);
                    normalized.push({ ...rawDev, is_local: isLocal, telemetry: mergedTel });
                });

                registeredDevices = normalized;
                const connectedRemotes = registeredDevices.filter(d => !isLocalNode(d) && d.is_connected);

                if (!hasUserSelectedDevice && !activeDeviceId) {
                    activeDeviceId = connectedRemotes.length > 0 ? connectedRemotes[0].device_id : "local";
                } else if (activeDeviceId && activeDeviceId !== "local") {
                    const stillExists = registeredDevices.some(d => d.device_id === activeDeviceId && !isLocalNode(d));
                    if (!stillExists) {
                        activeDeviceId = "local";
                    }
                }
            }

            const currentDev = getSelectedDeviceObj();
            updateTopbarCapsule(currentDev);
            renderDeviceIsland();

            if (currentTab === "overview") {
                updateHeroCard(currentDev);
                if (!isHomeWidgetsInFlight) {
                    loadHomeWidgets();
                }
            }

            // 3. Global pending approvals counter & live screen stream status
            await Promise.all([loadApprovals(), pollScreenStreamStatus()]);
        } catch (err) {
            if (!pollRecorded && !isPageTearingDown && myPollSeq === pollStateSeq) {
                consecutivePollFailures++;
                consecutiveCoreOfflinePolls++;
                if (consecutiveCoreOfflinePolls >= 3) {
                    isCoreOnline = false;
                    updateCoreStatusBadge();
                }
            }
        } finally {
            isPollStateInFlight = false;
            if (!isPageTearingDown && !document.hidden) {
                scheduleNextPoll();
            }
        }
    }

    async function refreshAllData() {
        await pollStateUpdates();
        if (currentTab === "devices") renderDevicesView();
        else if (currentTab === "files") {
            loadFiles(currentSubpath);
            loadRemoteApps();
        } else if (currentTab === "clipboard") loadClipboardItems();
        else if (currentTab === "settings") loadAiSettingsView();
    }

    // Bootstrap entrypoint
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initSession);
    } else {
        initSession();
    }
})();

/* ClipBeam Mobile Web Client (iOS Safari + Android Chrome, E2EE ChaCha20-Poly1305) */
(function () {
  "use strict";

  const C = window.ClipBeamCrypto;
  const CHUNK_SIZE = 1024 * 1024;
  const STORAGE_KEY = "clipbeam_session_v1";

  let i18nDict = {};
  let currentLang = "en";
  let currentTheme = "dark";
  let highContrast = false;
  let pairParams = null; // { pairId, qrSecret }
  let session = null; // { deviceId, keyBytes, pcName, remember }
  let txCounter = 0;
  let items = [];
  let pcPaused = false;
  let settings = { max_upload_mb: 250, max_download_mb: 150, block_executables: true };
  const MAX_RECONNECT_ATTEMPTS = 6;
  const RECONNECT_SCHEDULE_MS = [1000, 2000, 4000, 8000, 15000, 30000];

  let ws = null;
  let reconnectTimer = null;
  let sleepTimer = null;
  let isSleeping = false;
  let reconnectAttempts = 0;
  let lastWsActivity = Date.now();
  let lastResumeTs = 0;
  let heartbeatTimer = null;
  let pongTimeoutTimer = null;
  let wakeLockSentinel = null;
  let batterySaver = window.localStorage.getItem("clipbeam_battery_saver") !== "0";
  let compressPhotos = window.localStorage.getItem("clipbeam_compress_photos") === "1";
  const activeQueues = new Map();

  // Signature pad state
  let sigStrokes = [];
  let sigCurrentStroke = null;
  let sigDrawing = false;

  function $(id) {
    return document.getElementById(id);
  }

  function detectLang() {
    const saved = window.localStorage.getItem("clipbeam_lang");
    if (saved && ["en", "tr", "de", "es"].includes(saved)) return saved;
    const nav = (navigator.language || "en").slice(0, 2).toLowerCase();
    return ["en", "tr", "de", "es"].includes(nav) ? nav : "en";
  }

  function t(key, vars) {
    const pack = i18nDict[currentLang] || i18nDict.en || {};
    let str = pack[key] || (i18nDict.en && i18nDict.en[key]) || key;
    if (vars) {
      for (const k of Object.keys(vars)) {
        str = str.replace("{" + k + "}", String(vars[k]));
      }
    }
    return str;
  }

  function updateMobileThemeBtn() {
    const btn = $("mobileThemeBtn");
    if (!btn) return;
    btn.textContent = currentTheme === "dark" ? t("theme_light") : t("theme_dark");
  }

  function applyTheme(theme) {
    currentTheme = theme === "light" ? "light" : "dark";
    window.localStorage.setItem("clipbeam_theme", currentTheme);
    if (currentTheme === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    updateMobileThemeBtn();
  }

  function applyTranslations() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    $("textInput").placeholder = t("send_text_placeholder");
    $("deviceNameInput").placeholder = t("device_name_placeholder");
    $("mobileLangSelect").value = currentLang;
    updateMobileThemeBtn();
    renderConnPill();
    renderFeed();
    renderQueue();
  }

  function applyContrast(high) {
    highContrast = !!high;
    window.localStorage.setItem("clipbeam_contrast", highContrast ? "1" : "0");
    if (highContrast) {
      document.documentElement.setAttribute("data-contrast", "high");
    } else {
      document.documentElement.removeAttribute("data-contrast");
    }
  }

  function parseHashFragment() {
    const h = window.location.hash || "";
    if (!h.startsWith("#")) return null;
    const sp = new URLSearchParams(h.slice(1));
    const p = sp.get("p");
    const k = sp.get("k");
    if (p && k) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      return { pairId: p, qrSecret: C.b64UrlToBytes(k) };
    }
    return null;
  }

  function loadStoredSession() {
    for (const store of [window.localStorage, window.sessionStorage]) {
      try {
        const raw = store.getItem(STORAGE_KEY);
        if (!raw) continue;
        const obj = JSON.parse(raw);
        if (obj && obj.deviceId && obj.keyB64) {
          return {
            deviceId: obj.deviceId,
            keyBytes: C.b64UrlToBytes(obj.keyB64),
            pcName: obj.pcName || "PC",
            remember: !!obj.remember,
          };
        }
      } catch (_e) {}
    }
    return null;
  }

  function saveSession(sess) {
    const serialized = JSON.stringify({
      deviceId: sess.deviceId,
      keyB64: C.bytesToB64Url(sess.keyBytes),
      pcName: sess.pcName,
      remember: sess.remember,
    });
    window.localStorage.removeItem(STORAGE_KEY);
    window.sessionStorage.removeItem(STORAGE_KEY);
    const target = sess.remember ? window.localStorage : window.sessionStorage;
    target.setItem(STORAGE_KEY, serialized);
  }

  function clearSession() {
    session = null;
    window.localStorage.removeItem(STORAGE_KEY);
    window.sessionStorage.removeItem(STORAGE_KEY);
    if (ws) {
      try { ws.close(); } catch (_e) {}
      ws = null;
    }
  }

  function nextCounter() {
    txCounter += 1;
    return txCounter;
  }

  function signedHeaders(method, path, bodyBytes) {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = C.bytesToHex(C.randomBytes(12));
    const bodyHash = C.bytesToHex(C.sha256(bodyBytes || new Uint8Array(0)));
    const canonical = method.toUpperCase() + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + bodyHash;
    const sig = C.bytesToHex(C.hmacSha256(session.keyBytes, C.utf8Encode(canonical)));
    return {
      "X-Device-Id": session.deviceId,
      "X-Timestamp": ts,
      "X-Nonce": nonce,
      "X-Auth": sig,
    };
  }

  async function apiEncryptedGet(path, aadLabel) {
    const res = await fetch(path, {
      method: "GET",
      headers: signedHeaders("GET", path, new Uint8Array(0)),
    });
    if (res.status === 401) {
      handleAuthLost();
      throw new Error("AUTH_LOST");
    }
    if (!res.ok) throw await extractApiError(res);
    const buf = new Uint8Array(await res.arrayBuffer());
    const dec = C.aeadDecrypt(session.keyBytes, buf, C.DIR_PC_TO_PHONE, C.utf8Encode(aadLabel));
    return dec.plaintext;
  }

  async function apiEncryptedPostJson(path, reqAad, resAad, payloadObj) {
    const pt = C.utf8Encode(JSON.stringify(payloadObj));
    const enc = C.aeadEncrypt(session.keyBytes, C.DIR_PHONE_TO_PC, nextCounter(), pt, C.utf8Encode(reqAad));
    const res = await fetch(path, {
      method: "POST",
      headers: signedHeaders("POST", path, enc),
      body: enc,
    });
    if (res.status === 401) {
      handleAuthLost();
      throw new Error("AUTH_LOST");
    }
    if (!res.ok) throw await extractApiError(res);
    const buf = new Uint8Array(await res.arrayBuffer());
    const dec = C.aeadDecrypt(session.keyBytes, buf, C.DIR_PC_TO_PHONE, C.utf8Encode(resAad));
    return JSON.parse(C.utf8Decode(dec.plaintext));
  }

  async function extractApiError(res) {
    let code = "GENERIC";
    try {
      const j = await res.json();
      code = (j && j.code) || (j && j.detail && j.detail.code) || code;
    } catch (_e) {}
    const err = new Error(code);
    err.code = code;
    return err;
  }

  function mapErrorCode(code) {
    if (code === "INVALID_PIN") return t("err_invalid_pin");
    if (code === "PIN_LOCKED" || code === "RATE_LIMITED") return t("err_pin_locked");
    if (code === "PAIR_EXPIRED") return t("err_pair_expired");
    if (code === "PAIR_NOT_FOUND") return t("err_pair_not_found");
    if (code === "EXTENSION_BLOCKED") return t("err_blocked_ext");
    if (code === "FILE_TOO_LARGE" || code === "DOWNLOAD_TOO_LARGE") return t("err_too_large");
    return t("err_generic");
  }

  function showPairView(errorMsg) {
    $("pairView").classList.remove("hidden");
    $("mainView").classList.add("hidden");
    $("disconnectBtn").classList.add("hidden");
    if (!pairParams) {
      $("noQrBanner").classList.remove("hidden");
    } else {
      $("noQrBanner").classList.add("hidden");
    }
    const errEl = $("pairError");
    if (errorMsg) {
      errEl.textContent = errorMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
    renderConnPill();
  }

  function showMainView() {
    $("pairView").classList.add("hidden");
    $("mainView").classList.remove("hidden");
    $("disconnectBtn").classList.remove("hidden");
    renderPauseBanner();
    renderConnPill();
    renderFeed();
  }

  function handleAuthLost() {
    clearSession();
    showPairView(t("err_pair_not_found"));
  }

  function renderConnPill(statusOverride) {
    const pill = $("mobileConnPill");
    const txt = $("mobileConnText");
    if (!session) {
      pill.classList.remove("online");
      txt.textContent = t("status_offline");
      return;
    }
    if (statusOverride === "sleeping" || isSleeping) {
      pill.classList.remove("online");
      txt.textContent = t("status_sleeping");
      return;
    }
    if (statusOverride === "paused_reconnect") {
      pill.classList.remove("online");
      txt.textContent = t("status_paused_reconnect");
      return;
    }
    if (statusOverride === "reconnecting") {
      pill.classList.remove("online");
      txt.textContent = t("status_reconnecting");
      return;
    }
    if (ws && ws.readyState === WebSocket.OPEN) {
      pill.classList.add("online");
      const tlsSuffix = window.location.protocol === "https:" ? " · TLS" : "";
      txt.textContent = t("status_online") + " · " + session.pcName + tlsSuffix;
    } else if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
      pill.classList.remove("online");
      txt.textContent = t("status_paused_reconnect");
    } else {
      pill.classList.remove("online");
      txt.textContent = t("status_reconnecting");
    }
  }

  function renderPauseBanner() {
    if (pcPaused) {
      $("mobilePauseBanner").classList.remove("hidden");
    } else {
      $("mobilePauseBanner").classList.add("hidden");
    }
  }

  function copyTextRobust(text) {
    function legacyCopy() {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        ta.setSelectionRange(0, text.length);
      } catch (_e) {}
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(() => legacyCopy());
    }
    legacyCopy();
    return Promise.resolve();
  }

  function triggerBlobDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  function formatSize(bytes) {
    if (!bytes) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  async function downloadDecryptedFile(fileId, queueId, displayName) {
    const metaBytes = await apiEncryptedGet("/api/v1/files/" + fileId + "/meta", session.deviceId + "|file_meta|" + fileId);
    const meta = JSON.parse(C.utf8Decode(metaBytes));
    const parts = [];
    for (let idx = 0; idx < meta.total_chunks; idx++) {
      const q = activeQueues.get(queueId);
      if (q && q.cancelled) return;
      const chunkBytes = await apiEncryptedGet(
        "/api/v1/files/" + fileId + "/chunk/" + idx,
        session.deviceId + "|file_chunk|" + fileId + "|" + idx
      );
      parts.push(chunkBytes);
      const pct = Math.round(((idx + 1) / meta.total_chunks) * 100);
      if (q) {
        q.pct = pct;
        updateQueueItemUI(queueId);
      }
    }
    const blob = new Blob(parts, { type: meta.mime || "application/octet-stream" });
    triggerBlobDownload(blob, meta.filename || displayName || "clipbeam_file");
    activeQueues.delete(queueId);
    renderQueue();
    scheduleSleepIfIdle();
  }

  function hasRunningTransfers() {
    for (const q of activeQueues.values()) {
      if (!q.error && !q.cancelled) return true;
    }
    return false;
  }

  async function acquireWakeLock() {
    if (!("wakeLock" in navigator) || wakeLockSentinel || !hasRunningTransfers() || document.hidden) return;
    try {
      wakeLockSentinel = await navigator.wakeLock.request("screen");
      wakeLockSentinel.addEventListener("release", () => {
        wakeLockSentinel = null;
      });
    } catch (_e) {}
  }

  async function releaseWakeLock() {
    if (wakeLockSentinel) {
      try {
        await wakeLockSentinel.release();
      } catch (_e) {}
      wakeLockSentinel = null;
    }
  }

  function updateQueueItemUI(qid) {
    const q = activeQueues.get(qid);
    if (!q || !q._statusEl || !q._fillEl) {
      renderQueue();
      return;
    }
    q._statusEl.textContent = q.error || (q.mode === "down" ? t("downloading", { pct: q.pct }) : t("uploading", { pct: q.pct }));
    q._fillEl.style.width = q.pct + "%";
  }

  function renderQueue() {
    const card = $("queueCard");
    const list = $("queueList");
    list.textContent = "";
    if (activeQueues.size === 0) {
      card.classList.add("hidden");
      releaseWakeLock();
      return;
    }
    if (hasRunningTransfers()) {
      acquireWakeLock();
    } else {
      releaseWakeLock();
    }
    card.classList.remove("hidden");
    for (const [qid, q] of activeQueues.entries()) {
      const row = document.createElement("div");
      row.className = "feed-item";
      const top = document.createElement("div");
      top.className = "row";
      const name = document.createElement("strong");
      name.textContent = q.name;
      const status = document.createElement("span");
      status.className = "hint";
      status.textContent = q.error || (q.mode === "down" ? t("downloading", { pct: q.pct }) : t("uploading", { pct: q.pct }));
      top.appendChild(name);
      top.appendChild(status);

      const track = document.createElement("div");
      track.className = "progress-track";
      const fill = document.createElement("div");
      fill.className = "progress-fill";
      fill.style.width = q.pct + "%";
      track.appendChild(fill);

      q._statusEl = status;
      q._fillEl = fill;

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn btn-sm";
      cancelBtn.textContent = t("cancel");
      cancelBtn.addEventListener("click", async () => {
        q.cancelled = true;
        if (q.uploadId) {
          const path = "/api/v1/uploads/" + q.uploadId;
          await fetch(path, { method: "DELETE", headers: signedHeaders("DELETE", path, new Uint8Array(0)) }).catch(() => {});
        }
        activeQueues.delete(qid);
        renderQueue();
        scheduleSleepIfIdle();
      });

      row.appendChild(top);
      row.appendChild(track);
      row.appendChild(cancelBtn);
      list.appendChild(row);
    }
  }

  function renderFeed() {
    const list = $("mobileFeedList");
    const empty = $("mobileFeedEmpty");
    list.textContent = "";
    if (!items.length) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    for (const item of items) {
      const card = document.createElement("div");
      card.className = "feed-item";

      const meta = document.createElement("div");
      meta.className = "feed-meta";
      const dir = document.createElement("span");
      dir.textContent = item.direction === "pc_to_phone" ? t("dir_pc_to_phone") : t("dir_phone_to_pc");
      const tm = document.createElement("span");
      tm.textContent = new Date(item.created_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      meta.appendChild(dir);
      meta.appendChild(tm);
      card.appendChild(meta);

      if (item.text) {
        const txt = document.createElement("div");
        txt.className = "feed-text";
        txt.textContent = item.text;
        card.appendChild(txt);
      }

      if (item.preview_b64) {
        const img = document.createElement("img");
        img.className = "feed-thumb";
        img.loading = "lazy";
        img.decoding = "async";
        img.alt = item.filename || "image";
        img.src = "data:image/png;base64," + item.preview_b64;
        card.appendChild(img);
      }

      if (item.filename) {
        const fn = document.createElement("div");
        fn.style.fontWeight = "600";
        fn.textContent = item.filename + " (" + formatSize(item.size) + ")";
        card.appendChild(fn);
      }

      const actions = document.createElement("div");
      actions.className = "feed-actions";

      if (item.otp_code) {
        const otpBtn = document.createElement("button");
        otpBtn.type = "button";
        otpBtn.className = "btn btn-sm btn-primary";
        otpBtn.textContent = t("copy_otp", { code: item.otp_code });
        otpBtn.addEventListener("click", () => {
          copyTextRobust(item.otp_code);
          otpBtn.textContent = t("copied");
          setTimeout(() => { otpBtn.textContent = t("copy_otp", { code: item.otp_code }); }, 1200);
        });
        actions.appendChild(otpBtn);
      }

      if (item.phone_number) {
        const callLink = document.createElement("a");
        callLink.className = "btn btn-sm btn-primary";
        callLink.href = "tel:" + item.phone_number;
        callLink.textContent = t("call_phone");
        actions.appendChild(callLink);
      }

      if (item.text) {
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-sm" + (item.otp_code || item.phone_number ? "" : " btn-primary");
        copyBtn.textContent = t("copy");
        copyBtn.addEventListener("click", () => {
          copyTextRobust(item.text);
          copyBtn.textContent = t("copied");
          setTimeout(() => { copyBtn.textContent = t("copy"); }, 1200);
        });
        actions.appendChild(copyBtn);

        if (item.kind === "link") {
          const link = document.createElement("a");
          link.className = "btn btn-sm";
          link.href = item.text.trim();
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = t("open_link");
          actions.appendChild(link);
        }
      }

      if (item.kind === "image" && !item.file_id && item.direction === "pc_to_phone") {
        const saveImgBtn = document.createElement("button");
        saveImgBtn.type = "button";
        saveImgBtn.className = "btn btn-sm btn-primary";
        saveImgBtn.textContent = t("save_image");
        saveImgBtn.addEventListener("click", async () => {
          const blobBytes = await apiEncryptedGet(
            "/api/v1/items/" + item.item_id + "/blob",
            session.deviceId + "|item_blob|" + item.item_id
          );
          triggerBlobDownload(new Blob([blobBytes], { type: "image/png" }), item.filename || "clipboard.png");
        });
        actions.appendChild(saveImgBtn);
      }

      if (item.file_id) {
        const dlBtn = document.createElement("button");
        dlBtn.type = "button";
        dlBtn.className = "btn btn-sm btn-primary";
        dlBtn.textContent = t("download");
        dlBtn.addEventListener("click", async () => {
          const qid = "down-" + Date.now() + "-" + Math.random().toString(16).slice(2, 6);
          activeQueues.set(qid, { name: item.filename || "file", pct: 0, mode: "down", cancelled: false });
          renderQueue();
          try {
            await downloadDecryptedFile(item.file_id, qid, item.filename);
          } catch (err) {
            const q = activeQueues.get(qid);
            if (q) {
              q.error = mapErrorCode(err.code);
              renderQueue();
            }
          }
        });
        actions.appendChild(dlBtn);
      }

      if (actions.children.length) {
        card.appendChild(actions);
      }
      list.appendChild(card);
    }
  }

  async function maybeCompressImageFile(file) {
    if (!compressPhotos || file.size <= 1536 * 1024) return file;
    if (!["image/jpeg", "image/png", "image/webp"].includes(file.type)) return file;
    if (typeof createImageBitmap !== "function") return file;
    let bitmap = null;
    try {
      bitmap = await createImageBitmap(file);
      const maxSide = 2048;
      const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
      const w = Math.max(1, Math.round(bitmap.width * scale));
      const h = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(bitmap, 0, 0, w, h);
      const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.84));
      if (!blob || blob.size >= file.size) return file;
      const baseName = file.name.replace(/\.[^.]+$/, "") || "photo";
      return new File([blob], baseName + ".jpg", { type: "image/jpeg" });
    } catch (_e) {
      return file;
    } finally {
      if (bitmap && bitmap.close) bitmap.close();
    }
  }

  async function uploadFilesSequential(fileList) {
    for (const rawFile of fileList) {
      const file = await maybeCompressImageFile(rawFile);
      const qid = "up-" + Date.now() + "-" + Math.random().toString(16).slice(2, 6);
      const qState = { name: file.name, pct: 0, mode: "up", cancelled: false, uploadId: null };
      activeQueues.set(qid, qState);
      renderQueue();

      try {
        const totalChunks = file.size > 0 ? Math.ceil(file.size / CHUNK_SIZE) : 1;
        const initRes = await apiEncryptedPostJson(
          "/api/v1/uploads/init",
          session.deviceId + "|upload_init",
          session.deviceId + "|upload_init_res",
          {
            filename: file.name,
            size: file.size,
            mime: file.type || "application/octet-stream",
            total_chunks: totalChunks,
          }
        );
        qState.uploadId = initRes.upload_id;
        const hasher = new C.Sha256Hasher();
        let completedChunks = 0;
        const inflight = new Set();

        for (let idx = 0; idx < totalChunks; idx++) {
          if (qState.cancelled) break;
          const start = idx * CHUNK_SIZE;
          const end = Math.min(file.size, start + CHUNK_SIZE);
          const sliceBuf = new Uint8Array(await file.slice(start, end).arrayBuffer());
          hasher.update(sliceBuf);
          const aad = session.deviceId + "|upload_chunk|" + initRes.upload_id + "|" + idx;
          const encChunk = C.aeadEncrypt(session.keyBytes, C.DIR_PHONE_TO_PC, nextCounter(), sliceBuf, C.utf8Encode(aad));
          const chunkPath = "/api/v1/uploads/" + initRes.upload_id + "/chunk/" + idx;

          const reqPromise = (async () => {
            const res = await fetch(chunkPath, {
              method: "POST",
              headers: signedHeaders("POST", chunkPath, encChunk),
              body: encChunk,
            });
            if (res.status === 401) {
              handleAuthLost();
              throw new Error("AUTH_LOST");
            }
            if (!res.ok) throw await extractApiError(res);
            completedChunks += 1;
            qState.pct = Math.round((completedChunks / totalChunks) * 100);
            updateQueueItemUI(qid);
          })();

          let tracked;
          tracked = reqPromise.finally(() => inflight.delete(tracked));
          inflight.add(tracked);
          if (inflight.size >= 2) {
            await Promise.race(inflight);
          }
        }

        if (inflight.size > 0) {
          await Promise.all(inflight);
        }

        if (!qState.cancelled) {
          const shaHex = C.bytesToHex(hasher.digest());
          const finRes = await apiEncryptedPostJson(
            "/api/v1/uploads/" + initRes.upload_id + "/finalize",
            session.deviceId + "|upload_fin|" + initRes.upload_id,
            session.deviceId + "|upload_fin_res",
            { sha256: shaHex }
          );
          if (finRes.item) {
            items = [finRes.item].concat(items.filter((x) => x.item_id !== finRes.item.item_id));
            renderFeed();
          }
          activeQueues.delete(qid);
          renderQueue();
          scheduleSleepIfIdle();
        }
      } catch (err) {
        qState.error = mapErrorCode(err.code);
        renderQueue();
        scheduleSleepIfIdle();
      }
    }
  }

  // ---- Transparent Signature Pad ----
  function redrawSigCanvas() {
    const canvas = $("sigCanvas");
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.scale(dpr, dpr);
    ctx.strokeStyle = "#111111";
    ctx.lineWidth = 3;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    for (const stroke of sigStrokes) {
      if (!stroke.length) continue;
      ctx.beginPath();
      ctx.moveTo(stroke[0].x, stroke[0].y);
      for (let i = 1; i < stroke.length; i++) {
        ctx.lineTo(stroke[i].x, stroke[i].y);
      }
      ctx.stroke();
    }
  }

  function resizeSigCanvas() {
    const canvas = $("sigCanvas");
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(260, Math.floor(rect.width * dpr));
    canvas.height = Math.max(180, Math.floor(rect.height * dpr));
    redrawSigCanvas();
  }

  function setupSignaturePad() {
    const canvas = $("sigCanvas");
    function ptFromEvent(ev) {
      const rect = canvas.getBoundingClientRect();
      return { x: ev.clientX - rect.left, y: ev.clientY - rect.top };
    }

    canvas.addEventListener("pointerdown", (ev) => {
      ev.preventDefault();
      canvas.setPointerCapture(ev.pointerId);
      sigDrawing = true;
      const pt = ptFromEvent(ev);
      sigCurrentStroke = [pt];
      sigStrokes.push(sigCurrentStroke);
      const ctx = canvas.getContext("2d");
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.fillStyle = "#111111";
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 1.5, 0, Math.PI * 2);
      ctx.fill();
    });
    canvas.addEventListener("pointermove", (ev) => {
      if (!sigDrawing || !sigCurrentStroke) return;
      ev.preventDefault();
      const prev = sigCurrentStroke[sigCurrentStroke.length - 1];
      const next = ptFromEvent(ev);
      sigCurrentStroke.push(next);
      const ctx = canvas.getContext("2d");
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.strokeStyle = "#111111";
      ctx.lineWidth = 3;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      ctx.beginPath();
      ctx.moveTo(prev.x, prev.y);
      ctx.lineTo(next.x, next.y);
      ctx.stroke();
    });
    function endStroke() {
      sigDrawing = false;
      sigCurrentStroke = null;
    }
    canvas.addEventListener("pointerup", endStroke);
    canvas.addEventListener("pointercancel", endStroke);

    $("openSigBtn").addEventListener("click", () => {
      $("sigModal").classList.remove("hidden");
      resizeSigCanvas();
    });
    $("closeSigBtn").addEventListener("click", () => $("sigModal").classList.add("hidden"));
    $("sigClearBtn").addEventListener("click", () => {
      sigStrokes = [];
      redrawSigCanvas();
    });
    $("sigUndoBtn").addEventListener("click", () => {
      sigStrokes.pop();
      redrawSigCanvas();
    });
    $("sigSendBtn").addEventListener("click", async () => {
      if (!sigStrokes.length || !session) return;
      const dataUrl = canvas.toDataURL("image/png");
      const pngB64 = dataUrl.split(",")[1];
      const resImg = await apiEncryptedPostJson(
        "/api/v1/clipboard/image",
        session.deviceId + "|clip_image",
        session.deviceId + "|clip_image_res",
        { filename: "signature_" + Date.now() + ".png", png_b64: pngB64, save_to_disk: true }
      );
      if (resImg.item) {
        items = [resImg.item].concat(items.filter((x) => x.item_id !== resImg.item.item_id));
        renderFeed();
      }
      sigStrokes = [];
      redrawSigCanvas();
      $("sigModal").classList.add("hidden");
    });
  }

  async function loadBootstrap() {
    const pt = await apiEncryptedGet("/api/v1/bootstrap", session.deviceId + "|bootstrap");
    const data = JSON.parse(C.utf8Decode(pt));
    session.pcName = data.pc_name || session.pcName;
    pcPaused = !!data.paused;
    settings = data.settings || settings;
    items = data.items || [];
    showMainView();
  }

  function stopHeartbeat() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (pongTimeoutTimer) {
      clearTimeout(pongTimeoutTimer);
      pongTimeoutTimer = null;
    }
  }

  function clearReconnectTimer() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  }

  function startHeartbeat(sock) {
    stopHeartbeat();
    heartbeatTimer = setInterval(() => {
      if (sock.readyState !== WebSocket.OPEN || document.hidden || isSleeping) return;
      if (Date.now() - lastWsActivity < 40000) return;
      try {
        sock.send(JSON.stringify({ type: "ping" }));
        pongTimeoutTimer = setTimeout(() => {
          try { sock.close(); } catch (_e) {}
        }, 8000);
      } catch (_e) {}
    }, 45000);
  }

  function enterBackgroundSleep() {
    if (!session || !document.hidden || hasRunningTransfers()) return;
    isSleeping = true;
    if (sleepTimer) {
      clearTimeout(sleepTimer);
      sleepTimer = null;
    }
    clearReconnectTimer();
    stopHeartbeat();
    releaseWakeLock();
    if (ws) {
      const old = ws;
      ws = null;
      try { old.close(1000, "sleep"); } catch (_e) {}
    }
    renderConnPill("sleeping");
  }

  function scheduleSleepIfIdle() {
    if (!batterySaver || !session || !document.hidden || hasRunningTransfers() || isSleeping) return;
    if (sleepTimer) clearTimeout(sleepTimer);
    sleepTimer = setTimeout(enterBackgroundSleep, 10000);
  }

  function connectWebSocket() {
    if (!session || isSleeping) return;
    if (document.hidden && !hasRunningTransfers()) return;
    if (typeof navigator !== "undefined" && navigator.onLine === false) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    clearReconnectTimer();

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const sock = new WebSocket(proto + "//" + window.location.host + "/ws");
    ws = sock;
    sock.binaryType = "arraybuffer";

    sock.addEventListener("open", () => {
      reconnectAttempts = 0;
      lastWsActivity = Date.now();
      const ts = String(Math.floor(Date.now() / 1000));
      const nonce = C.bytesToHex(C.randomBytes(12));
      const sig = C.bytesToHex(C.hmacSha256(session.keyBytes, C.utf8Encode("WS\n/ws\n" + ts + "\n" + nonce + "\n")));
      sock.send(JSON.stringify({
        type: "auth",
        device_id: session.deviceId,
        timestamp: ts,
        nonce: nonce,
        auth: sig,
      }));
      startHeartbeat(sock);
      renderConnPill();
    });

    sock.addEventListener("message", (ev) => {
      lastWsActivity = Date.now();
      if (typeof ev.data === "string") {
        try {
          const ctrl = JSON.parse(ev.data);
          if (ctrl && ctrl.type === "pong" && pongTimeoutTimer) {
            clearTimeout(pongTimeoutTimer);
            pongTimeoutTimer = null;
          }
        } catch (_e) {}
        return;
      }
      if (!(ev.data instanceof ArrayBuffer)) return;
      try {
        const dec = C.aeadDecrypt(
          session.keyBytes,
          new Uint8Array(ev.data),
          C.DIR_PC_TO_PHONE,
          C.utf8Encode(session.deviceId + "|ws")
        );
        const msg = JSON.parse(C.utf8Decode(dec.plaintext));
        if (msg.type === "hello") {
          pcPaused = !!msg.paused;
          session.pcName = msg.pc_name || session.pcName;
          renderPauseBanner();
          renderConnPill();
        } else if (msg.type === "item_added" && msg.item) {
          items = [msg.item].concat(items.filter((x) => x.item_id !== msg.item.item_id));
          renderFeed();
        } else if (msg.type === "item_deleted") {
          items = items.filter((x) => x.item_id !== msg.item_id);
          renderFeed();
        } else if (msg.type === "feed_cleared") {
          items = [];
          renderFeed();
        } else if (msg.type === "pause_changed") {
          pcPaused = !!msg.paused;
          renderPauseBanner();
        } else if (msg.type === "settings_changed" && msg.settings) {
          settings = msg.settings;
        }
      } catch (_e) {}
    });

    sock.addEventListener("close", (ev) => {
      if (ws === sock) ws = null;
      stopHeartbeat();
      if (ev.code === 4401) {
        handleAuthLost();
        return;
      }
      if (isSleeping) {
        renderConnPill("sleeping");
        return;
      }
      if ((document.hidden && !hasRunningTransfers()) || (typeof navigator !== "undefined" && navigator.onLine === false)) {
        renderConnPill("paused_reconnect");
        return;
      }
      if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
        renderConnPill("paused_reconnect");
        return;
      }
      const delay = RECONNECT_SCHEDULE_MS[Math.min(reconnectAttempts, RECONNECT_SCHEDULE_MS.length - 1)];
      reconnectAttempts += 1;
      renderConnPill("reconnecting");
      clearReconnectTimer();
      reconnectTimer = setTimeout(connectWebSocket, delay);
    });
  }

  async function handlePairSubmit() {
    if (!pairParams) {
      showPairView(t("mobile_no_qr"));
      return;
    }
    const pin = $("pinInput").value.replace(/\D/g, "").slice(0, 6);
    if (pin.length !== 6) {
      showPairView(t("err_invalid_pin"));
      return;
    }
    $("pairError").classList.add("hidden");
    $("connectBtn").disabled = true;

    try {
      const chRes = await fetch("/api/pair/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pair_id: pairParams.pairId }),
      });
      if (!chRes.ok) throw await extractApiError(chRes);
      const chData = await chRes.json();
      const serverNonce = C.b64UrlToBytes(chData.server_nonce);
      const clientNonce = C.randomBytes(32);

      const pairingKey = C.hkdfSha256(
        pairParams.qrSecret,
        C.utf8Encode(pairParams.pairId),
        C.utf8Encode("clipbeam-pair-v1:" + pin),
        32
      );
      const clientProof = C.hmacSha256(
        pairingKey,
        C.concatBytes(C.utf8Encode("client:" + pairParams.pairId), serverNonce, clientNonce)
      );

      const compRes = await fetch("/api/pair/complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pair_id: pairParams.pairId,
          challenge_id: chData.challenge_id,
          client_nonce: C.bytesToB64Url(clientNonce),
          client_proof: C.bytesToB64Url(clientProof),
          device_name: $("deviceNameInput").value.trim() || "Phone",
        }),
      });
      if (!compRes.ok) throw await extractApiError(compRes);
      const compData = await compRes.json();

      const expectedSrv = C.hmacSha256(
        pairingKey,
        C.concatBytes(C.utf8Encode("server:" + compData.device_id), serverNonce, clientNonce)
      );
      if (!C.constantTimeEqual(expectedSrv, C.b64UrlToBytes(compData.server_proof))) {
        throw new Error("SERVER_PROOF_MISMATCH");
      }

      const sessionKey = C.hkdfSha256(
        pairingKey,
        C.concatBytes(serverNonce, clientNonce),
        C.utf8Encode("clipbeam-session-v1:" + compData.device_id),
        32
      );
      session = {
        deviceId: compData.device_id,
        keyBytes: sessionKey,
        pcName: compData.pc_name || "PC",
        remember: !!compData.remember_allowed,
      };
      saveSession(session);
      pairParams = null;
      await loadBootstrap();
      connectWebSocket();
    } catch (err) {
      showPairView(mapErrorCode(err.code));
    } finally {
      $("connectBtn").disabled = false;
    }
  }

  async function init() {
    const res = await fetch("/static/i18n.json");
    i18nDict = await res.json();
    currentLang = detectLang();
    const savedTheme = window.localStorage.getItem("clipbeam_theme");
    applyTheme(savedTheme || "dark");
    applyContrast(window.localStorage.getItem("clipbeam_contrast") === "1");
    applyTranslations();
    setupSignaturePad();

    $("mobileSettingsBtn").addEventListener("click", () => $("mobileSettingsModal").classList.remove("hidden"));
    $("closeMobileSettingsBtn").addEventListener("click", () => $("mobileSettingsModal").classList.add("hidden"));

    $("mobileThemeBtn").addEventListener("click", () => {
      applyTheme(currentTheme === "dark" ? "light" : "dark");
    });

    $("mobileLangSelect").addEventListener("change", (e) => {
      currentLang = e.target.value;
      window.localStorage.setItem("clipbeam_lang", currentLang);
      applyTranslations();
    });

    $("mobileContrastBtn").addEventListener("click", () => {
      applyContrast(!highContrast);
    });

    $("batterySaverCheck").checked = batterySaver;
    $("batterySaverCheck").addEventListener("change", (e) => {
      batterySaver = !!e.target.checked;
      window.localStorage.setItem("clipbeam_battery_saver", batterySaver ? "1" : "0");
    });

    $("compressPhotosCheck").checked = compressPhotos;
    $("compressPhotosCheck").addEventListener("change", (e) => {
      compressPhotos = !!e.target.checked;
      window.localStorage.setItem("clipbeam_compress_photos", compressPhotos ? "1" : "0");
    });

    $("mobileConnPill").style.cursor = "pointer";
    $("mobileConnPill").addEventListener("click", () => {
      if (!session) return;
      if (isSleeping || !ws || ws.readyState !== WebSocket.OPEN) {
        lastResumeTs = 0;
        resumeFromBackground();
      }
    });

    $("connectBtn").addEventListener("click", handlePairSubmit);
    $("pinInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") handlePairSubmit();
    });

    $("disconnectBtn").addEventListener("click", async () => {
      if (session) {
        const path = "/api/v1/session/disconnect";
        await fetch(path, { method: "POST", headers: signedHeaders("POST", path, new Uint8Array(0)) }).catch(() => {});
      }
      clearSession();
      $("mobileSettingsModal").classList.add("hidden");
      showPairView("");
    });

    $("pickPhotosBtn").addEventListener("click", () => $("mobileFileInput").click());
    $("cameraSnapBtn").addEventListener("click", () => $("mobileCameraInput").click());

    async function handleFileSelection(e) {
      if (e.target.files && e.target.files.length) {
        const files = Array.from(e.target.files);
        e.target.value = "";
        await uploadFilesSequential(files);
      }
    }
    $("mobileFileInput").addEventListener("change", handleFileSelection);
    $("mobileCameraInput").addEventListener("change", handleFileSelection);

    $("sendTextBtn").addEventListener("click", async () => {
      const val = $("textInput").value;
      if (!val.trim()) return;
      const resText = await apiEncryptedPostJson(
        "/api/v1/clipboard/text",
        session.deviceId + "|clip_text",
        session.deviceId + "|clip_text_res",
        { text: val }
      );
      $("textInput").value = "";
      if (resText.item) {
        items = [resText.item].concat(items.filter((x) => x.item_id !== resText.item.item_id));
        renderFeed();
      }
    });

    function resumeFromBackground() {
      if (sleepTimer) {
        clearTimeout(sleepTimer);
        sleepTimer = null;
      }
      if (!session) return;
      if (typeof navigator !== "undefined" && navigator.onLine === false) return;
      const now = Date.now();
      if (now - lastResumeTs < 300) return;
      lastResumeTs = now;
      isSleeping = false;
      reconnectAttempts = 0;
      loadBootstrap().catch(() => {});
      connectWebSocket();
      if (hasRunningTransfers()) acquireWakeLock();
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        releaseWakeLock();
        scheduleSleepIfIdle();
      } else {
        resumeFromBackground();
      }
    });
    window.addEventListener("pageshow", resumeFromBackground);
    window.addEventListener("online", resumeFromBackground);
    window.addEventListener("offline", () => {
      clearReconnectTimer();
      stopHeartbeat();
      renderConnPill("paused_reconnect");
    });

    pairParams = parseHashFragment();
    if (pairParams) {
      showPairView("");
      return;
    }
    session = loadStoredSession();
    if (session) {
      try {
        await loadBootstrap();
        connectWebSocket();
        return;
      } catch (_e) {
        clearSession();
      }
    }
    showPairView("");
  }

  init().catch(() => {});
})();

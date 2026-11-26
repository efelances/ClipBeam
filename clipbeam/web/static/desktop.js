/* ClipBeam Desktop UI Controller */
(function () {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const DESKTOP_TOKEN = params.get("t") || window.sessionStorage.getItem("cb_desktop_token") || "";
  if (DESKTOP_TOKEN) {
    window.sessionStorage.setItem("cb_desktop_token", DESKTOP_TOKEN);
  }

  let i18nDict = {};
  let currentLang = "en";
  let stateData = null;
  let qrVisible = true;
  let ws = null;

  function $(id) {
    return document.getElementById(id);
  }

  function detectDefaultLang() {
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

  function applyTranslations() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    const langSel = $("langSelect");
    if (langSel) langSel.value = currentLang;
    updateThemeBtn();
    if (stateData) {
      renderHeaderStatus();
      renderPause();
      renderQr();
      renderDropSub();
      renderFeed();
      renderDevices();
    }
  }

  function updateThemeBtn() {
    const btn = $("themeBtn");
    if (!btn) return;
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    btn.textContent = isDark ? t("theme_light") : t("theme_dark");
  }

  function applyTheme(theme) {
    if (theme === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    updateThemeBtn();
  }

  function applyContrast(high) {
    if (high) {
      document.documentElement.setAttribute("data-contrast", "high");
    } else {
      document.documentElement.removeAttribute("data-contrast");
    }
  }

  async function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {}, {
      "X-Desktop-Token": DESKTOP_TOKEN,
    });
    const res = await fetch(path, Object.assign({}, opts, { headers: headers }));
    if (!res.ok) {
      let errText = res.statusText;
      try {
        const j = await res.json();
        errText = (j && j.detail && j.detail.code) || j.code || errText;
      } catch (_e) {}
      throw new Error(errText);
    }
    return res.json();
  }

  function renderHeaderStatus() {
    const devices = (stateData && stateData.devices) || [];
    const onlineCount = devices.filter((d) => d.online).length;
    const pill = $("connPill");
    const text = $("connText");
    if (onlineCount > 0) {
      pill.classList.add("online");
      text.textContent = t("devices_count", { n: onlineCount });
    } else {
      pill.classList.remove("online");
      text.textContent = t("status_offline");
    }
  }

  function renderPause() {
    const paused = !!(stateData && stateData.paused);
    const btn = $("pauseBtn");
    const hint = $("pauseHint");
    if (paused) {
      btn.classList.add("btn-danger");
      btn.textContent = t("pause_btn_active");
      hint.classList.remove("hidden");
    } else {
      btn.classList.remove("btn-danger");
      btn.textContent = t("pause_btn_idle");
      hint.classList.add("hidden");
    }
  }

  function renderDropSub() {
    const mb = (stateData && stateData.settings && stateData.settings.max_download_mb) || 150;
    $("dropSub").textContent = t("drop_sub", { mb: mb });
  }

  function renderQr() {
    const qr = stateData && stateData.qr;
    const qrBody = $("qrBody");
    const miniBtn = $("showQrMiniBtn");
    const toggleBtn = $("toggleQrBtn");
    if (qrVisible) {
      qrBody.classList.remove("hidden");
      miniBtn.classList.add("hidden");
      toggleBtn.textContent = t("hide_qr");
    } else {
      qrBody.classList.add("hidden");
      miniBtn.classList.remove("hidden");
      toggleBtn.textContent = t("show_qr");
    }

    if (!qr || !qr.active) {
      $("qrBox").textContent = "";
      $("pinDisplay").textContent = "------";
      $("urlText").textContent = "";
      $("expiryText").textContent = t("expired_msg");
      return;
    }

    const parser = new DOMParser();
    const doc = parser.parseFromString(qr.svg || "", "image/svg+xml");
    const svgEl = doc.documentElement;
    const box = $("qrBox");
    box.textContent = "";
    if (svgEl && svgEl.tagName.toLowerCase() === "svg") {
      box.appendChild(document.importNode(svgEl, true));
    }
    $("pinDisplay").textContent = qr.pin || "------";
    $("urlText").textContent = (qr.url || "").split("#")[0];
    updateExpiryCountdown();

    const ifaces = (stateData && stateData.interfaces) || [];
    const nicRow = $("nicRow");
    const nicSel = $("nicSelect");
    if (ifaces.length > 1) {
      nicRow.classList.remove("hidden");
      nicSel.textContent = "";
      for (const iface of ifaces) {
        const opt = document.createElement("option");
        opt.value = iface.ip;
        opt.textContent = iface.name + " (" + iface.ip + ")";
        if (iface.ip === stateData.lan_ip) opt.selected = true;
        nicSel.appendChild(opt);
      }
    } else {
      nicRow.classList.add("hidden");
    }
  }

  function updateExpiryCountdown() {
    const qr = stateData && stateData.qr;
    if (!qr || !qr.active || !qr.expires_at) return;
    const left = Math.max(0, Math.ceil(qr.expires_at - Date.now() / 1000));
    $("expiryText").textContent = left > 0 ? t("expires_in", { s: left }) : t("expired_msg");
  }

  function formatSize(bytes) {
    if (!bytes) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function renderFeed() {
    const items = (stateData && stateData.items) || [];
    const emptyEl = $("feedEmpty");
    const listEl = $("feedList");
    listEl.textContent = "";
    if (!items.length) {
      emptyEl.classList.remove("hidden");
      return;
    }
    emptyEl.classList.add("hidden");

    for (const item of items) {
      const card = document.createElement("div");
      card.className = "feed-item";

      const meta = document.createElement("div");
      meta.className = "feed-meta";
      const dirSpan = document.createElement("span");
      dirSpan.textContent = item.direction === "pc_to_phone" ? t("dir_pc_to_phone") : t("dir_phone_to_pc");
      const timeSpan = document.createElement("span");
      timeSpan.textContent = new Date(item.created_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      meta.appendChild(dirSpan);
      meta.appendChild(timeSpan);
      card.appendChild(meta);

      if (item.text) {
        const textDiv = document.createElement("div");
        textDiv.className = "feed-text";
        textDiv.textContent = item.text;
        card.appendChild(textDiv);
      }

      if (item.preview_b64) {
        const img = document.createElement("img");
        img.className = "feed-thumb";
        img.alt = item.filename || "image";
        img.src = "data:image/png;base64," + item.preview_b64;
        card.appendChild(img);
      }

      if (item.filename) {
        const nameDiv = document.createElement("div");
        nameDiv.style.fontWeight = "600";
        nameDiv.textContent = item.filename + " (" + formatSize(item.size) + ")";
        card.appendChild(nameDiv);
      }

      const actions = document.createElement("div");
      actions.className = "feed-actions";

      if (item.text || item.kind === "image") {
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-sm";
        copyBtn.textContent = t("copy");
        copyBtn.addEventListener("click", async () => {
          await apiFetch("/api/desktop/items/" + encodeURIComponent(item.item_id) + "/copy", { method: "POST" });
          copyBtn.textContent = t("copied");
          setTimeout(() => { copyBtn.textContent = t("copy"); }, 1200);
        });
        actions.appendChild(copyBtn);
      }

      if (item.local_path) {
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-sm";
        revBtn.textContent = t("reveal");
        revBtn.addEventListener("click", async () => {
          await apiFetch("/api/desktop/items/" + encodeURIComponent(item.item_id) + "/reveal", { method: "POST" });
        });
        actions.appendChild(revBtn);
      }

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-sm";
      delBtn.textContent = t("delete");
      delBtn.addEventListener("click", async () => {
        await apiFetch("/api/desktop/items/" + encodeURIComponent(item.item_id), { method: "DELETE" });
      });
      actions.appendChild(delBtn);

      card.appendChild(actions);
      listEl.appendChild(card);
    }
  }

  function renderDevices() {
    const list = $("devicesList");
    const devices = (stateData && stateData.devices) || [];
    list.textContent = "";
    if (!devices.length) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = t("no_devices");
      list.appendChild(empty);
      return;
    }
    for (const d of devices) {
      const row = document.createElement("div");
      row.className = "feed-item row";
      const info = document.createElement("div");
      const name = document.createElement("div");
      name.style.fontWeight = "600";
      name.textContent = d.name;
      const sub = document.createElement("div");
      sub.className = "hint";
      sub.textContent = (d.online ? t("device_online") + " · " : "") + (d.persistent ? t("device_saved") : t("device_temp"));
      info.appendChild(name);
      info.appendChild(sub);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-sm btn-danger";
      btn.textContent = t("revoke");
      btn.addEventListener("click", async () => {
        const res = await apiFetch("/api/desktop/devices/" + encodeURIComponent(d.device_id) + "/revoke", { method: "POST" });
        stateData.devices = res.devices;
        renderDevices();
        renderHeaderStatus();
      });

      row.appendChild(info);
      row.appendChild(btn);
      list.appendChild(row);
    }
  }

  function populateSettingsModal() {
    const s = stateData.settings;
    $("saveDirInput").value = s.save_dir;
    $("uploadLimitInput").value = s.max_upload_mb;
    $("downloadLimitInput").value = s.max_download_mb;
    $("blockExecCheck").checked = !!s.block_executables;
    $("rememberCheck").checked = !!s.remember_devices;
    $("settingsStatus").textContent = "";
    renderDevices();
  }

  async function stageFileList(files) {
    for (const file of files) {
      await fetch("/api/desktop/files/upload-stage", {
        method: "POST",
        headers: {
          "X-Desktop-Token": DESKTOP_TOKEN,
          "X-Filename": encodeURIComponent(file.name),
          "X-Mime": file.type || "application/octet-stream",
        },
        body: file,
      });
    }
  }

  function connectDesktopWs() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(proto + "//" + window.location.host + "/ws/desktop");
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ token: DESKTOP_TOKEN }));
    });
    ws.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "item_added" && msg.item) {
          stateData.items = [msg.item].concat(stateData.items.filter((x) => x.item_id !== msg.item.item_id));
          renderFeed();
        } else if (msg.type === "item_deleted") {
          stateData.items = stateData.items.filter((x) => x.item_id !== msg.item_id);
          renderFeed();
        } else if (msg.type === "pause_changed") {
          stateData.paused = !!msg.paused;
          renderPause();
        } else if (msg.type === "pairing_updated") {
          if (msg.qr) stateData.qr = msg.qr;
          if (msg.devices) stateData.devices = msg.devices;
          renderQr();
          renderDevices();
          renderHeaderStatus();
        } else if (msg.type === "devices_updated") {
          stateData.devices = msg.devices || [];
          renderDevices();
          renderHeaderStatus();
        } else if (msg.type === "settings_changed") {
          if (msg.settings) stateData.settings = msg.settings;
          if (msg.lan_ip) stateData.lan_ip = msg.lan_ip;
          if (msg.qr) stateData.qr = msg.qr;
          if (msg.devices) stateData.devices = msg.devices;
          applyTheme(stateData.settings.theme);
          applyContrast(stateData.settings.high_contrast);
          renderQr();
          renderDropSub();
          renderDevices();
        } else if (msg.type === "show_qr") {
          qrVisible = true;
          renderQr();
        }
      } catch (_e) {}
    });
    ws.addEventListener("close", () => {
      setTimeout(connectDesktopWs, 1500);
    });
  }

  async function init() {
    const res = await fetch("/static/i18n.json");
    i18nDict = await res.json();
    stateData = await apiFetch("/api/desktop/state");

    const sLang = stateData.settings.language;
    currentLang = sLang && sLang !== "auto" ? sLang : detectDefaultLang();
    applyTheme(stateData.settings.theme);
    applyContrast(stateData.settings.high_contrast);
    applyTranslations();

    $("themeBtn").addEventListener("click", async () => {
      const next = stateData.settings.theme === "dark" ? "light" : "dark";
      stateData.settings.theme = next;
      applyTheme(next);
      await apiFetch("/api/desktop/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ theme: next }),
      });
    });

    $("langSelect").addEventListener("change", async (e) => {
      currentLang = e.target.value;
      applyTranslations();
      await apiFetch("/api/desktop/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ language: currentLang }),
      });
    });

    $("contrastBtn").addEventListener("click", async () => {
      const next = !stateData.settings.high_contrast;
      stateData.settings.high_contrast = next;
      applyContrast(next);
      await apiFetch("/api/desktop/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ high_contrast: next }),
      });
    });

    $("pauseBtn").addEventListener("click", async () => {
      const resPause = await apiFetch("/api/desktop/pause", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paused: !stateData.paused }),
      });
      stateData.paused = resPause.paused;
      renderPause();
    });

    $("newCodeBtn").addEventListener("click", async () => {
      const resQr = await apiFetch("/api/desktop/pairing/new", { method: "POST" });
      stateData.qr = resQr.qr;
      qrVisible = true;
      renderQr();
    });

    $("toggleQrBtn").addEventListener("click", () => {
      qrVisible = !qrVisible;
      renderQr();
    });
    $("showQrMiniBtn").addEventListener("click", () => {
      qrVisible = true;
      renderQr();
    });

    $("nicSelect").addEventListener("change", async (e) => {
      const resPatch = await apiFetch("/api/desktop/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preferred_ip: e.target.value }),
      });
      stateData.lan_ip = resPatch.lan_ip;
      stateData.qr = resPatch.qr;
      renderQr();
    });

    $("chooseFilesBtn").addEventListener("click", async (e) => {
      e.stopPropagation();
      if (window.pywebview && window.pywebview.api && window.pywebview.api.pick_files) {
        const paths = await window.pywebview.api.pick_files();
        if (paths && paths.length) {
          await apiFetch("/api/desktop/files/stage", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ paths: paths }),
          });
        }
      } else {
        $("desktopFileInput").click();
      }
    });

    $("dropZone").addEventListener("click", () => $("chooseFilesBtn").click());
    $("desktopFileInput").addEventListener("change", async (e) => {
      if (e.target.files && e.target.files.length) {
        await stageFileList(e.target.files);
        e.target.value = "";
      }
    });
    $("dropZone").addEventListener("dragover", (e) => {
      e.preventDefault();
      $("dropZone").classList.add("dragover");
    });
    $("dropZone").addEventListener("dragleave", () => $("dropZone").classList.remove("dragover"));
    $("dropZone").addEventListener("drop", async (e) => {
      e.preventDefault();
      $("dropZone").classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
        await stageFileList(e.dataTransfer.files);
      }
    });

    $("settingsBtn").addEventListener("click", () => {
      populateSettingsModal();
      $("settingsModal").classList.remove("hidden");
    });
    $("closeSettingsBtn").addEventListener("click", () => $("settingsModal").classList.add("hidden"));

    $("browseFolderBtn").addEventListener("click", async () => {
      if (window.pywebview && window.pywebview.api && window.pywebview.api.pick_folder) {
        const folder = await window.pywebview.api.pick_folder();
        if (folder) $("saveDirInput").value = folder;
      }
    });

    $("revokeAllBtn").addEventListener("click", async () => {
      await apiFetch("/api/desktop/devices/revoke-all", { method: "POST" });
      stateData.devices = [];
      renderDevices();
      renderHeaderStatus();
    });

    $("saveSettingsBtn").addEventListener("click", async () => {
      const payload = {
        save_dir: $("saveDirInput").value.trim(),
        max_upload_mb: Number($("uploadLimitInput").value),
        max_download_mb: Number($("downloadLimitInput").value),
        block_executables: $("blockExecCheck").checked,
        remember_devices: $("rememberCheck").checked,
      };
      const resSave = await apiFetch("/api/desktop/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      stateData.settings = resSave.settings;
      $("settingsStatus").textContent = t("settings_saved");
      renderDropSub();
    });

    connectDesktopWs();
    setInterval(updateExpiryCountdown, 1000);
  }

  init().catch(() => {});
})();

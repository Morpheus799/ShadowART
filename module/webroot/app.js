(() => {
  "use strict";

  const CTL = "/data/adb/modules/shadowart/shadowart-ctl.sh";
  const PAGES = ["overview", "scope", "settings"];
  const PAGE_TITLES = { overview: "ShadowART", scope: "作用域", settings: "设置" };
  let cbSeq = 0;

  const state = {
    pageIndex: 0,
    loaded: false,
    modVersion: "",
    uname: "",
    targetKmi: "",
    activeVariant: "",
    cfgEnabled: 1,
    cfgDefaultEnabled: 0,
    cfgPolicyMode: 1,
    cfgTargetSo: "libart.so",
    cfgAllowRootCross: 1,
    kernelStatus: {},
    kernelUidRules: [], // [{ uid, mode }]
    users: [{ id: "0", name: "机主" }],
    selectedUser: "0",
    appRules: {},       // "${userId}:${pkg}" -> "0" | "1" | "2"
    pkgLabels: {},      // pkg -> appLabel
    userAppsCache: {},  // userId -> [{ pkg, label, uid, isSystem }]
    expandedKey: null,  // "${userId}:${pkg}"
    loadingUser: null,
    filter: "all",
    showSystem: false,
    query: "",
    lastLogs: ""
  };

  function hasKsu() {
    return typeof window.ksu !== "undefined" && typeof window.ksu.exec === "function";
  }

  function ksuExec(cmd) {
    if (!hasKsu()) {
      return Promise.resolve({ errno: 1, stdout: "", stderr: "未处于 KernelSU WebView 环境" });
    }
    return new Promise((resolve) => {
      const cb = `__shadowart_cb_${Date.now()}_${cbSeq++}`;
      window[cb] = (errno, stdout, stderr) => {
        delete window[cb];
        resolve({ errno: Number(errno), stdout: stdout || "", stderr: stderr || "" });
      };
      try {
        window.ksu.exec(cmd, "{}", cb);
      } catch (err) {
        delete window[cb];
        resolve({ errno: 1, stdout: "", stderr: String(err) });
      }
    });
  }

  function notify(msg) {
    const box = document.getElementById("toastBox");
    const text = document.getElementById("toastText");
    text.textContent = msg;
    box.classList.add("show");
    clearTimeout(notify._t);
    notify._t = setTimeout(() => box.classList.remove("show"), 2400);
  }

  function ruleKey(userId, pkg) {
    return `${userId}:${pkg}`;
  }

  function modeLabel(mode) {
    if (mode === "0") return "关闭";
    if (mode === "1") return "策略 A";
    if (mode === "2") return "策略 B";
    return "默认";
  }

  function getDefaultKey() {
    if (!state.cfgDefaultEnabled) return "off";
    return state.cfgPolicyMode === 0 ? "a" : "b";
  }

  function getDefaultLabel() {
    if (!state.cfgDefaultEnabled) return "关闭（白名单）";
    return state.cfgPolicyMode === 0 ? "策略 A（静默丢弃）" : "策略 B（双写）";
  }

  function getUserName(userId) {
    const found = state.users.find((u) => u.id === String(userId));
    return found ? `${found.name} (${found.id})` : `用户 ${userId}`;
  }

  function countRulesForUser(userId) {
    const prefix = `${userId}:`;
    let count = 0;
    for (const k of Object.keys(state.appRules)) {
      if (k.startsWith(prefix)) count++;
    }
    return count;
  }

  function parseKvLines(text) {
    const out = {};
    for (const raw of text.split(/\r?\n/)) {
      const idx = raw.indexOf("=");
      if (idx > 0) {
        out[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
      }
    }
    return out;
  }

  function parseStateOutput(stdout) {
    const sections = { META: "", USERS: "", STATUS: "", UID_RULES: "", APPS: "" };
    let cur = null;
    for (const line of stdout.split(/\r?\n/)) {
      const m = line.match(/^===([A-Z_]+)===$/);
      if (m) {
        cur = m[1];
        continue;
      }
      if (cur && Object.prototype.hasOwnProperty.call(sections, cur)) {
        sections[cur] += line + "\n";
      }
    }

    const meta = parseKvLines(sections.META);
    state.loaded = meta.LOADED === "1";
    state.modVersion = meta.MOD_VERSION || "";
    state.uname = meta.UNAME || "";
    state.targetKmi = meta.TARGET_KMI || "";
    state.activeVariant = meta.ACTIVE_VARIANT || meta.DETECTED_VARIANT || "";
    state.cfgEnabled = meta.CFG_ENABLED === "0" ? 0 : 1;
    state.cfgDefaultEnabled = meta.CFG_DEFAULT_ENABLED === "1" ? 1 : 0;
    state.cfgPolicyMode = meta.CFG_POLICY_MODE === "0" ? 0 : 1;
    state.cfgTargetSo = meta.CFG_TARGET_SO || "libart.so";
    state.cfgAllowRootCross = meta.CFG_ALLOW_ROOT_CROSS_READ === "0" ? 0 : 1;
    state.kernelStatus = parseKvLines(sections.STATUS);

    const parsedUsers = [];
    for (const raw of sections.USERS.split(/\r?\n/)) {
      const m = raw.trim().match(/^(\d+)\s+(.+)$/);
      if (m) parsedUsers.push({ id: m[1], name: m[2].trim() });
    }
    if (parsedUsers.length > 0) {
      state.users = parsedUsers;
      if (!state.users.some((u) => u.id === state.selectedUser)) {
        state.selectedUser = state.users[0].id;
      }
    }

    const uidRules = [];
    for (const raw of sections.UID_RULES.split(/\r?\n/)) {
      const m = raw.trim().match(/^(\d+):([012])$/);
      if (m) uidRules.push({ uid: m[1], mode: m[2] });
    }
    uidRules.sort((a, b) => Number(a.uid) - Number(b.uid));
    state.kernelUidRules = uidRules;

    const rules = {};
    for (const raw of sections.APPS.split(/\r?\n/)) {
      const parts = raw.trim().split(/\s+/);
      if (parts.length >= 3 && /^\d+$/.test(parts[0]) && ["0", "1", "2"].includes(parts[2])) {
        rules[ruleKey(parts[0], parts[1])] = parts[2];
      } else if (parts.length >= 2 && ["0", "1", "2"].includes(parts[1])) {
        rules[ruleKey("0", parts[0])] = parts[1];
      }
    }
    state.appRules = rules;
  }

  function switchPage(idx) {
    const clamped = Math.max(0, Math.min(PAGES.length - 1, idx));
    state.pageIndex = clamped;
    const pageId = PAGES[clamped];

    const track = document.getElementById("swipeTrack");
    track.classList.remove("is-dragging");
    track.style.transform = `translate3d(${-clamped * 33.333333}%, 0, 0)`;

    document.querySelectorAll(".swipe-page").forEach((sec, i) => {
      if (i === clamped) sec.removeAttribute("inert");
      else sec.setAttribute("inert", "");
    });

    document.querySelectorAll(".nav-tab").forEach((tab, i) => {
      tab.classList.toggle("active", i === clamped);
    });

    document.getElementById("screenTitle").textContent = PAGE_TITLES[pageId];
    document.getElementById("versionPill").style.display = clamped === 0 ? "" : "none";

    if (pageId === "scope") {
      ensureUserPackagesLoaded(state.selectedUser);
    }
  }

  function renderOverview() {
    const heroCard = document.getElementById("heroCard");
    const heroTitle = document.getElementById("heroTitle");
    const heroSubLabel = document.getElementById("heroSubLabel");
    const loadBadgeText = document.getElementById("loadBadgeText");
    const kernelInfo = document.getElementById("kernelInfo");

    if (state.modVersion) {
      document.getElementById("versionPill").textContent = state.modVersion;
      document.getElementById("aboutVer").textContent = state.modVersion;
    }
    if (state.targetKmi) {
      const aboutSub = document.getElementById("aboutSub");
      if (aboutSub) aboutSub.textContent = `Passive Execute-Only Shadow Page · ${state.targetKmi}`;
    }

    heroCard.classList.remove("unloaded", "paused");
    if (!state.loaded) {
      heroCard.classList.add("unloaded");
      loadBadgeText.textContent = "未加载";
      heroTitle.textContent = "内核模块未加载";
      heroSubLabel.textContent = "点击右上角重载按钮加载内核模块";
    } else if (!state.cfgEnabled) {
      heroCard.classList.add("paused");
      loadBadgeText.textContent = `已暂停 · ${state.activeVariant || "4k"}`;
      heroTitle.textContent = "全局拦截已关闭";
      heroSubLabel.textContent = "内核模块驻留中，可在设置页重新开启";
    } else {
      loadBadgeText.textContent = `运行中 · ${state.activeVariant || "4k"}`;
      heroTitle.textContent = "保护已激活";
      heroSubLabel.textContent = `零只读段写入架构 · ${getDefaultLabel()}`;
    }

    const s = state.kernelStatus;
    if (state.uname) {
      const pgKb = s.page_size ? `${Number(s.page_size) / 1024}KB` : (state.activeVariant || "-");
      const cfiStr = state.loaded ? (s.cfi === "1" ? "kCFI" : "no-CFI") : "-";
      kernelInfo.textContent = `${state.uname} · ${pgKb} · ${cfiStr}`;
    } else {
      kernelInfo.textContent = hasKsu() ? "状态读取完成" : "浏览器预览模式";
    }

    document.getElementById("stMms").textContent = state.loaded ? (s.active_mms || "0") : "-";
    document.getElementById("stRules").textContent = state.loaded ? (s.rule_count || "0") : String(Object.keys(state.appRules).length);
    document.getElementById("stReads").textContent = state.loaded ? (s.ext_reads || "0") : "-";
    document.getElementById("stMprotect").textContent = state.loaded ? (s.mprotect || "0") : "-";

    const cfiText = state.loaded ? (s.cfi === "1" ? "kCFI 开启" : "kCFI 关闭") : "未加载";
    const pgText = state.loaded && s.page_size ? `${Number(s.page_size) / 1024} KB` : "-";
    document.getElementById("stCfiPage").textContent = `${cfiText} / ${pgText}`;
    document.getElementById("sumTargetSo").textContent = state.cfgTargetSo;
    document.getElementById("sumDefault").textContent = getDefaultLabel();
    document.getElementById("stStores").textContent = state.loaded ? `${s.store_emul || 0} / ${s.mem_w_dual || 0}` : "-";
    document.getElementById("stDenies").textContent = state.loaded ? `${s.silent_discards || 0} / ${Number(s.lock_denies || 0) + Number(s.mem_w_denies || 0)}` : "-";
    document.getElementById("stContUnhandled").textContent = state.loaded ? `${s.cont_unfolds || 0} / ${s.unhandled || 0}` : "-";

    let cntA = 0, cntB = 0, cntOff = 0;
    for (const m of Object.values(state.appRules)) {
      if (m === "1") cntA++;
      else if (m === "2") cntB++;
      else if (m === "0") cntOff++;
    }
    const total = cntA + cntB + cntOff;
    document.getElementById("cntPolicyA").textContent = String(cntA);
    document.getElementById("cntPolicyB").textContent = String(cntB);
    document.getElementById("cntPolicyOff").textContent = String(cntOff);
    document.getElementById("barPolicyA").style.width = total ? `${(cntA / total) * 100}%` : "0%";
    document.getElementById("barPolicyB").style.width = total ? `${(cntB / total) * 100}%` : "0%";
    document.getElementById("barPolicyOff").style.width = total ? `${(cntOff / total) * 100}%` : "0%";

    const sumChips = document.getElementById("overviewUserSummary");
    sumChips.innerHTML = "";
    for (const u of state.users) {
      const cnt = countRulesForUser(u.id);
      const btn = document.createElement("button");
      btn.className = "summary-user-chip";
      const labelSpan = document.createElement("span");
      labelSpan.textContent = `${u.name} (${u.id})`;
      const badgeSpan = document.createElement("span");
      badgeSpan.className = "chip-badge";
      badgeSpan.textContent = `${cnt}`;
      btn.appendChild(labelSpan);
      btn.appendChild(badgeSpan);
      btn.addEventListener("click", () => {
        state.selectedUser = u.id;
        renderUserTabs();
        switchPage(1);
      });
      sumChips.appendChild(btn);
    }
  }

  function renderSettings() {
    const tileMaster = document.getElementById("tileMaster");
    tileMaster.classList.toggle("active", state.cfgEnabled === 1);
    document.getElementById("tileMasterState").textContent = state.cfgEnabled === 1 ? "已开启" : "已关闭";

    const tileRoot = document.getElementById("tileRootCross");
    tileRoot.classList.toggle("active", state.cfgAllowRootCross === 1);
    document.getElementById("tileRootCrossState").textContent = state.cfgAllowRootCross === 1 ? "允许" : "禁止";

    const defKey = getDefaultKey();
    document.querySelectorAll("#defaultPolicySeg .strategy-option").forEach((btn) => {
      btn.classList.toggle("selected", btn.dataset.val === defKey);
    });

    const soInput = document.getElementById("targetSoInput");
    if (document.activeElement !== soInput) {
      soInput.value = state.cfgTargetSo;
    }

    const rulesEl = document.getElementById("kernelRulesList");
    rulesEl.innerHTML = "";
    if (!state.loaded) {
      const item = document.createElement("div");
      item.className = "list-item empty-list-item";
      item.textContent = "内核模块未加载";
      rulesEl.appendChild(item);
      return;
    }
    if (state.kernelUidRules.length === 0) {
      const item = document.createElement("div");
      item.className = "list-item empty-list-item";
      item.textContent = "当前无生效 UID 规则";
      rulesEl.appendChild(item);
      return;
    }

    const uidDescMap = {};
    for (const apps of Object.values(state.userAppsCache)) {
      for (const a of apps) {
        if (a.uid) uidDescMap[a.uid] = `${a.label} (${a.pkg})`;
      }
    }

    for (const r of state.kernelUidRules) {
      const uNum = Number(r.uid);
      const userId = String(Math.floor(uNum / 100000));
      const row = document.createElement("div");
      row.className = "list-item";

      const left = document.createElement("div");
      left.className = "rule-left";
      const uidEl = document.createElement("div");
      uidEl.className = "rule-uid mono";
      uidEl.textContent = `UID ${r.uid}`;
      const descEl = document.createElement("div");
      descEl.className = "rule-desc";
      descEl.textContent = uidDescMap[r.uid]
        ? `${getUserName(userId)} · ${uidDescMap[r.uid]}`
        : `${getUserName(userId)} · appId ${uNum % 100000}`;
      left.appendChild(uidEl);
      left.appendChild(descEl);

      const badge = document.createElement("span");
      badge.className = `policy-badge mode-${r.mode}`;
      badge.textContent = modeLabel(r.mode);

      row.appendChild(left);
      row.appendChild(badge);
      rulesEl.appendChild(row);
    }
  }

  function renderUserTabs() {
    const tabsEl = document.getElementById("userTabs");
    tabsEl.innerHTML = "";

    for (const u of state.users) {
      const btn = document.createElement("button");
      btn.className = "user-tab" + (u.id === state.selectedUser ? " active" : "");
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", u.id === state.selectedUser ? "true" : "false");

      const nameSpan = document.createElement("span");
      nameSpan.textContent = `${u.name} (${u.id})`;
      const cntSpan = document.createElement("span");
      cntSpan.className = "user-tab-count";
      cntSpan.textContent = String(countRulesForUser(u.id));

      btn.appendChild(nameSpan);
      btn.appendChild(cntSpan);
      btn.addEventListener("click", () => {
        if (state.selectedUser === u.id) return;
        state.selectedUser = u.id;
        state.expandedKey = null;
        renderUserTabs();
        ensureUserPackagesLoaded(u.id);
      });
      tabsEl.appendChild(btn);
    }
  }

  async function warmPackageLabels() {
    if (typeof window.ksu === "undefined" || typeof window.ksu.listPackages !== "function") {
      return;
    }
    try {
      const userPkgs = JSON.parse(window.ksu.listPackages("user") || "[]");
      const sysPkgs = JSON.parse(window.ksu.listPackages("system") || "[]");
      const allPkgs = Array.from(new Set([...userPkgs, ...sysPkgs]));
      if (typeof window.ksu.getPackagesInfo === "function" && allPkgs.length > 0) {
        const batchSize = 80;
        for (let i = 0; i < allPkgs.length; i += batchSize) {
          const batch = allPkgs.slice(i, i + batchSize);
          try {
            const arr = JSON.parse(window.ksu.getPackagesInfo(JSON.stringify(batch)) || "[]");
            for (const info of arr) {
              if (info && info.packageName && info.appLabel) {
                state.pkgLabels[info.packageName] = info.appLabel;
              }
            }
          } catch (_) {}
        }
      }
    } catch (_) {}
  }

  async function ensureUserPackagesLoaded(userId, forceReload = false) {
    if (!forceReload && Array.isArray(state.userAppsCache[userId])) {
      renderApps();
      return;
    }

    state.loadingUser = userId;
    renderApps();

    const res = await ksuExec(`sh ${CTL} list-user-pkgs ${userId}`);
    const items = [];
    if (res.errno === 0) {
      for (const raw of res.stdout.split(/\r?\n/)) {
        const parts = raw.trim().split(/\s+/);
        if (parts.length >= 3 && /^\d+$/.test(parts[1])) {
          const pkg = parts[0];
          items.push({
            pkg,
            label: state.pkgLabels[pkg] || pkg,
            uid: parts[1],
            isSystem: parts[2] === "1"
          });
        }
      }
    }

    state.userAppsCache[userId] = items;
    if (state.loadingUser === userId) state.loadingUser = null;
    if (state.selectedUser === userId) renderApps();
    renderSettings();
  }

  function makeAppAvatar(pkg, label) {
    const box = document.createElement("div");
    box.className = "app-avatar";
    const initial = (label || pkg || "?").trim().charAt(0).toUpperCase();
    box.textContent = initial;

    if (hasKsu()) {
      const img = new Image();
      img.alt = "";
      img.onload = () => {
        if (img.naturalWidth > 0) {
          box.textContent = "";
          box.appendChild(img);
        }
      };
      img.src = `ksu://icon/${pkg}`;
    }
    return box;
  }

  function renderApps() {
    const listEl = document.getElementById("appList");
    const userId = state.selectedUser;

    if (state.loadingUser === userId) {
      document.getElementById("appCount").textContent = "加载中...";
      listEl.innerHTML = '<div class="empty-state">正在读取该用户下的应用列表...</div>';
      return;
    }

    const apps = state.userAppsCache[userId] || [];
    const q = state.query.toLowerCase();

    const filtered = apps.filter((app) => {
      const k = ruleKey(userId, app.pkg);
      const hasRule = Object.prototype.hasOwnProperty.call(state.appRules, k);
      if (!state.showSystem && app.isSystem && !hasRule) return false;
      if (state.filter === "configured" && !hasRule) return false;
      if (q) {
        return app.label.toLowerCase().includes(q) ||
               app.pkg.toLowerCase().includes(q) ||
               app.uid.includes(q);
      }
      return true;
    });

    filtered.sort((a, b) => {
      const ra = Object.prototype.hasOwnProperty.call(state.appRules, ruleKey(userId, a.pkg)) ? 0 : 1;
      const rb = Object.prototype.hasOwnProperty.call(state.appRules, ruleKey(userId, b.pkg)) ? 0 : 1;
      if (ra !== rb) return ra - rb;
      return a.label.localeCompare(b.label);
    });

    document.getElementById("appCount").textContent = `${filtered.length} 个应用`;
    listEl.innerHTML = "";

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = apps.length === 0 ? "该用户下未读取到应用" : "无匹配应用";
      listEl.appendChild(empty);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const app of filtered) {
      const k = ruleKey(userId, app.pkg);
      const curMode = Object.prototype.hasOwnProperty.call(state.appRules, k)
        ? state.appRules[k]
        : "default";
      const isExpanded = state.expandedKey === k;

      const card = document.createElement("div");
      card.className = "app-card" + (curMode !== "default" ? " has-rule" : "") + (isExpanded ? " expanded" : "");

      const header = document.createElement("button");
      header.className = "app-header";
      header.appendChild(makeAppAvatar(app.pkg, app.label));

      const meta = document.createElement("div");
      meta.className = "app-meta";
      const nameEl = document.createElement("div");
      nameEl.className = "app-name";
      nameEl.textContent = app.label;
      const subEl = document.createElement("div");
      subEl.className = "app-sub mono";
      subEl.textContent = `${app.pkg} · ${app.uid}`;
      meta.appendChild(nameEl);
      meta.appendChild(subEl);
      header.appendChild(meta);

      const right = document.createElement("div");
      right.className = "app-right";
      const badge = document.createElement("span");
      badge.className = "policy-badge" + (curMode !== "default" ? ` mode-${curMode}` : "");
      badge.textContent = modeLabel(curMode);
      right.appendChild(badge);
      right.insertAdjacentHTML(
        "beforeend",
        '<svg class="chevron" viewBox="0 -960 960 960" aria-hidden="true"><path d="M480-344 240-584l56-56 184 184 184-184 56 56-240 240Z"/></svg>'
      );
      header.appendChild(right);

      header.addEventListener("click", () => {
        state.expandedKey = state.expandedKey === k ? null : k;
        document.querySelectorAll(".app-card.expanded").forEach((el) => {
          if (el !== card) el.classList.remove("expanded");
        });
        card.classList.toggle("expanded", state.expandedKey === k);
      });

      const drawer = document.createElement("div");
      drawer.className = "app-drawer";
      const drawerInner = document.createElement("div");
      drawerInner.className = "app-drawer-inner";
      const drawerContent = document.createElement("div");
      drawerContent.className = "app-drawer-content";

      const metaRow = document.createElement("div");
      metaRow.className = "drawer-meta-row";
      const pkgSpan = document.createElement("span");
      pkgSpan.className = "drawer-pkg mono";
      pkgSpan.textContent = app.pkg;
      const uidSpan = document.createElement("span");
      uidSpan.className = "drawer-uid";
      uidSpan.textContent = `UID ${app.uid}`;
      metaRow.appendChild(pkgSpan);
      metaRow.appendChild(uidSpan);
      drawerContent.appendChild(metaRow);

      const stratGrid = document.createElement("div");
      stratGrid.className = "strategy-selector";
      const opts = [
        { val: "default", title: "默认", sub: "跟随全局" },
        { val: "0", title: "关闭", sub: "不拦截" },
        { val: "1", title: "策略 A", sub: "静默丢弃" },
        { val: "2", title: "策略 B", sub: "双写隔离" }
      ];
      for (const opt of opts) {
        const b = document.createElement("button");
        b.className = "strategy-option" + (curMode === opt.val ? " selected" : "");
        const t = document.createElement("span");
        t.className = "opt-title";
        t.textContent = opt.title;
        const s = document.createElement("span");
        s.className = "opt-sub";
        s.textContent = opt.sub;
        b.appendChild(t);
        b.appendChild(s);
        b.addEventListener("click", async () => {
          const uidArg = app.uid || "auto";
          const res = await ksuExec(`sh ${CTL} set-app '${userId}' '${app.pkg}' '${uidArg}' '${opt.val}'`);
          if (res.errno === 0) {
            if (opt.val === "default") delete state.appRules[k];
            else state.appRules[k] = opt.val;
            renderUserTabs();
            renderApps();
            await refreshState(false);
            notify(`${getUserName(userId)} / ${app.label}：${opt.title}（重启应用生效）`);
          } else {
            notify(`设置失败：${res.stderr || res.stdout}`);
          }
        });
        stratGrid.appendChild(b);
      }
      drawerContent.appendChild(stratGrid);

      const actions = document.createElement("div");
      actions.className = "drawer-actions";
      const btnStop = document.createElement("button");
      btnStop.className = "btn-tonal-sm";
      btnStop.innerHTML = '<svg viewBox="0 -960 960 960"><path d="M320-320h320v-320H320v320ZM480-80q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Z"/></svg><span>停止此用户进程</span>';
      btnStop.addEventListener("click", async () => {
        const res = await ksuExec(`sh ${CTL} restart-app '${app.pkg}' '${userId}'`);
        notify(res.errno === 0
          ? `已停止 ${getUserName(userId)} 下的 ${app.label}`
          : `停止失败：${res.stderr}`);
      });
      actions.appendChild(btnStop);
      drawerContent.appendChild(actions);

      drawerInner.appendChild(drawerContent);
      drawer.appendChild(drawerInner);

      card.appendChild(header);
      card.appendChild(drawer);
      frag.appendChild(card);
    }
    listEl.appendChild(frag);
  }

  async function saveGlobalConfig() {
    const so = document.getElementById("targetSoInput").value.trim();
    if (!/^[A-Za-z0-9._,-]+$/.test(so)) {
      notify("动态库列表包含非法字符");
      return;
    }
    state.cfgTargetSo = so;
    const cmd = `sh ${CTL} set-global ${state.cfgEnabled} ${state.cfgDefaultEnabled} ${state.cfgPolicyMode} '${so}' ${state.cfgAllowRootCross}`;
    const res = await ksuExec(cmd);
    if (res.errno === 0) {
      notify("配置已保存并同步，重启目标应用生效");
      await refreshState(false);
    } else {
      notify(`保存失败：${res.stderr || res.stdout}`);
    }
  }

  async function refreshState(reloadPackages = false) {
    const refreshBtn = document.getElementById("btnRefresh");
    if (reloadPackages) refreshBtn.classList.add("spinning");
    const res = await ksuExec(`sh ${CTL} get-state`);
    if (res.errno === 0) {
      parseStateOutput(res.stdout);
    }
    renderOverview();
    renderUserTabs();
    renderSettings();
    if (reloadPackages) {
      state.userAppsCache = {};
      if (state.pageIndex === 1) {
        await ensureUserPackagesLoaded(state.selectedUser, true);
      }
      refreshBtn.classList.remove("spinning");
    } else if (state.pageIndex === 1) {
      renderApps();
    }
  }

  function openDialog(id) {
    const el = document.getElementById(id);
    if (el) el.hidden = false;
  }

  function closeDialog(id) {
    const el = document.getElementById(id);
    if (el) el.hidden = true;
  }

  async function loadLogsIntoDialog() {
    const pre = document.getElementById("logViewerPre");
    pre.textContent = "正在读取日志...";
    const res = await ksuExec(`sh ${CTL} get-logs`);
    if (res.errno === 0) {
      state.lastLogs = res.stdout || "(日志为空)";
      pre.textContent = state.lastLogs;
    } else {
      state.lastLogs = "";
      pre.textContent = `读取失败：${res.stderr || res.stdout}`;
    }
  }

  async function exportLogsToFile() {
    const res = await ksuExec(`sh ${CTL} export-logs`);
    if (res.errno === 0) {
      const savedPath = (res.stdout || "").trim().split(/\r?\n/).pop() || "";
      notify(savedPath ? `日志已导出：${savedPath}` : "日志导出完成");
    } else {
      notify(`导出失败：${res.stderr || res.stdout}`);
    }
  }

  async function copyLogsToClipboard() {
    if (!state.lastLogs) {
      notify("暂无可复制的日志内容");
      return;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(state.lastLogs);
        notify("已复制日志到剪贴板");
        return;
      }
    } catch (_) {}
    const ta = document.createElement("textarea");
    ta.value = state.lastLogs;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      notify("已复制日志到剪贴板");
    } catch (_) {
      notify("复制失败，请使用导出文件功能");
    }
    ta.remove();
  }

  function setupSwipeNavigation() {
    const main = document.getElementById("mainContent");
    const track = document.getElementById("swipeTrack");
    let startX = 0, startY = 0, dx = 0, tracking = false, horizontal = false;

    main.addEventListener("touchstart", (e) => {
      if (e.touches.length !== 1) return;
      if (e.target.closest(".user-tabs, input")) return;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      dx = 0;
      tracking = true;
      horizontal = false;
    }, { passive: true });

    main.addEventListener("touchmove", (e) => {
      if (!tracking || e.touches.length !== 1) return;
      const curX = e.touches[0].clientX - startX;
      const curY = e.touches[0].clientY - startY;
      if (!horizontal) {
        if (Math.abs(curX) > 14 && Math.abs(curX) > Math.abs(curY) * 1.35) {
          horizontal = true;
          track.classList.add("is-dragging");
        } else if (Math.abs(curY) > 14) {
          tracking = false;
          return;
        }
      }
      if (horizontal) {
        dx = curX;
        const atEdge = (state.pageIndex === 0 && dx > 0) ||
                       (state.pageIndex === PAGES.length - 1 && dx < 0);
        const damped = atEdge ? dx * 0.25 : dx;
        track.style.transform = `translate3d(calc(${-state.pageIndex * 33.333333}% + ${damped}px), 0, 0)`;
      }
    }, { passive: true });

    const finishSwipe = () => {
      if (!tracking) return;
      tracking = false;
      if (!horizontal) return;
      const threshold = Math.min(72, main.clientWidth * 0.2);
      if (dx < -threshold && state.pageIndex < PAGES.length - 1) {
        switchPage(state.pageIndex + 1);
      } else if (dx > threshold && state.pageIndex > 0) {
        switchPage(state.pageIndex - 1);
      } else {
        switchPage(state.pageIndex);
      }
    };

    main.addEventListener("touchend", finishSwipe, { passive: true });
    main.addEventListener("touchcancel", finishSwipe, { passive: true });
  }

  function bindEvents() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchPage(Number(btn.dataset.idx)));
    });

    document.getElementById("btnGoScope").addEventListener("click", () => switchPage(1));
    document.getElementById("btnRefresh").addEventListener("click", () => refreshState(true));

    document.getElementById("btnLoad").addEventListener("click", async () => {
      const res = await ksuExec(`sh ${CTL} reload`);
      notify(res.errno === 0 ? "内核模块已加载并同步规则" : `加载失败：${res.stderr || res.stdout}`);
      await refreshState(false);
    });

    document.getElementById("btnUnload").addEventListener("click", async () => {
      const res = await ksuExec(`sh ${CTL} unload`);
      notify(res.errno === 0 ? "内核模块已卸载" : `卸载失败：${res.stderr || res.stdout}`);
      await refreshState(false);
    });

    document.getElementById("btnSyncRules").addEventListener("click", async () => {
      const res = await ksuExec(`sh ${CTL} sync`);
      notify(res.errno === 0 ? "规则已同步至内核" : `同步失败：${res.stderr || res.stdout}`);
      await refreshState(false);
    });

    document.getElementById("tileMaster").addEventListener("click", async () => {
      state.cfgEnabled = state.cfgEnabled === 1 ? 0 : 1;
      renderSettings();
      await saveGlobalConfig();
    });

    document.getElementById("tileRootCross").addEventListener("click", async () => {
      state.cfgAllowRootCross = state.cfgAllowRootCross === 1 ? 0 : 1;
      renderSettings();
      await saveGlobalConfig();
    });

    document.querySelectorAll("#defaultPolicySeg .strategy-option").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const v = btn.dataset.val;
        if (v === "off") {
          state.cfgDefaultEnabled = 0;
        } else if (v === "a") {
          state.cfgDefaultEnabled = 1;
          state.cfgPolicyMode = 0;
        } else {
          state.cfgDefaultEnabled = 1;
          state.cfgPolicyMode = 1;
        }
        renderSettings();
        await saveGlobalConfig();
      });
    });

    document.getElementById("btnSaveSo").addEventListener("click", saveGlobalConfig);

    const searchInput = document.getElementById("searchInput");
    const clearBtn = document.getElementById("btnClearSearch");
    searchInput.addEventListener("input", (e) => {
      state.query = e.target.value.trim();
      clearBtn.hidden = state.query.length === 0;
      renderApps();
    });
    clearBtn.addEventListener("click", () => {
      searchInput.value = "";
      state.query = "";
      clearBtn.hidden = true;
      renderApps();
    });

    document.querySelectorAll(".md-chip[data-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll(".md-chip[data-filter]").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        state.filter = chip.dataset.filter;
        renderApps();
      });
    });

    const sysBtn = document.getElementById("btnToggleSystem");
    sysBtn.addEventListener("click", () => {
      state.showSystem = !state.showSystem;
      sysBtn.classList.toggle("active", state.showSystem);
      sysBtn.setAttribute("aria-pressed", state.showSystem ? "true" : "false");
      renderApps();
    });

    document.getElementById("btnPolicyHelpScope").addEventListener("click", () => openDialog("policyDialog"));
    document.getElementById("btnPolicyHelpSettings").addEventListener("click", () => openDialog("policyDialog"));

    document.getElementById("btnViewLogs").addEventListener("click", async () => {
      openDialog("logDialog");
      await loadLogsIntoDialog();
    });
    document.getElementById("btnRefreshLogs").addEventListener("click", loadLogsIntoDialog);
    document.getElementById("btnCopyLogs").addEventListener("click", copyLogsToClipboard);
    document.getElementById("btnExportLogs").addEventListener("click", exportLogsToFile);
    document.getElementById("btnExportLogsDialog").addEventListener("click", exportLogsToFile);

    document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
      btn.addEventListener("click", () => closeDialog(btn.dataset.closeDialog));
    });
    document.querySelectorAll(".dialog-scrim").forEach((scrim) => {
      scrim.addEventListener("click", (e) => {
        if (e.target === scrim) scrim.hidden = true;
      });
    });

    setupSwipeNavigation();
  }

  async function init() {
    bindEvents();
    await warmPackageLabels();
    await refreshState(false);
    switchPage(0);
  }

  document.addEventListener("DOMContentLoaded", init);
})();

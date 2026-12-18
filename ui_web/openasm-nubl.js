(() => {
  "use strict";

  const integrations = {
    hackerone: ["HackerOne", "H1", "برامج وسياسات الباحثين"],
    bugcrowd: ["Bugcrowd", "BC", "برامج ونطاقات Bugcrowd"],
    yeswehack: ["YesWeHack", "YW", "برامج YesWeHack"],
    intigriti: ["Intigriti", "IN", "برامج ونطاقات Intigriti"],
  };
  const decisionLabels = {
    pending: "بانتظار المراجعة",
    approved: "تمت الموافقة",
    rejected: "مرفوضة",
    edit_requested: "تحتاج تعديلاً",
  };
  const scheduleLabels = {
    active: "مجدول",
    running: "قيد التنفيذ",
    paused: "متوقف مؤقتاً",
    cancelled: "متوقف نهائياً",
  };
  const state = {
    route: "",
    programs: [],
    tools: [],
    schedules: [],
    selectedProgramId: "",
    integrationAssets: {},
    programByIntegration: {},
  };

  const escapeHtml = (value) =>
    String(value ?? "").replace(/[&<>\'"]/g, (character) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      "'": "&#39;",
      '"': "&quot;",
    })[character]);

  const apiBase = () =>
    String(window.__NUBL_LOCAL_API__?.url || "").replace(/\/+$/, "");
  const apiToken = () => window.__NUBL_LOCAL_API__?.token || "";

  async function api(path, options = {}) {
    const base = apiBase();
    const token = apiToken();
    if (!base || !token) {
      throw new Error("جسر Nubl المحلي غير متاح في هذه الصفحة.");
    }
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${token}`);
    if (options.body) headers.set("Content-Type", "application/json");
    const response = await fetch(`${base}${path}`, {
      ...options,
      headers,
      credentials: "omit",
      cache: "no-store",
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(
        body.message || body.error || `تعذر تنفيذ الطلب (${response.status}).`,
      );
    }
    return body;
  }

  function notify(message, isError = false) {
    let node = document.getElementById("nubl-openasm-notice");
    if (!node) {
      node = document.createElement("div");
      node.id = "nubl-openasm-notice";
      node.setAttribute("role", "status");
      node.setAttribute("aria-live", "polite");
      document.body.appendChild(node);
    }
    node.textContent = message;
    node.dataset.error = isError ? "true" : "false";
    clearTimeout(node._timer);
    node._timer = setTimeout(() => node.remove(), 6500);
  }

  function host() {
    return document.querySelector(
      'main[role="main"], main, [role="main"], [data-slot="sidebar-inset"]',
    );
  }

  function styles() {
    if (document.getElementById("nubl-openasm-style")) return;
    const style = document.createElement("style");
    style.id = "nubl-openasm-style";
    style.textContent = `
      #nubl-openasm-integrations,#nubl-openasm-targets,#nubl-openasm-automation{margin:1.25rem 0;color:var(--foreground,inherit);font-family:inherit}
      #nubl-openasm-integrations h2,#nubl-openasm-targets h2,#nubl-openasm-automation h2{margin:0;font-size:1.2rem;line-height:1.4}
      .nubl-section-head{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;margin-bottom:.9rem}
      .nubl-section-head p{margin:.25rem 0 0;color:var(--muted-foreground,#64748b);font-size:.82rem;line-height:1.55}
      .nubl-card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:.85rem}
      .nubl-card{background:var(--card,var(--background,#fff));color:var(--card-foreground,var(--foreground,inherit));border:1px solid var(--border,#d8dee8);border-radius:var(--radius,.75rem);box-shadow:0 1px 3px #0000000a;padding:1rem;min-width:0}
      .nubl-card-head{display:flex;align-items:flex-start;gap:.7rem}
      .nubl-logo{display:grid;place-items:center;flex:0 0 2.45rem;height:2.45rem;border-radius:.65rem;background:var(--muted,#eef2f7);font-weight:700}
      .nubl-card h3{margin:0;font-size:1rem;line-height:1.4}.nubl-card p{margin:.2rem 0 0;color:var(--muted-foreground,#64748b);font-size:.78rem;line-height:1.5}
      .nubl-status{margin-inline-start:auto;white-space:nowrap;font-size:.75rem;color:var(--muted-foreground,#64748b)}
      .nubl-status[data-state="connected"]{color:#15803d}.nubl-status[data-state="error"]{color:#b91c1c}
      .nubl-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.45rem;margin:.9rem 0}
      .nubl-metric{border:1px solid var(--border,#d8dee8);border-radius:.5rem;padding:.45rem;text-align:center;font-size:.7rem;color:var(--muted-foreground,#64748b)}
      .nubl-metric strong{display:block;color:var(--foreground,inherit);font-size:1rem}
      .nubl-actions{display:flex;flex-wrap:wrap;gap:.4rem;margin-top:.7rem}
      .nubl-card button,#nubl-openasm-targets button,#nubl-openasm-automation button{border:1px solid var(--border,#d8dee8);background:var(--background,#fff);color:var(--foreground,inherit);border-radius:.45rem;padding:.42rem .62rem;cursor:pointer;font:inherit;font-size:.76rem}
      .nubl-card button[data-primary="true"],#nubl-openasm-targets button[data-primary="true"],#nubl-openasm-automation button[data-primary="true"]{background:var(--primary,#2563eb);color:var(--primary-foreground,#fff);border-color:var(--primary,#2563eb)}
      .nubl-card button:disabled,#nubl-openasm-automation button:disabled{opacity:.5;cursor:not-allowed}
      .nubl-details{margin-top:.75rem;border-top:1px solid var(--border,#d8dee8);padding-top:.7rem;font-size:.78rem;line-height:1.6}
      .nubl-details ul{margin:.35rem 0;padding-inline-start:1.2rem}.nubl-details li{margin:.25rem 0;overflow-wrap:anywhere}
      .nubl-muted{color:var(--muted-foreground,#64748b);font-size:.76rem}.nubl-status-line{margin:.6rem 0;color:var(--muted-foreground,#64748b);font-size:.76rem}
      .nubl-form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:.7rem;align-items:end}
      .nubl-form-grid label{display:grid;gap:.3rem;font-size:.78rem;font-weight:600}
      #nubl-openasm-automation input,#nubl-openasm-automation select{box-sizing:border-box;width:100%;min-height:2.35rem;border:1px solid var(--border,#d8dee8);border-radius:.45rem;padding:.42rem .55rem;background:var(--background,#fff);color:var(--foreground,inherit);font:inherit;font-size:.8rem}
      .nubl-plan-card{margin:.7rem 0}.nubl-plan-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.75rem}.nubl-badge{border:1px solid var(--border,#d8dee8);border-radius:999px;padding:.16rem .55rem;font-size:.7rem;white-space:nowrap}
      .nubl-plan-details{margin-top:.65rem}.nubl-plan-details summary{cursor:pointer;color:var(--primary,#2563eb);font-weight:600}.nubl-plan-details ul{padding-inline-start:1.25rem}
      .nubl-schedule-row{display:flex;justify-content:space-between;align-items:center;gap:.8rem;padding:.7rem 0;border-bottom:1px solid var(--border,#d8dee8)}
      .nubl-target-row{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:.55rem;align-items:center;padding:.55rem 0;border-bottom:1px solid var(--border,#d8dee8)}
      .nubl-target-meta{color:var(--muted-foreground,#64748b);font-size:.72rem;overflow-wrap:anywhere}
      #nubl-openasm-notice{position:fixed;inset:auto 1rem 1rem auto;z-index:2147483647;max-width:28rem;padding:.7rem .9rem;border:1px solid var(--border,#d8dee8);border-radius:.6rem;background:var(--card,#fff);color:var(--foreground,inherit);box-shadow:0 8px 30px #0002;font-size:.84rem}
      #nubl-openasm-notice[data-error="true"]{border-color:#ef4444}
      @media(max-width:620px){.nubl-section-head{display:block}.nubl-section-head>button{margin-top:.55rem}.nubl-schedule-row{align-items:flex-start;flex-direction:column}}
    `;
    document.head?.appendChild(style);
  }

  function sectionHeader(title, description, buttonLabel = "تحديث") {
    return `<div class="nubl-section-head"><div><h2>${escapeHtml(title)}</h2><p>${escapeHtml(description)}</p></div><button type="button" data-refresh>${escapeHtml(buttonLabel)}</button></div>`;
  }

  function routeKind(path = window.location.pathname) {
    const last = String(path).split("/").filter(Boolean).at(-1) || "";
    if (last === "integrations") return "integrations";
    if (last === "targets") return "targets";
    return "";
  }

  function clearInjectedSections() {
    for (const id of [
      "nubl-openasm-integrations",
      "nubl-openasm-targets",
      "nubl-openasm-automation",
    ]) {
      document.getElementById(id)?.remove();
    }
  }

  function renderIntegrations() {
    if (document.getElementById("nubl-openasm-integrations")) return;
    const root = host();
    if (!root) return;
    styles();
    const section = document.createElement("section");
    section.id = "nubl-openasm-integrations";
    section.setAttribute("aria-label", "تكاملات نبل داخل OpenASM");
    section.innerHTML = `${sectionHeader(
      "برامج المكافآت",
      "بطاقات HackerOne وBugcrowd وYesWeHack وIntigriti ضمن واجهة OpenASM الأصلية.",
    )}<div class="nubl-card-grid" data-cards><article class="nubl-card">جارٍ تحميل التكاملات…</article></div>`;
    root.appendChild(section);
    section.querySelector("[data-refresh]").addEventListener("click", loadIntegrations);
    void loadIntegrations();
  }

  async function loadIntegrations() {
    const section = document.getElementById("nubl-openasm-integrations");
    if (!section) return;
    const grid = section.querySelector("[data-cards]");
    try {
      const [status, opportunities, scopes, targets] = await Promise.all([
        api("/api/integrations/status"),
        api("/api/opportunities").catch(() => ({ results: [] })),
        api("/api/integrations/program-scope").catch(() => ({ assets: [] })),
        api("/api/targets").catch(() => ({ candidates: [] })),
      ]);
      const results = opportunities.results || [];
      const assets = scopes.assets || [];
      const candidates = targets.candidates || [];
      state.integrationAssets = {};
      state.programByIntegration = {};
      for (const asset of assets) {
        const id = asset.integration_id;
        if (!id) continue;
        (state.integrationAssets[id] ||= []).push(asset);
        if (asset.local_program_id) {
          state.programByIntegration[id] ||= String(asset.local_program_id);
        }
      }
      const cards = (status.integrations || []).map((item) => {
        const id = item.integration_id;
        const opportunityCount = results.filter((entry) => {
          const candidate = entry.candidate || entry;
          return candidate.integration_id === id;
        }).length;
        const scopedCount = candidates.filter(
          (candidate) => candidate.integration_id === id,
        ).length;
        return makeIntegrationCard(item, opportunityCount, scopedCount);
      });
      if (!cards.length) {
        grid.innerHTML = '<article class="nubl-card">لم تُسجّل موصلات برامج المكافآت في هذه النسخة.</article>';
        return;
      }
      grid.replaceChildren(...cards);
    } catch (error) {
      grid.innerHTML = `<article class="nubl-card" style="border-color:#ef4444">تعذر تحميل بطاقات التكاملات: ${escapeHtml(error.message)}</article>`;
    }
  }

  function makeIntegrationCard(item, programCount, targetCount) {
    const id = item.integration_id;
    const meta = integrations[id] || [id, "?", "مصدر برامج مكافآت"];
    const connected = item.status === "connected";
    const stateName = connected ? "connected" : item.status === "error" ? "error" : "disconnected";
    const planProgram = state.programByIntegration[id] || "";
    const card = document.createElement("article");
    card.className = "nubl-card";
    card.dataset.integrationId = id;
    card.innerHTML = `
      <div class="nubl-card-head"><span class="nubl-logo" aria-hidden="true">${meta[1]}</span><div><h3>${escapeHtml(meta[0])}</h3><p>${escapeHtml(meta[2])}</p></div><span class="nubl-status" data-state="${stateName}">${connected ? "مرتبط" : stateName === "error" ? "تعذر الاتصال" : "غير مرتبط"}</span></div>
      <div class="nubl-metrics"><div class="nubl-metric"><strong>${programCount}</strong>برامج مكتشفة</div><div class="nubl-metric"><strong>${targetCount}</strong>أصول بالنطاق</div><div class="nubl-metric"><strong>${escapeHtml(item.last_synced_at || item.last_sync_at || "—")}</strong>آخر مزامنة</div></div>
      <div class="nubl-actions"><button type="button" data-connect data-primary="${!connected}">${connected ? "اختبار الاتصال" : "ربط الحساب"}</button><button type="button" data-discover ${connected ? "" : "disabled"}>استكشاف / تحديث</button><button type="button" data-scope ${connected ? "" : "disabled"}>عرض النطاقات</button><button type="button" data-policy>مصدر السياسة</button><button type="button" data-targets>اختيار الأهداف</button><button type="button" data-plan data-primary="true" ${planProgram ? "" : "disabled"}>تجهيز خطة محلية</button></div>
      <div class="nubl-details" data-details hidden></div>`;

    card.querySelector("[data-connect]").addEventListener("click", async () => {
      try {
        if (connected) {
          await api("/api/integrations/test", {
            method: "POST",
            body: JSON.stringify({ integration_id: id }),
          });
          notify(`تم اختبار اتصال ${meta[0]} بنجاح.`);
        } else {
          const apiToken = window.prompt(`أدخل رمز API الخاص بـ ${meta[0]}.`);
          if (!apiToken) return;
          const extra = id === "hackerone"
            ? { username: window.prompt("اسم مستخدم HackerOne") || "" }
            : id === "bugcrowd"
              ? { region: window.prompt("منطقة Bugcrowd: us أو eu", "us") || "us" }
              : {};
          await api("/api/integrations/connect", {
            method: "POST",
            body: JSON.stringify({ integration_id: id, api_token: apiToken, ...extra }),
          });
          notify(`تم ربط ${meta[0]}.`);
        }
        await loadIntegrations();
      } catch (error) {
        notify(error.message, true);
      }
    });

    card.querySelector("[data-discover]").addEventListener("click", async () => {
      try {
        const result = await api("/api/opportunities/discover", {
          method: "POST",
          body: JSON.stringify({ integration_id: id, query: "", mode: "smart" }),
        });
        notify(`اكتمل الاستكشاف: ${result.matched_count || (result.results || []).length} نتيجة.`);
        await loadIntegrations();
      } catch (error) {
        notify(error.message, true);
      }
    });
    card.querySelector("[data-scope]").addEventListener("click", () => showIntegrationScope(card, id));
    card.querySelector("[data-policy]").addEventListener("click", () => showIntegrationPolicies(card, id));
    card.querySelector("[data-targets]").addEventListener("click", () => {
      window.location.href = "/targets";
    });
    card.querySelector("[data-plan]").addEventListener("click", () => {
      const automation = document.getElementById("nubl-openasm-automation");
      if (!automation || !planProgram) return;
      automation.scrollIntoView({ behavior: "smooth", block: "start" });
      const select = automation.querySelector("[data-program]");
      if (select) {
        select.value = planProgram;
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
    return card;
  }

  async function showIntegrationScope(card, integrationId) {
    const details = card.querySelector("[data-details]");
    details.hidden = false;
    details.textContent = "جارٍ تحميل الأصول المسجلة محلياً…";
    try {
      const data = await api("/api/targets");
      const items = (data.candidates || []).filter(
        (item) => item.integration_id === integrationId,
      );
      if (!items.length) {
        details.textContent = "لم تُزامن أصول لهذا المصدر بعد. استخدم الاستكشاف ثم راجع البرامج والنطاق.";
        return;
      }
      details.innerHTML = `<strong>الأصول المرشحة من النطاق</strong><div>${items.map((item, index) => `
        <label class="nubl-target-row"><input type="checkbox" data-asset-index="${index}" ${item.authorization_status === "authorized" ? "" : "disabled"}><span><strong>${escapeHtml(item.asset_identifier)}</strong><br><span class="nubl-target-meta">${escapeHtml(item.program_name)} · ${escapeHtml(item.policy_version || item.policy_url || "سياسة غير محددة")}</span></span><span class="nubl-target-meta">${item.authorization_status === "authorized" ? "تفويض متاح" : "تحقق مطلوب"}</span></label>`).join("")}</div><button type="button" data-save-targets data-primary="true">إضافة المحدد إلى الأهداف</button>`;
      details.querySelector("[data-save-targets]").addEventListener("click", async () => {
        const selected = [...details.querySelectorAll("input[data-asset-index]:checked")]
          .map((input) => items[Number(input.dataset.assetIndex)])
          .filter(Boolean);
        if (!selected.length) return notify("حدد هدفاً مفوضاً واحداً على الأقل.", true);
        try {
          const result = await api("/api/targets/select", {
            method: "POST",
            body: JSON.stringify({ targets: selected }),
          });
          notify(`تم حفظ ${result.count} هدف داخل قاعدة Nubl المحلية.`);
          await showIntegrationScope(card, integrationId);
        } catch (error) {
          notify(error.message, true);
        }
      });
    } catch (error) {
      details.textContent = `تعذر تحميل الأصول: ${error.message}`;
    }
  }

  function showIntegrationPolicies(card, integrationId) {
    const details = card.querySelector("[data-details]");
    const items = state.integrationAssets[integrationId] || [];
    details.hidden = false;
    if (!items.length) {
      details.textContent = "لا يوجد مصدر سياسة متزامن بعد. اربط الحساب واستكشف البرنامج أولاً.";
      return;
    }
    const unique = new Map();
    for (const item of items) {
      const key = `${item.external_program_id || item.program_name}:${item.policy_url || ""}`;
      if (!unique.has(key)) unique.set(key, item);
    }
    details.innerHTML = `<strong>مصدر السياسة وإصدارها</strong><ul>${[...unique.values()].map((item) => `
      <li><strong>${escapeHtml(item.program_name || "برنامج")}</strong> · إصدار ${escapeHtml(item.policy_version || "غير محدد")}<br><span class="nubl-target-meta">${escapeHtml(item.policy_url || item.program_url || "لا يوجد رابط سياسة مسجل")}</span></li>`).join("")}</ul><span class="nubl-muted">هذه البيانات من آخر مزامنة محفوظة؛ قراءة النص الكامل للسياسة وتحليله ليست جزءاً من هذا العرض.</span>`;
  }

  function renderTargets() {
    if (document.getElementById("nubl-openasm-targets")) return;
    const root = host();
    if (!root) return;
    styles();
    const section = document.createElement("section");
    section.id = "nubl-openasm-targets";
    section.setAttribute("aria-label", "أهداف Nubl المتزامنة داخل OpenASM");
    section.innerHTML = `${sectionHeader(
      "الأهداف المتزامنة",
      "أصول مسجلة من البرامج المرتبطة. لا يُحفظ هدف إلا إذا كان داخل النطاق وموسوماً بتفويض متاح.",
    )}<div data-target-list><article class="nubl-card">جارٍ تحميل الأهداف…</article></div>`;
    root.appendChild(section);
    section.querySelector("[data-refresh]").addEventListener("click", loadTargets);
    void loadTargets();
  }

  async function loadTargets() {
    const section = document.getElementById("nubl-openasm-targets");
    if (!section) return;
    const list = section.querySelector("[data-target-list]");
    try {
      const data = await api("/api/targets");
      const items = data.candidates || [];
      if (!items.length) {
        list.innerHTML = '<article class="nubl-card">لا توجد أصول متزامنة بعد. اربط برنامجاً ثم راجع نطاقه.</article>';
        return;
      }
      list.innerHTML = `<article class="nubl-card"><div class="nubl-actions" style="justify-content:space-between"><span>${items.length} أصل متاح للمراجعة</span><button type="button" data-save data-primary="true">حفظ الأهداف المحددة</button></div>${items.map((item, index) => `
        <label class="nubl-target-row"><input type="checkbox" data-target-index="${index}" ${item.authorization_status === "authorized" ? "" : "disabled"}><span><strong>${escapeHtml(item.asset_identifier)}</strong><br><span class="nubl-target-meta">${escapeHtml(item.program_name)} · السياسة ${escapeHtml(item.policy_version || item.policy_url || "غير محددة")}</span></span><span class="nubl-target-meta">${item.authorization_status === "authorized" ? "داخل النطاق ومفوض" : "التفويض يحتاج مراجعة"}</span></label>`).join("")}</article>`;
      list.querySelector("[data-save]").addEventListener("click", async () => {
        const selected = [...list.querySelectorAll("input[data-target-index]:checked")]
          .map((input) => items[Number(input.dataset.targetIndex)])
          .filter(Boolean);
        if (!selected.length) return notify("حدد هدفاً مفوضاً واحداً على الأقل.", true);
        try {
          const result = await api("/api/targets/select", {
            method: "POST",
            body: JSON.stringify({ targets: selected }),
          });
          notify(`تم حفظ ${result.count} هدف داخل قاعدة Nubl المحلية.`);
          await loadTargets();
        } catch (error) {
          notify(error.message, true);
        }
      });
    } catch (error) {
      list.innerHTML = `<article class="nubl-card" style="border-color:#ef4444">تعذر تحميل الأهداف: ${escapeHtml(error.message)}</article>`;
    }
  }

  function renderAutomation() {
    if (document.getElementById("nubl-openasm-automation")) return;
    const root = host();
    if (!root) return;
    styles();
    const section = document.createElement("section");
    section.id = "nubl-openasm-automation";
    section.setAttribute("aria-label", "خطط المهام والجدولة المحلية من Nubl");
    section.innerHTML = `
      ${sectionHeader(
        "خطط Nubl والموافقات والجدولة",
        "أنشئ خطة مراجعة، افحص تفاصيلها، ثم وافق أو ارفض. الجدولة والإيقاف متاحان للخطة المعتمدة.",
        "تحديث الخطط",
      )}
      <article class="nubl-card">
        <div class="nubl-form-grid">
          <label>البرنامج المحلي<select data-program aria-label="اختيار البرنامج"></select></label>
          <label>نوع الخطة<select data-tool aria-label="اختيار أداة المراجعة"></select></label>
          <label>وصف الخطة<input data-description type="text" maxlength="300" placeholder="مثال: مراجعة محلية للسياسة والنتائج"></label>
          <label>تكرار الجدولة<select data-interval><option value="300">كل 5 دقائق</option><option value="3600" selected>كل ساعة</option><option value="86400">كل يوم</option></select></label>
          <label>إعادات المحاولة<input data-retries type="number" min="0" max="10" value="0"></label>
          <button type="button" data-create data-primary="true">إنشاء خطة للمراجعة</button>
        </div>
        <p class="nubl-status-line" data-safety>الخطة لا تبدأ التنفيذ عند إنشائها أو اعتمادها. أدوات هذا المسار تراجع قاعدة Nubl المحلية فقط؛ لا ترسل طلبات إلى الأهداف.</p>
      </article>
      <div data-plan-list><article class="nubl-card nubl-muted">جارٍ تحميل الخطط…</article></div>
      <article class="nubl-card" style="margin-top:.8rem"><div class="nubl-section-head"><div><h3 style="margin:0;font-size:1rem">الجداول النشطة وسجلها</h3><p>يمكن الإيقاف المؤقت أو الاستئناف أو الإيقاف النهائي لكل جدول.</p></div></div><div data-schedule-list>جارٍ تحميل الجداول…</div></article>`;
    root.appendChild(section);
    section.querySelector("[data-refresh]").addEventListener("click", () => loadAutomation(true));
    section.querySelector("[data-program]").addEventListener("change", (event) => {
      state.selectedProgramId = event.target.value;
      void loadAutomationData();
    });
    section.querySelector("[data-create]").addEventListener("click", createPlan);
    void loadAutomation(true);
  }

  async function loadAutomation(refreshOptions = false) {
    const section = document.getElementById("nubl-openasm-automation");
    if (!section) return;
    const programSelect = section.querySelector("[data-program]");
    const toolSelect = section.querySelector("[data-tool]");
    try {
      if (refreshOptions || !state.programs.length) {
        const [programs, tools, policy, scheduler] = await Promise.all([
          api("/api/programs"),
          api("/api/task-tools"),
          api("/api/policy").catch(() => null),
          api("/api/scheduler/status").catch(() => null),
        ]);
        state.programs = Array.isArray(programs) ? programs : [];
        state.tools = Array.isArray(tools) ? tools : [];
        const maxRetries = policy?.policy?.limits?.max_retries;
        const retries = section.querySelector("[data-retries]");
        if (Number.isInteger(maxRetries) && retries) {
          retries.max = String(maxRetries);
          if (Number(retries.value) > maxRetries) retries.value = String(maxRetries);
        }
        const safety = section.querySelector("[data-safety]");
        if (scheduler?.emergency_stopped && safety) {
          safety.textContent = "الإيقاف الطارئ مفعّل؛ لن تبدأ المهام أو الجداول حتى إعادة تفعيله من إعدادات Nubl.";
        }
      }
      const preferred = state.selectedProgramId || programSelect.value;
      programSelect.replaceChildren();
      if (!state.programs.length) {
        programSelect.append(new Option("لا توجد برامج محلية — استورد برنامجاً أولاً", ""));
      } else {
        for (const program of state.programs) {
          programSelect.append(new Option(
            `${program.name}${program.platform ? ` · ${program.platform}` : ""}`,
            String(program.id),
          ));
        }
        const validPreferred = state.programs.some((program) => String(program.id) === String(preferred));
        programSelect.value = validPreferred ? String(preferred) : String(state.programs[0].id);
      }
      state.selectedProgramId = programSelect.value;
      toolSelect.replaceChildren();
      for (const tool of state.tools) {
        toolSelect.append(new Option(tool.label || tool.tool, tool.tool));
      }
      section.querySelector("[data-create]").disabled = !state.selectedProgramId || !state.tools.length;
      await loadAutomationData();
    } catch (error) {
      section.querySelector("[data-plan-list]").innerHTML = `<article class="nubl-card" style="border-color:#ef4444">تعذر تحميل بيانات الخطط: ${escapeHtml(error.message)}</article>`;
      section.querySelector("[data-schedule-list]").textContent = "تعذر تحميل الجداول.";
    }
  }

  async function loadAutomationData() {
    const section = document.getElementById("nubl-openasm-automation");
    if (!section) return;
    const planList = section.querySelector("[data-plan-list]");
    const scheduleList = section.querySelector("[data-schedule-list]");
    const programId = state.selectedProgramId;
    if (!programId) {
      planList.innerHTML = '<article class="nubl-card">أضف أو استورد برنامجاً محلياً لبدء إنشاء خطة ومراجعتها.</article>';
      scheduleList.textContent = "لا توجد جداول لبرنامج محدد.";
      return;
    }
    try {
      const query = `?program_id=${encodeURIComponent(programId)}`;
      const [plans, schedules] = await Promise.all([
        api(`/api/task-plans${query}`),
        api(`/api/schedules${query}`),
      ]);
      state.schedules = Array.isArray(schedules) ? schedules : [];
      renderPlans(Array.isArray(plans) ? plans : []);
      renderSchedules(state.schedules);
    } catch (error) {
      planList.innerHTML = `<article class="nubl-card" style="border-color:#ef4444">تعذر تحميل الخطط: ${escapeHtml(error.message)}</article>`;
      scheduleList.textContent = "تعذر تحميل الجداول.";
    }
  }

  async function createPlan() {
    const section = document.getElementById("nubl-openasm-automation");
    if (!section || !state.selectedProgramId) return notify("اختر برنامجاً محلياً أولاً.", true);
    const tool = section.querySelector("[data-tool]").value;
    const description = section.querySelector("[data-description]").value.trim();
    try {
      await api("/api/task-plans", {
        method: "POST",
        body: JSON.stringify({
          program_id: Number(state.selectedProgramId),
          tool,
          description,
        }),
      });
      notify("أُنشئت الخطة كمسودة بانتظار مراجعتك؛ لم يبدأ أي تنفيذ.");
      await loadAutomationData();
    } catch (error) {
      notify(error.message, true);
    }
  }

  function renderPlans(plans) {
    const section = document.getElementById("nubl-openasm-automation");
    const target = section?.querySelector("[data-plan-list]");
    if (!target) return;
    target.replaceChildren();
    if (!plans.length) {
      target.innerHTML = '<article class="nubl-card">لا توجد خطط لهذا البرنامج بعد. استخدم «إنشاء خطة للمراجعة» لبدء مسودة محلية.</article>';
      return;
    }
    for (const plan of plans) {
      const decision = plan.decision || "pending";
      const card = document.createElement("article");
      card.className = "nubl-card nubl-plan-card";
      const head = document.createElement("div");
      head.className = "nubl-plan-head";
      const title = document.createElement("div");
      const heading = document.createElement("h3");
      heading.textContent = `خطة المراجعة · الإصدار ${plan.version || 1}`;
      const description = document.createElement("p");
      description.textContent = plan.description || "مراجعة محلية";
      title.append(heading, description);
      const badge = document.createElement("span");
      badge.className = "nubl-badge";
      badge.textContent = decisionLabels[decision] || decision;
      head.append(title, badge);
      card.append(head);

      const details = document.createElement("details");
      details.className = "nubl-plan-details";
      const summary = document.createElement("summary");
      summary.textContent = "مراجعة تفاصيل الخطة والآثار";
      const body = document.createElement("div");
      const approval = plan.approval_card || {};
      const meta = document.createElement("p");
      meta.className = "nubl-muted";
      meta.textContent = `أقصى خطورة: ${approval.max_risk || "منخفضة"} · الطلبات المتوقعة: ${approval.expected_requests_total ?? 0} · إرسال بيانات خارج الجهاز: ${approval.sends_data_externally ? "نعم" : "لا"} · تغيير حالة: ${approval.has_state_changing ? "نعم" : "لا"}`;
      body.append(meta);
      const steps = document.createElement("ul");
      for (const step of plan.steps || []) {
        const li = document.createElement("li");
        li.textContent = `${step.title || step.tool} · ${step.tool} · ${step.state_label || step.state || "جاهزة للمراجعة"}`;
        steps.append(li);
      }
      body.append(steps);
      details.append(summary, body);
      card.append(details);

      const actions = document.createElement("div");
      actions.className = "nubl-actions";
      if (decision === "pending") {
        const approve = document.createElement("button");
        approve.type = "button";
        approve.textContent = "موافقة على الخطة";
        approve.dataset.primary = "true";
        approve.addEventListener("click", () => decidePlan(plan.plan_id, "approved"));
        const reject = document.createElement("button");
        reject.type = "button";
        reject.textContent = "رفض الخطة";
        reject.addEventListener("click", () => decidePlan(plan.plan_id, "rejected"));
        actions.append(approve, reject);
      } else if (decision === "approved") {
        const hasSchedule = state.schedules.some(
          (schedule) => schedule.plan_id === plan.plan_id && schedule.status !== "cancelled",
        );
        const note = document.createElement("span");
        note.className = "nubl-muted";
        note.textContent = hasSchedule ? "للخطة جدول محفوظ أدناه." : "الخطة معتمدة؛ الموافقة وحدها لا تبدأ التنفيذ.";
        actions.append(note);
        if (!hasSchedule) {
          const schedule = document.createElement("button");
          schedule.type = "button";
          schedule.textContent = "جدولة الخطة";
          schedule.dataset.primary = "true";
          schedule.addEventListener("click", () => schedulePlan(plan.plan_id));
          actions.append(schedule);
        }
      }
      if (actions.childElementCount) card.append(actions);
      target.append(card);
    }
  }

  async function decidePlan(planId, decision) {
    try {
      await api("/api/task-plans/decision", {
        method: "POST",
        body: JSON.stringify({ plan_id: planId, decision, reason: "" }),
      });
      notify(decision === "approved" ? "تم اعتماد الخطة؛ لم يبدأ تنفيذها." : "تم رفض الخطة؛ لن تُنفذ.");
      await loadAutomationData();
    } catch (error) {
      notify(error.message, true);
    }
  }

  async function schedulePlan(planId) {
    const section = document.getElementById("nubl-openasm-automation");
    if (!section) return;
    const interval = Number(section.querySelector("[data-interval]").value);
    const retries = Number(section.querySelector("[data-retries]").value || 0);
    try {
      await api("/api/task-plans/schedule", {
        method: "POST",
        body: JSON.stringify({ plan_id: planId, interval_seconds: interval, max_retries: retries }),
      });
      notify("تم حفظ الجدول. المهام المجدولة في هذا المسار محلية ولا تفحص أهدافاً خارجية.");
      await loadAutomationData();
    } catch (error) {
      notify(error.message, true);
    }
  }

  function renderSchedules(schedules) {
    const section = document.getElementById("nubl-openasm-automation");
    const target = section?.querySelector("[data-schedule-list]");
    if (!target) return;
    target.replaceChildren();
    if (!schedules.length) {
      target.textContent = "لا توجد جداول لهذا البرنامج. تظهر هنا خيارات الإيقاف والاستئناف بعد جدولة خطة معتمدة.";
      return;
    }
    for (const schedule of schedules) {
      const row = document.createElement("div");
      row.className = "nubl-schedule-row";
      const info = document.createElement("div");
      const name = document.createElement("strong");
      name.textContent = `الجدول #${schedule.id} · ${schedule.interval_seconds || 0} ثانية`;
      const meta = document.createElement("div");
      meta.className = "nubl-muted";
      meta.textContent = `${scheduleLabels[schedule.status] || schedule.status} · التشغيل التالي: ${schedule.next_run_at || "غير محدد"}${schedule.last_error ? ` · آخر خطأ: ${schedule.last_error}` : ""}`;
      info.append(name, meta);
      const actions = document.createElement("div");
      actions.className = "nubl-actions";
      if (schedule.status === "active" || schedule.status === "running") {
        actions.append(scheduleActionButton(schedule.id, "pause", "إيقاف مؤقت"));
        actions.append(scheduleActionButton(schedule.id, "cancel", "إيقاف نهائي"));
      } else if (schedule.status === "paused") {
        actions.append(scheduleActionButton(schedule.id, "resume", "استئناف"));
        actions.append(scheduleActionButton(schedule.id, "cancel", "إيقاف نهائي"));
      }
      row.append(info, actions);
      target.append(row);
    }
  }

  function scheduleActionButton(scheduleId, action, label) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;
    button.addEventListener("click", async () => {
      try {
        await api(`/api/schedules/${encodeURIComponent(scheduleId)}/${action}`, {
          method: "POST",
          body: JSON.stringify({}),
        });
        notify(action === "cancel" ? "أُوقف الجدول نهائياً." : action === "pause" ? "أُوقف الجدول مؤقتاً." : "استؤنف الجدول.");
        await loadAutomationData();
      } catch (error) {
        notify(error.message, true);
      }
    });
    return button;
  }

  function mount() {
    const path = window.location.pathname;
    const kind = routeKind(path);
    if (state.route !== path) {
      clearInjectedSections();
      state.route = path;
    }
    if (!kind || !host()) return;
    if (kind === "integrations") renderIntegrations();
    if (kind === "targets") renderTargets();
    renderAutomation();
  }

  const observer = new MutationObserver(() => {
    if (window.location.pathname !== state.route) {
      mount();
      return;
    }
    const kind = routeKind();
    if (
      (kind === "integrations" && !document.getElementById("nubl-openasm-integrations")) ||
      (kind === "targets" && !document.getElementById("nubl-openasm-targets")) ||
      (kind && !document.getElementById("nubl-openasm-automation"))
    ) {
      mount();
    }
  });
  if (document.documentElement) observer.observe(document.documentElement, { childList: true, subtree: true });
  window.addEventListener("popstate", mount);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  } else {
    mount();
  }
})();

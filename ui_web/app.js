(() => {
  "use strict";

  const token = document.querySelector('meta[name="nubl-api-token"]')?.content || "";
  const el = (id) => document.getElementById(id);
  const state = {
    programId: null,
    conversationId: null,
    pendingApproval: null,
    currentView: "overview",
  };
  const viewTitles = {
    overview: "نظرة عامة",
    programs: "برامج المكافآت",
    scope: "النطاق والأصول",
    findings: "إدارة النتائج",
    analysis: "التحليل والتقارير",
    chat: "محادثة نُبل",
    integrations: "الأنظمة المرتبطة",
    tasks: "مركز المهام",
    approvals: "مركز الموافقات",
    policy: "إعدادات الموافقات",
  };
  const statusLabels = {
    in_scope: "داخل النطاق المسجل",
    out_of_scope: "مستبعد",
    review: "قيد المراجعة",
  };
  const integrations = [
    {
      key: "nubl.integration.rengine",
      input: "rengineUrl",
      save: "saveRengine",
      link: "openRengine",
      status: "rengineState",
      label: "reNgine",
    },
    {
      key: "nubl.integration.defectdojo",
      input: "defectDojoUrl",
      save: "saveDefectDojo",
      link: "openDefectDojo",
      status: "defectDojoState",
      label: "DefectDojo",
    },
  ];

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${token}`);
    if (options.body) headers.set("Content-Type", "application/json");
    const response = await fetch(path, {
      ...options,
      headers,
      credentials: "omit",
      cache: "no-store",
    });
    const contentType = response.headers.get("content-type") || "";
    const result = contentType.includes("application/json")
      ? await response.json()
      : await response.text();
    if (!response.ok) {
      throw new Error(typeof result === "object" ? result.error || "تعذر تنفيذ الطلب." : result);
    }
    return result;
  }

  function setNotice(message, isError = false) {
    const node = el("notice");
    if (!node) return;
    node.textContent = message;
    node.style.color = isError ? "#f0a1a9" : "";
  }

  function validateHttpUrl(raw) {
    const value = String(raw || "").trim();
    if (!value) return "";
    let parsed;
    try {
      parsed = new URL(value);
    } catch {
      throw new Error("أدخل رابط HTTP أو HTTPS صالحاً.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("يُسمح بروابط http:// أو https:// فقط.");
    }
    if (parsed.username || parsed.password) {
      throw new Error("لا تُدخل بيانات اعتماد داخل الرابط.");
    }
    return parsed.href;
  }

  async function switchView(name) {
    if (!Object.hasOwn(viewTitles, name)) return;
    state.currentView = name;
    for (const section of document.querySelectorAll(".view")) {
      section.hidden = section.id !== `view-${name}`;
      section.classList.toggle("active", !section.hidden);
    }
    for (const button of document.querySelectorAll(".nav-item[data-view]")) {
      button.classList.toggle("active", button.dataset.view === name);
      if (button.dataset.view === name) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    }
    if (el("pageTitle")) el("pageTitle").textContent = viewTitles[name];

    if (["overview", "scope", "findings", "chat", "tasks", "approvals"].includes(name)) {
      await loadProgramData();
    }
    if (name === "programs") await loadRewardHub();
    if (name === "chat") {
      await loadChatMessages();
      await loadTaskPlans();
    }
    if (name === "policy") {
      await loadPolicy();
    }
  }

  function renderScope(items) {
    const target = el("scopeList");
    if (!target) return;
    target.replaceChildren();
    if (!items.length) {
      target.textContent = "لا توجد أصول مسجلة لهذا البرنامج.";
      target.className = "scope-list empty-state";
      return;
    }
    target.className = "scope-list";
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "scope-row";
      const value = document.createElement("span");
      value.className = "scope-value";
      value.textContent = item.value;
      const tag = document.createElement("span");
      tag.className = `tag ${item.status}`;
      tag.textContent = statusLabels[item.status] || "غير محدد";
      row.append(value, tag);
      target.append(row);
    }
  }

  function renderPending(items) {
    const target = el("pendingList");
    if (!target) return;
    target.replaceChildren();
    if (!items.length) {
      target.textContent = "لا توجد نتائج محجورة لهذا البرنامج.";
      target.className = "pending-list empty-state";
      return;
    }
    target.className = "pending-list";
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "pending-row";
      const label = document.createElement("span");
      label.textContent = `#${item.id} · ${item.title || "نتيجة أولية"} · ${item.status} (${item.location || "بلا موقع"})`;
      row.append(label);
      if (item.status === "pending") {
        const promoteBtn = document.createElement("button");
        promoteBtn.type = "button";
        promoteBtn.className = "button secondary button-small";
        promoteBtn.textContent = "ترقية كمرشح";
        promoteBtn.addEventListener("click", async () => {
          await switchView("chat");
          await sendChatMessage(`رق النتيجة المحجورة رقم ${item.id}`);
        });
        row.append(promoteBtn);
      }
      target.append(row);
    }
  }

  function renderFindings(items) {
    const target = el("findingsList");
    if (!target) return;
    target.replaceChildren();
    if (!items || !items.length) {
      target.textContent = "لا توجد نتائج مسجلة لهذا البرنامج.";
      target.className = "pending-list empty-state";
      return;
    }
    target.className = "pending-list";
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "pending-row";
      const label = document.createElement("span");
      label.textContent = `#${item.id} · ${item.title} · ${item.status} · خطورة ${item.severity || "unknown"}`;
      const tag = document.createElement("span");
      tag.className = "table-label";
      tag.textContent = item.confidence || "low";
      row.append(label, tag);
      target.append(row);
    }
  }

  function renderTasks(tasks) {
    const target = el("tasks-list");
    if (!target) return;
    target.replaceChildren();
    if (!tasks || tasks.length === 0) {
      target.textContent = "لا توجد مهام نشطة حالياً.";
      target.className = "tasks-list empty-state";
      return;
    }
    target.className = "tasks-list";
    for (const task of tasks) {
      const row = document.createElement("div");
      row.className = "pending-row";
      const label = document.createElement("span");
      label.textContent = `#${task.id} · [${task.type}] ${task.description}`;
      const tag = document.createElement("span");
      tag.className = "table-label";
      tag.textContent = task.status;
      row.append(label, tag);
      target.append(row);
    }
  }

  function renderApprovals(approvals) {
    const target = el("approval-list");
    const badge = el("approvalBadge");
    if (badge) badge.textContent = String((approvals || []).length);
    if (!target) return;
    target.replaceChildren();
    if (!approvals || approvals.length === 0) {
      target.textContent = "لا توجد عمليات تتطلب موافقة حالياً.";
      target.className = "pending-list empty-state";
      return;
    }
    target.className = "pending-list";
    for (const approval of approvals) {
      const row = document.createElement("div");
      row.className = "pending-row";
      const info = document.createElement("span");
      info.textContent = `[${approval.type}] ${approval.action} — ${approval.reason}`;
      const actions = document.createElement("div");
      actions.className = "quick-actions";
      actions.style.marginBottom = "0";
      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "button primary button-small";
      approveBtn.textContent = "موافقة وتنفيذ";
      approveBtn.addEventListener("click", () => handleApprovalDecision(approval.id, true));
      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "button danger button-small";
      rejectBtn.textContent = "رفض";
      rejectBtn.addEventListener("click", () => handleApprovalDecision(approval.id, false));
      actions.append(approveBtn, rejectBtn);
      row.append(info, actions);
      target.append(row);
    }
  }

  const planDecisionLabels = {
    approved: "تمت الموافقة",
    rejected: "مرفوضة",
    edit_requested: "بانتظار تعديل الخطة",
  };

  function renderPlans(plans) {
    const target = el("planArea");
    if (!target) return;
    target.replaceChildren();
    if (!plans || plans.length === 0) {
      target.textContent = "لا توجد خطط مهام مسجلة لهذا البرنامج بعد.";
      target.className = "plan-area empty-state";
      return;
    }
    target.className = "plan-area";
    for (const plan of plans) {
      target.append(buildPlanCard(plan));
    }
  }

  function buildPlanCard(plan) {
    const card = document.createElement("div");
    card.className = "plan-card";
    const head = document.createElement("div");
    head.className = "plan-head";
    const title = document.createElement("strong");
    title.textContent = `خطة المهمة · إصدار ${plan.version} — ${plan.description}`;
    const stateTag = document.createElement("span");
    stateTag.className = "tag";
    stateTag.textContent = planDecisionLabels[plan.decision] || "بانتظار الموافقة";
    head.append(title, stateTag);
    card.append(head);

    const card_ = plan.approval_card || {};
    const meta = document.createElement("div");
    meta.className = "plan-meta";
    const metaLines = [
      `الأدوات: ${(card_.tools || []).join("، ") || "—"}`,
      `أقصى خطر: ${card_.max_risk || "low"}`,
      `الطلبات المتوقعة: ${card_.expected_requests_total ?? 0}`,
      `يغيّر الحالة: ${card_.has_state_changing ? "نعم" : "لا"}`,
      `يرسل بيانات خارج الجهاز: ${card_.sends_data_externally ? "نعم" : "لا"}`,
      `إمكانية التراجع: ${card_.rollback_available ? "متاحة" : "غير مطلوبة/غير متاحة"}`,
    ];
    for (const line of metaLines) {
      const row = document.createElement("div");
      row.textContent = line;
      meta.append(row);
    }
    card.append(meta);

    const list = document.createElement("ol");
    list.className = "plan-steps";
    for (const step of plan.steps || []) {
      const item = document.createElement("li");
      item.className = `plan-step state-${step.state}`;
      const label = document.createElement("span");
      label.className = "plan-step-title";
      label.textContent = `${step.title} · ${step.tool}`;
      const badge = document.createElement("span");
      badge.className = "step-badge";
      badge.textContent = step.state_label;
      item.append(label, badge);
      list.append(item);
    }
    card.append(list);

    const actions = document.createElement("div");
    actions.className = "quick-actions";
    actions.style.marginBottom = "0";
    const approve = document.createElement("button");
    approve.type = "button";
    approve.className = "button primary button-small";
    approve.textContent = "موافقة على الخطة";
    approve.addEventListener("click", () => handlePlanDecision(plan.plan_id, "approved"));
    const reject = document.createElement("button");
    reject.type = "button";
    reject.className = "button danger button-small";
    reject.textContent = "رفض";
    reject.addEventListener("click", () => handlePlanDecision(plan.plan_id, "rejected"));
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "button secondary button-small";
    edit.textContent = "تعديل الخطة";
    edit.addEventListener("click", () => handlePlanDecision(plan.plan_id, "edit_requested"));
    actions.append(approve, reject, edit);
    card.append(actions);
    return card;
  }

  async function handlePlanDecision(planId, decision) {
    try {
      const result = await api("/api/task-plans/decision", {
        method: "POST",
        body: JSON.stringify({ plan_id: planId, decision, reason: "" }),
      });
      setNotice(
        decision === "approved"
          ? "تمت الموافقة على الخطة وتسجيل القرار؛ لا يبدأ ذلك فحصاً أو تنفيذ خطوات."
          : decision === "rejected"
            ? "تم رفض الخطة؛ لن تُنفّذ أي خطوة."
            : "أُعيدت الخطة إلى مرحلة التخطيط؛ عدّل الطلب للحصول على إصدار جديد."
      );
      await loadProgramData();
      void result;
    } catch (err) {
      setNotice(err.message || String(err), true);
    }
  }

  async function loadTaskPlans() {
    if (!state.programId) {
      renderPlans([]);
      return;
    }
    try {
      const plans = await api(
        `/api/task-plans?program_id=${encodeURIComponent(state.programId)}`
      );
      renderPlans(plans);
    } catch (err) {
      renderPlans([]);
    }
  }

  function renderChatApprovalCard() {
    const container = el("chatApprovalArea");
    if (!container) return;
    container.replaceChildren();
    const pending = state.pendingApproval;
    if (!pending) return;

    const card = document.createElement("div");
    card.className = "approval-card";
    const textWrap = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = "موافقة مطلوبة لمرة واحدة";
    const desc = document.createElement("p");
    desc.textContent = pending.action;
    const note = document.createElement("small");
    note.textContent = "النطاق: SQLite محلياً فقط · الطلبات إلى الأهداف: 0";
    textWrap.append(title, desc, note);

    const buttons = document.createElement("div");
    buttons.className = "quick-actions";
    buttons.style.marginBottom = "0";
    const approveBtn = document.createElement("button");
    approveBtn.type = "button";
    approveBtn.className = "button primary button-small";
    approveBtn.textContent = "موافقة وتنفيذ";
    approveBtn.addEventListener("click", () => handleApprovalDecision(pending.approval_id, true));
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "button danger button-small";
    cancelBtn.textContent = "إلغاء";
    cancelBtn.addEventListener("click", () => handleApprovalDecision(pending.approval_id, false));
    buttons.append(approveBtn, cancelBtn);
    card.append(textWrap, buttons);
    container.append(card);
  }

  function renderChatMessages(messages) {
    const target = el("chatMessages");
    if (!target) return;
    target.replaceChildren();
    if (!messages || !messages.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "ابدأ بإرسال أمر محلي معتمد أو اختر من الأزرار السريعة أعلاه.";
      target.append(empty);
      return;
    }
    for (const msg of messages) {
      const wrap = document.createElement("div");
      wrap.className = `message ${msg.role === "user" ? "user" : "assistant"}`;
      const avatar = document.createElement("span");
      avatar.className = "message-avatar";
      avatar.textContent = msg.role === "user" ? "أ" : "ن";
      const body = document.createElement("div");
      body.className = "message-body";
      const author = document.createElement("strong");
      author.textContent = msg.role === "user" ? "أنت" : "نُبل (محلي)";
      const text = document.createElement("p");
      text.textContent = msg.content;
      body.append(author, text);
      wrap.append(avatar, body);
      target.append(wrap);
    }
    target.scrollTop = target.scrollHeight;
  }

  async function loadChatMessages() {
    try {
      if (!state.conversationId) {
        const conversations = await api("/api/conversations");
        if (conversations.length) {
          state.conversationId = conversations[0].id;
        }
      }
      if (!state.conversationId) {
        renderChatMessages([]);
        return;
      }
      const messages = await api(`/api/conversations/${state.conversationId}/messages`);
      renderChatMessages(messages);
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  async function handleApprovalDecision(approvalId, approved) {
    try {
      const result = await api(`/api/approvals/${encodeURIComponent(approvalId)}`, {
        method: "POST",
        body: JSON.stringify({ approved }),
      });
      if (state.pendingApproval?.approval_id === approvalId) {
        state.pendingApproval = null;
        renderChatApprovalCard();
      }
      if (result.conversation_id) state.conversationId = result.conversation_id;
      setNotice(approved ? "تم تنفيذ الإجراء المحلي بعد الموافقة." : "تم إلغاء الإجراء.");
      await loadProgramData();
      await loadChatMessages();
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  async function sendChatMessage(rawText) {
    const message = String(rawText || "").trim();
    if (!message) return;
    if (!state.programId) {
      setNotice("أضف برنامجاً من واجهة نُبل الرئيسية أولاً.", true);
      return;
    }
    setNotice("جارٍ تنفيذ الأمر المحلي...");
    showChatThinking(thinkingStateFor(message));
    try {
      const payload = {
        message,
        program_id: Number(state.programId),
      };
      if (state.conversationId) payload.conversation_id = state.conversationId;
      const result = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (result.conversation_id) state.conversationId = result.conversation_id;
      if (result.status === "approval_required") {
        state.pendingApproval = result;
        renderChatApprovalCard();
        setNotice("الإجراء يتطلب موافقة صريحة لمرة واحدة.");
      } else {
        state.pendingApproval = null;
        renderChatApprovalCard();
        setNotice("اكتمل تنفيذ الأمر المحلي.");
      }
      await loadProgramData();
      await loadChatMessages();
    } catch (err) {
      setNotice(err.message || String(err), true);
    } finally {
      hideChatThinking();
    }
  }

  function thinkingStateFor(message) {
    const normalized = String(message || "").toLowerCase();
    if (normalized.includes("بحث") || normalized.includes("اكتشف") || normalized.includes("استكشف")) return "نُبل يبحث في المصادر ويقارن الإشارات...";
    if (normalized.includes("تحقق") || normalized.includes("افحص") || normalized.includes("تأكد")) return "نُبل يتحقق من النطاق والسياسة...";
    if (normalized.includes("حلل") || normalized.includes("تحليل") || normalized.includes("تقرير")) return "نُبل يحلل الأدلة ويبني خلاصة قابلة للمراجعة...";
    return "نُبل يجهّز العملية...";
  }

  function showChatThinking(text) {
    const box = el("chatThinking");
    if (!box) return;
    const label = el("chatThinkingText");
    if (label) label.textContent = text || "نُبل يفكر...";
    box.classList.remove("thinking-search", "thinking-verify", "thinking-analysis");
    const value = String(text || "");
    box.classList.add(value.includes("يبحث") ? "thinking-search" : value.includes("يتحقق") ? "thinking-verify" : value.includes("يحلل") ? "thinking-analysis" : "thinking-scan");
    box.hidden = false;
    box.classList.add("is-active");
  }

  function hideChatThinking() {
    const box = el("chatThinking");
    if (!box) return;
    box.hidden = true;
    box.classList.remove("is-active");
  }

  const rewardNames = { hackerone: "HackerOne", bugcrowd: "Bugcrowd", yeswehack: "YesWeHack", intigriti: "Intigriti" };
  const rewardDescriptions = { hackerone: "برامج واسعة مع نطاقات وسياسات مفصلة", bugcrowd: "اكتشاف برامج حسب منطقة الحساب", yeswehack: "برامج أوروبية وعالمية للباحثين", intigriti: "برامج تتطلب قراءة دقيقة للدستور" };

  function renderRewardIntegrations(items) {
    const target = el("rewardIntegrations");
    const source = el("rewardSource");
    if (!target) return;
    target.replaceChildren();
    if (source) source.replaceChildren(new Option("كل المصادر المرتبطة", ""));
    for (const item of items || []) {
      const id = item.integration_id;
      const card = document.createElement("article");
      card.className = "panel reward-card";
      const connected = item.status === "connected";
      card.innerHTML = `<div class="reward-card-head"><span class="reward-logo">${(rewardNames[id] || id).slice(0, 2)}</span><div><h3>${rewardNames[id] || id}</h3><p>${rewardDescriptions[id] || "مصدر برامج مكافآت"}</p></div><span class="reward-state ${connected ? "connected" : ""}">${connected ? "مرتبط" : "غير مربوط"}</span></div><div class="reward-actions"><button class="button ${connected ? "secondary" : "primary"} reward-connect" data-id="${id}">${connected ? "اختبار الاتصال" : "ربط الحساب"}</button>${connected ? `<button class="button ghost reward-discover" data-id="${id}">استكشاف</button>` : ""}</div>`;
      target.append(card);
      if (source && connected) source.append(new Option(rewardNames[id] || id, id));
    }
    target.querySelectorAll(".reward-connect").forEach((button) => button.addEventListener("click", () => connectReward(button.dataset.id, button)));
    target.querySelectorAll(".reward-discover").forEach((button) => button.addEventListener("click", () => discoverRewards(button.dataset.id)));
  }

  async function loadRewardHub() {
    try {
      const data = await api("/api/integrations/status");
      renderRewardIntegrations(data.integrations || []);
      const overview = await api("/api/opportunities").catch(() => ({ results: [] }));
      renderOpportunities(overview.results || []);
    } catch (err) { setNotice(err.message || String(err), true); }
  }

  async function connectReward(id, button) {
    if (button.textContent.includes("اختبار")) {
      try { await api("/api/integrations/test", { method: "POST", body: JSON.stringify({ integration_id: id }) }); setNotice(`تم اختبار اتصال ${rewardNames[id] || id}.`); await loadRewardHub(); } catch (err) { setNotice(err.message || String(err), true); }
      return;
    }
    const tokenValue = window.prompt(`أدخل رمز API الخاص بـ ${rewardNames[id] || id}. سيُحفظ في Windows Credential Manager ولا يُعرض في الواجهة.`);
    if (!tokenValue) return;
    const extra = id === "hackerone" ? { username: window.prompt("اسم مستخدم HackerOne") || "" } : id === "bugcrowd" ? { region: window.prompt("منطقة Bugcrowd: us أو eu", "us") || "us" } : {};
    try { await api("/api/integrations/connect", { method: "POST", body: JSON.stringify({ integration_id: id, api_token: tokenValue, ...extra }) }); setNotice(`تم ربط ${rewardNames[id] || id}. اختبر الاتصال ثم ابدأ الاستكشاف.`); await loadRewardHub(); } catch (err) { setNotice(err.message || String(err), true); }
  }

  function renderOpportunities(results) {
    const target = el("opportunityList");
    const count = el("opportunityCount");
    if (!target) return;
    target.replaceChildren();
    if (count) count.textContent = String((results || []).length);
    if (!results?.length) { target.textContent = "لا توجد نتائج مكتشفة بعد."; target.className = "opportunity-list empty-state"; return; }
    target.className = "opportunity-list";
    for (const item of results) {
      const candidate = item.candidate || item;
      const assessment = item.assessment || {};
      const row = document.createElement("div"); row.className = "opportunity-row";
      const score = assessment.score_interval ? `${assessment.score_interval[0]}–${assessment.score_interval[1]}` : "—";
      row.innerHTML = `<div><strong>${candidate.name || "برنامج بلا اسم"}</strong><small>${rewardNames[candidate.integration_id] || candidate.integration_id || "مصدر"} · ${candidate.handle || ""}</small></div><span class="opportunity-score">${score}</span><a class="button secondary button-small" href="${candidate.program_url || "#"}" target="_blank" rel="noopener noreferrer">فتح السياسة</a><button class="button primary button-small import-opportunity" data-id="${candidate.integration_id || ""}" data-external="${candidate.external_program_id || ""}">إضافة لنُبل</button>`;
      target.append(row);
    }
    target.querySelectorAll(".import-opportunity").forEach((button) => button.addEventListener("click", () => importOpportunity(button.dataset.id, button.dataset.external)));
  }

  async function discoverRewards(integrationId = "") {
    const query = el("rewardQuery")?.value || "";
    const mode = el("rewardMode")?.value || "smart";
    const source = integrationId || el("rewardSource")?.value || "";
    if (!source) { setNotice("اختر مصدراً مرتبطاً أولاً.", true); return; }
    const target = el("opportunityList"); if (target) target.textContent = "جارٍ استكشاف البرامج وتطبيق الدستور...";
    try { const data = await api("/api/opportunities/discover", { method: "POST", body: JSON.stringify({ integration_id: source, query, mode }) }); renderOpportunities(data.results || []); setNotice(`اكتمل الاستكشاف: ${data.matched_count || 0} نتيجة قابلة للمراجعة.`); } catch (err) { setNotice(err.message || String(err), true); }
  }

  async function importOpportunity(integrationId, externalProgramId) {
    try { await api("/api/opportunities/import", { method: "POST", body: JSON.stringify({ integration_id: integrationId, external_program_id: externalProgramId }) }); setNotice("تمت إضافة البرنامج ومزامنة تفاصيل النطاق. راجعه قبل الاستخدام."); await loadRewardHub(); } catch (err) { setNotice(err.message || String(err), true); }
  }

  async function runAnalysis(kind) {
    if (!state.programId) {
      setNotice("اختر برنامجاً أولاً.", true);
      return;
    }
    const output = el("analysisOutput");
    if (output) {
      output.className = "analysis-output";
      output.textContent = "جارٍ التحليل المحلي...";
    }
    const endpoints = {
      contradictions: `/api/contradictions?program_id=${encodeURIComponent(state.programId)}`,
      chains: `/api/chains?program_id=${encodeURIComponent(state.programId)}`,
      plan: `/api/plan?program_id=${encodeURIComponent(state.programId)}`,
      report: `/api/report?program_id=${encodeURIComponent(state.programId)}`,
      imports: `/api/imports?program_id=${encodeURIComponent(state.programId)}`,
    };
    try {
      const data = await api(endpoints[kind]);
      if (output) {
        output.textContent =
          typeof data?.markdown === "string"
            ? data.markdown
            : JSON.stringify(data, null, 2);
      }
      setNotice("تم عرض نتيجة التحليل المحلي (0 طلبات شبكة).");
    } catch (err) {
      if (output) output.textContent = `تعذر التحليل: ${err.message || err}`;
      setNotice(err.message || String(err), true);
    }
  }

  async function loadProgramData() {
    if (!state.programId) return;
    const query = `?program_id=${encodeURIComponent(state.programId)}`;
    const [scope, pending, findings, tasks, approvals] = await Promise.all([
      api(`/api/scope${query}`),
      api(`/api/pending${query}`),
      api(`/api/findings${query}`).catch(() => []),
      api(`/api/tasks${query}`).catch(() => []),
      api(`/api/approvals${query}`).catch(() => []),
    ]);

    if (el("assetCount")) el("assetCount").textContent = String(scope.length);
    if (el("overviewAssetCount")) el("overviewAssetCount").textContent = String(scope.length);
    if (el("scopeCount")) el("scopeCount").textContent = String(scope.length);
    if (el("pendingCount")) el("pendingCount").textContent = String(pending.length);
    if (el("overviewPendingCount")) el("overviewPendingCount").textContent = String(pending.length);
    if (el("pendingBadge")) el("pendingBadge").textContent = String(pending.length);

    renderScope(scope);
    renderPending(pending);
    renderFindings(findings);
    renderTasks(tasks);
    renderApprovals(approvals);
  }

  async function loadPrograms() {
    const programs = await api("/api/programs");
    const picker = el("programSelect");
    const previous = state.programId;
    if (picker) picker.replaceChildren();
    for (const program of programs) {
      const option = document.createElement("option");
      option.value = program.id;
      option.textContent = `${program.name}${program.platform ? ` · ${program.platform}` : ""}`;
      picker?.append(option);
    }
    if (el("programCount")) el("programCount").textContent = String(programs.length);
    if (!programs.length) {
      state.programId = null;
      if (el("assetCount")) el("assetCount").textContent = "0";
      if (el("pendingCount")) el("pendingCount").textContent = "0";
      if (el("overviewAssetCount")) el("overviewAssetCount").textContent = "0";
      if (el("overviewPendingCount")) el("overviewPendingCount").textContent = "0";
      if (el("scopeCount")) el("scopeCount").textContent = "0";
      if (el("pendingBadge")) el("pendingBadge").textContent = "0";
      if (el("approvalBadge")) el("approvalBadge").textContent = "0";
      if (el("scopeList")) el("scopeList").textContent = "أضف برنامجاً من واجهة نُبل الرئيسية أولاً.";
      if (el("pendingList")) el("pendingList").textContent = "لا توجد برامج لعرض نتائجها.";
      if (el("findingsList")) el("findingsList").textContent = "لا توجد برامج لعرض نتائجها.";
      if (el("tasks-list")) el("tasks-list").textContent = "لا توجد مهام نشطة حالياً.";
      if (el("approval-list")) el("approval-list").textContent = "لا توجد عمليات تتطلب موافقة حالياً.";
      return;
    }
    state.programId = programs.some((item) => item.id === previous) ? previous : programs[0].id;
    if (picker) picker.value = String(state.programId);
    await loadProgramData();
  }

  function applyIntegrationLink(item, rawUrl) {
    const input = el(item.input);
    const status = el(item.status);
    const link = el(item.link);
    let safeUrl = "";
    try {
      safeUrl = validateHttpUrl(rawUrl);
    } catch {
      safeUrl = "";
    }
    if (input) input.value = safeUrl;
    if (link) {
      if (safeUrl) {
        link.href = safeUrl;
        link.classList.remove("disabled-link");
        link.removeAttribute("aria-disabled");
      } else {
        link.href = "#";
        link.classList.add("disabled-link");
        link.setAttribute("aria-disabled", "true");
      }
    }
    if (status) {
      status.className = safeUrl ? "integration-state saved" : "integration-state";
      status.textContent = safeUrl ? "محفوظ محلياً في المتصفح" : "غير مضبوط";
    }
  }

  function loadIntegrations() {
    for (const item of integrations) {
      let stored = "";
      try {
        stored = window.localStorage.getItem(item.key) || "";
      } catch {
        stored = "";
      }
      applyIntegrationLink(item, stored);
      const saveBtn = el(item.save);
      saveBtn?.addEventListener("click", () => {
        const input = el(item.input);
        const status = el(item.status);
        try {
          const valid = validateHttpUrl(input?.value || "");
          if (valid) window.localStorage.setItem(item.key, valid);
          else window.localStorage.removeItem(item.key);
          applyIntegrationLink(item, valid);
          setNotice(valid ? `تم حفظ رابط ${item.label} في المتصفح.` : `تم مسح رابط ${item.label}.`);
        } catch (err) {
          if (status) {
            status.className = "integration-state error";
            status.textContent = err.message || String(err);
          }
          setNotice(err.message || String(err), true);
        }
      });
    }
  }

  const policyModeLabels = {
    manual: "يدوي (موافقة على كل شيء)",
    semi_auto: "شبه تلقائي (الافتراضي)",
    auto_within_delegation: "تلقائي ضمن التفويض",
  };

  function addOverrideRow(tool = "", value = "approval") {
    const target = el("policyToolOverrides");
    if (!target) return;
    const row = document.createElement("div");
    row.className = "override-row";
    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.placeholder = "اسم الأداة";
    nameInput.value = tool;
    nameInput.className = "override-tool";
    const select = document.createElement("select");
    select.className = "override-value";
    for (const option of ["auto", "approval", "forbidden"]) {
      const node = document.createElement("option");
      node.value = option;
      node.textContent = option;
      if (option === value) node.selected = true;
      select.append(node);
    }
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "button ghost button-small";
    remove.textContent = "حذف";
    remove.addEventListener("click", () => row.remove());
    row.append(nameInput, select, remove);
    target.append(row);
  }

  function renderPolicy(data) {
    const policy = data.policy || {};
    const modeSelect = el("policyMode");
    if (modeSelect) {
      modeSelect.replaceChildren();
      for (const mode of data.modes || []) {
        const option = document.createElement("option");
        option.value = mode;
        option.textContent = policyModeLabels[mode] || mode;
        if (mode === policy.automation_mode) option.selected = true;
        modeSelect.append(option);
      }
    }
    const approvals = policy.require_approval || {};
    if (el("policyRiskLow")) el("policyRiskLow").checked = Boolean(approvals.low_risk);
    if (el("policyRiskMedium")) el("policyRiskMedium").checked = Boolean(approvals.medium_risk);
    if (el("policyRiskHigh")) el("policyRiskHigh").checked = Boolean(approvals.high_risk);
    const limits = policy.limits || {};
    if (el("policyMaxRequests")) el("policyMaxRequests").value = limits.max_requests_per_task ?? 200;
    if (el("policyMaxSeconds")) el("policyMaxSeconds").value = limits.max_seconds_per_task ?? 600;
    if (el("policyMaxRetries")) el("policyMaxRetries").value = limits.max_retries ?? 3;
    const overrides = el("policyToolOverrides");
    if (overrides) {
      overrides.replaceChildren();
      for (const [tool, value] of Object.entries(policy.tool_overrides || {})) {
        addOverrideRow(tool, value);
      }
    }
    const history = el("policyHistory");
    if (history) {
      history.replaceChildren();
      const entries = data.history || [];
      if (!entries.length) {
        history.textContent = "لا توجد تغييرات مسجلة.";
        history.className = "pending-list empty-state";
      } else {
        history.className = "pending-list";
        for (const entry of entries) {
          const row = document.createElement("div");
          row.className = "history-row";
          const action = document.createElement("strong");
          action.textContent = entry.action === "policy_reset" ? "استعادة الافتراضي" : "تحديث السياسة";
          const time = document.createElement("small");
          time.textContent = entry.created_at || "";
          row.append(action, time);
          history.append(row);
        }
      }
    }
  }

  async function loadPolicy() {
    try {
      const data = await api("/api/policy");
      renderPolicy(data);
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  function collectPolicyPatch() {
    const overrides = {};
    for (const row of document.querySelectorAll("#policyToolOverrides .override-row")) {
      const name = row.querySelector(".override-tool")?.value.trim();
      const value = row.querySelector(".override-value")?.value;
      if (name) overrides[name] = value;
    }
    return {
      automation_mode: el("policyMode")?.value,
      require_approval: {
        low_risk: Boolean(el("policyRiskLow")?.checked),
        medium_risk: Boolean(el("policyRiskMedium")?.checked),
        high_risk: Boolean(el("policyRiskHigh")?.checked),
      },
      limits: {
        max_requests_per_task: Number(el("policyMaxRequests")?.value || 0),
        max_seconds_per_task: Number(el("policyMaxSeconds")?.value || 0),
        max_retries: Number(el("policyMaxRetries")?.value || 0),
      },
      tool_overrides: overrides,
    };
  }

  async function savePolicy() {
    try {
      const data = await api("/api/policy", {
        method: "POST",
        body: JSON.stringify({
          patch: collectPolicyPatch(),
          reason: el("policyReason")?.value || "",
        }),
      });
      setNotice("تم حفظ سياسة الأتمتة والموافقات.");
      await loadPolicy();
      return data;
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  async function resetPolicy() {
    try {
      await api("/api/policy", {
        method: "POST",
        body: JSON.stringify({
          patch: {
            automation_mode: "semi_auto",
            require_approval: { low_risk: false, medium_risk: false, high_risk: true },
            limits: { max_requests_per_task: 200, max_seconds_per_task: 600, max_retries: 3 },
            tool_overrides: {},
          },
          reason: "استعادة الافتراضي",
        }),
      });
      setNotice("تمت استعادة السياسة الافتراضية.");
      await loadPolicy();
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  async function refresh() {
    try {
      await loadPrograms();
      if (state.currentView === "chat") await loadChatMessages();
    } catch (err) {
      setNotice(String(err), true);
    }
  }

  for (const button of document.querySelectorAll(".nav-item[data-view]")) {
    button.addEventListener("click", () => switchView(button.dataset.view));
  }
  for (const button of document.querySelectorAll("[data-go]")) {
    button.addEventListener("click", () => switchView(button.dataset.go));
  }
  el("programSelect")?.addEventListener("change", async (event) => {
    const nextId = Number(event.target.value);
    state.programId = Number.isInteger(nextId) && nextId > 0 ? nextId : null;
    state.pendingApproval = null;
    renderChatApprovalCard();
    await loadProgramData();
  });
  el("refreshBtn")?.addEventListener("click", refresh);
  el("discoverBtn")?.addEventListener("click", () => discoverRewards());
  el("chatForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = el("chatInput");
    const text = input?.value || "";
    if (!text.trim()) return;
    if (input) input.value = "";
    await sendChatMessage(text);
  });
  for (const button of document.querySelectorAll(".chat-quick[data-cmd]")) {
    button.addEventListener("click", () => sendChatMessage(button.dataset.cmd));
  }
  el("runContradictionsBtn")?.addEventListener("click", () => runAnalysis("contradictions"));
  el("runChainsBtn")?.addEventListener("click", () => runAnalysis("chains"));
  el("runPlanBtn")?.addEventListener("click", () => runAnalysis("plan"));
  el("runReportBtn")?.addEventListener("click", () => runAnalysis("report"));
  el("runImportsBtn")?.addEventListener("click", () => runAnalysis("imports"));
  el("policySave")?.addEventListener("click", savePolicy);
  el("policyReset")?.addEventListener("click", resetPolicy);
  el("policyAddOverride")?.addEventListener("click", () => addOverrideRow());

  loadIntegrations();
  refresh();
})();

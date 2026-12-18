from pathlib import Path

path = Path('core/local_api_bridge.py')
text = path.read_text(encoding='utf-8')
start = text.index('                    nubl_panel_script = """')
end = text.index('                    closing_head = content.lower().find("</head>")', start)
script = r'''                    nubl_panel_script = """
<script>
(() => {
  const names = {
    hackerone: ['HackerOne', 'H1', 'برامج واسعة مع سياسات مفصلة'],
    bugcrowd: ['Bugcrowd', 'BC', 'برامج عالمية ونطاقات منظمة'],
    yeswehack: ['YesWeHack', 'YW', 'برامج أوروبية وعالمية'],
    intigriti: ['Intigriti', 'IN', 'برامج تتطلب قراءة دقيقة للسياسة'],
  };
  const state = { mounted: false, assets: {} };
  const token = () => document.querySelector('meta[name="nubl-api-token"]')?.content || '';
  const api = async (path, options = {}) => {
    const headers = { Authorization: `Bearer ${token()}`, ...(options.headers || {}) };
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, { ...options, headers, credentials: 'omit' });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || body.error || `فشل الطلب (${response.status})`);
    return body;
  };
  const escape = (value) => String(value ?? '').replace(/[&<>'"]/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));
  const notify = (message, error = false) => {
    let node = document.getElementById('nubl-openasm-notice');
    if (!node) { node = document.createElement('div'); node.id = 'nubl-openasm-notice'; document.body.appendChild(node); }
    node.textContent = message; node.dataset.error = error ? 'true' : 'false';
    clearTimeout(node._timer); node._timer = setTimeout(() => node.remove(), 6000);
  };
  const styles = () => {
    if (document.getElementById('nubl-openasm-card-style')) return;
    const style = document.createElement('style'); style.id = 'nubl-openasm-card-style';
    style.textContent = `
      #nubl-openasm-integrations { margin-top: 1.5rem; }
      #nubl-openasm-integrations .nubl-card-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); gap:1rem; }
      #nubl-openasm-integrations .nubl-card { background:var(--card, #fff); color:var(--card-foreground, inherit); border:1px solid var(--border,#e5e7eb); border-radius:var(--radius,.75rem); box-shadow:0 1px 2px #0000000d; padding:1rem; }
      #nubl-openasm-integrations .nubl-card-head { display:flex; align-items:flex-start; gap:.75rem; }
      #nubl-openasm-integrations .nubl-logo { display:grid; place-items:center; width:2.5rem; height:2.5rem; border-radius:.65rem; background:var(--muted,#f1f5f9); font-weight:700; }
      #nubl-openasm-integrations .nubl-card h3 { margin:0; font-size:1rem; }
      #nubl-openasm-integrations .nubl-card p { margin:.25rem 0 0; color:var(--muted-foreground,#64748b); font-size:.78rem; }
      #nubl-openasm-integrations .nubl-status { margin-left:auto; font-size:.72rem; white-space:nowrap; }
      #nubl-openasm-integrations .nubl-status[data-state=connected] { color:#16a34a; } #nubl-openasm-integrations .nubl-status[data-state=error] { color:#dc2626; }
      #nubl-openasm-integrations .nubl-metrics { display:grid; grid-template-columns:repeat(3,1fr); gap:.5rem; margin:1rem 0; }
      #nubl-openasm-integrations .nubl-metric { border:1px solid var(--border,#e5e7eb); border-radius:.5rem; padding:.5rem; text-align:center; font-size:.72rem; }
      #nubl-openasm-integrations .nubl-metric strong { display:block; font-size:1rem; }
      #nubl-openasm-integrations .nubl-actions { display:flex; flex-wrap:wrap; gap:.45rem; }
      #nubl-openasm-integrations button { border:1px solid var(--border,#e5e7eb); background:var(--background,#fff); color:inherit; border-radius:.45rem; padding:.42rem .65rem; cursor:pointer; font:inherit; font-size:.75rem; }
      #nubl-openasm-integrations button[data-primary=true] { background:var(--primary,#2563eb); color:var(--primary-foreground,#fff); border-color:var(--primary,#2563eb); }
      #nubl-openasm-integrations .nubl-details { margin-top:.75rem; border-top:1px solid var(--border,#e5e7eb); padding-top:.75rem; font-size:.78rem; }
      #nubl-openasm-notice { position:fixed; inset:auto 1rem 1rem auto; z-index:2147483647; max-width:26rem; padding:.7rem .9rem; border:1px solid var(--border,#e5e7eb); border-radius:.6rem; background:var(--card,#fff); color:var(--card-foreground,inherit); box-shadow:0 8px 30px #0002; }
      #nubl-openasm-notice[data-error=true] { border-color:#ef4444; }
    `; document.head.appendChild(style);
  };
  const mount = async () => {
    if (location.pathname !== '/integrations' && !location.pathname.startsWith('/integrations/')) return;
    if (state.mounted) return;
    const host = document.querySelector('main, [role="main"], [data-slot="sidebar-inset"]');
    if (!host) return;
    state.mounted = true; styles();
    const section = document.createElement('section'); section.id = 'nubl-openasm-integrations';
    section.setAttribute('aria-label', 'برامج المكافآت في OpenASM');
    section.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem"><div><h2 style="margin:0;font-size:1.25rem">برامج المكافآت</h2><p style="margin:.3rem 0;color:var(--muted-foreground,#64748b);font-size:.82rem">بطاقات نُبل داخل تكاملات OpenASM — مرتبطة بالحالة والنطاق والأهداف.</p></div><button data-refresh="true">تحديث</button></div><div class="nubl-card-grid" data-cards><div class="nubl-card">جارٍ تحميل حالة التكاملات…</div></div>';
    host.appendChild(section);
    section.querySelector('[data-refresh]').addEventListener('click', () => load());
    await load();
  };
  const renderAssets = (card, id, assets) => {
    const details = card.querySelector('[data-details]'); details.hidden = false;
    details.innerHTML = '<strong>الأصول داخل النطاق</strong>' + (assets.length ? '<ul style="margin:.45rem 0;padding-inline-start:1.2rem">' + assets.slice(0,30).map((a, i) => `<li><label><input type="checkbox" data-asset-index="${i}"> ${escape(a.asset_identifier || a.value || '')}</label></li>`).join('') + '</ul><button data-add-assets="true">إضافة الأصول المحددة إلى الأهداف</button>' : '<p>لم تُرجع المنصة أصولاً داخل النطاق.</p>');
    details.querySelector('[data-add-assets]')?.addEventListener('click', async () => {
      const selected = [...details.querySelectorAll('input[data-asset-index]:checked')].map((input) => assets[Number(input.dataset.assetIndex)]).filter(Boolean);
      if (!selected.length) return notify('حدد أصلاً واحداً على الأقل قبل الإضافة.', true);
      try { for (const asset of selected) { await api('/api/assets', { method:'POST', body:JSON.stringify({ program_id: asset.program_id || asset.local_program_id, kind: asset.asset_type || 'unknown', value: asset.asset_identifier, status:'in_scope', source_url: asset.source_url || '' }) }); } notify(`تمت إضافة ${selected.length} هدف/أصل إلى قاعدة البيانات.`); } catch (error) { notify(error.message, true); }
    });
  };
  const makeCard = (item) => {
    const id = item.integration_id; const meta = names[id] || [id, '??', 'مصدر برامج مكافآت']; const connected = item.status === 'connected';
    const card = document.createElement('article'); card.className = 'nubl-card'; card.dataset.integrationId = id;
    const stateName = connected ? 'connected' : (item.status === 'error' ? 'error' : 'disconnected');
    card.innerHTML = `<div class="nubl-card-head"><span class="nubl-logo">${meta[1]}</span><div><h3>${escape(meta[0])}</h3><p>${escape(meta[2])}</p></div><span class="nubl-status" data-state="${stateName}">${connected ? 'مرتبط' : item.status === 'error' ? 'خطأ' : 'غير مرتبط'}</span></div><div class="nubl-metrics"><div class="nubl-metric"><strong data-programs>—</strong>برامج</div><div class="nubl-metric"><strong data-scope>—</strong>نطاق</div><div class="nubl-metric"><strong data-targets>—</strong>أهداف</div></div><div class="nubl-actions"><button data-connect="true" data-primary="${!connected}">${connected ? 'اختبار الاتصال' : 'ربط الحساب'}</button><button data-discover="true" ${connected ? '' : 'disabled'}>استكشاف/تحديث</button><button data-scope-action="true" ${connected ? '' : 'disabled'}>عرض النطاقات</button></div><div class="nubl-details" data-details hidden></div>`;
    card.querySelector('[data-connect]').addEventListener('click', async () => { try { if (connected) { await api('/api/integrations/test',{method:'POST',body:JSON.stringify({integration_id:id})}); notify(`تم اختبار اتصال ${meta[0]} بنجاح.`); } else { const tokenValue = prompt(`أدخل رمز API الخاص بـ ${meta[0]} (لا يُعرض بعد الحفظ):`); if (!tokenValue) return; const extra = id === 'hackerone' ? {username:prompt('اسم مستخدم HackerOne') || ''} : id === 'bugcrowd' ? {region:prompt('منطقة Bugcrowd: us أو eu','us') || 'us'} : {}; await api('/api/integrations/connect',{method:'POST',body:JSON.stringify({integration_id:id,api_token:tokenValue,...extra})}); notify(`تم ربط ${meta[0]}.`); } await load(); } catch(error) { notify(error.message,true); } });
    card.querySelector('[data-discover]').addEventListener('click', async () => { try { const result = await api('/api/opportunities/discover',{method:'POST',body:JSON.stringify({integration_id:id,query:'',mode:'smart'})}); notify(`اكتمل الاستكشاف: ${result.matched_count || (result.results || []).length} نتيجة.`); await load(); } catch(error) { notify(error.message,true); } });
    card.querySelector('[data-scope-action]').addEventListener('click', async () => { try { const result = await api('/api/integrations/program-scope'); const assets = (result.assets || []).filter((asset) => asset.integration_id === id && asset.scope_category === 'in_scope'); state.assets[id] = assets; card.querySelector('[data-scope]').textContent = assets.length; renderAssets(card,id,assets); } catch(error) { notify(error.message,true); } });
    return card;
  };
  const load = async () => { const section = document.getElementById('nubl-openasm-integrations'); if (!section) return; const grid = section.querySelector('[data-cards]'); try { const data = await api('/api/integrations/status'); const overview = await api('/api/opportunities').catch(() => ({results:[]})); const counts = {}; for (const result of (overview.results || [])) { const id = result.candidate?.integration_id || result.integration_id; if (id) counts[id] = (counts[id] || 0) + 1; } grid.replaceChildren(...(data.integrations || []).map((item) => { const card = makeCard(item); card.querySelector('[data-programs]').textContent = counts[item.integration_id] || 0; return card; })); } catch(error) { grid.innerHTML = `<div class="nubl-card" style="border-color:#ef4444">تعذر تحميل بطاقات التكاملات: ${escape(error.message)}</div>`; } };
  const observer = new MutationObserver(() => { if (location.pathname === '/integrations') mount(); });
  observer.observe(document.documentElement, { childList:true, subtree:true });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount, {once:true}); else mount();
  window.addEventListener('popstate', () => { state.mounted = false; document.getElementById('nubl-openasm-integrations')?.remove(); mount(); });
})();
</script>
"""
'''
path.write_text(text[:start] + script + text[end:], encoding='utf-8')
print('updated', path)

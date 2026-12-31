import {
  aiWarningBanner,
  api, h, pageHeader, card, emptyState, errorState, loadingState, selectEl, fmtTokens, toast,
  confirmModal, fmtTimestamp, fmtInt, fmtDurationMs, truncate, labelStatus, labelEngine,
  statusChip,
} from './common.js';

function uniqueModels(provider) {
  const models = [];
  if (provider) {
    if (provider.model) models.push(provider.model);
    if (provider.fast_model && !models.includes(provider.fast_model)) models.push(provider.fast_model);
  }
  return models;
}

export async function renderChat(root, ctx, sessionId) {
  ctx.setTitle('AI chat');
  let providersData;
  let sessions = [];
  let projects = [];
  let findings = [];
  let scans = [];
  let loadError = null;
  try {
    const [prov, sess, proj, find, sc] = await Promise.all([
      api('/api/ai/providers'),
      api('/api/ai/chat/sessions').catch(() => ({ sessions: [] })),
      api('/api/projects').catch(() => ({ projects: [] })),
      api('/api/findings?limit=100&sort=severity').catch(() => ({ findings: [] })),
      api('/api/scans?limit=100').catch(() => ({ scans: [] })),
    ]);
    providersData = prov;
    sessions = sess.sessions || [];
    projects = proj.projects || [];
    findings = find.findings || [];
    scans = sc.scans || [];
  } catch (err) {
    loadError = err;
  }
  if (!ctx.alive()) return;
  if (loadError) {
    root.replaceChildren(pageHeader('AI chat', 'Chat with the configured AI provider using redacted context.'), errorState(loadError.message || 'Could not load AI chat.', ctx.refresh));
    return;
  }

  const providers = providersData.providers || [];
  const aiMode = providersData.ai_mode || {};
  const usable = providers.filter((p) => p.usable);
  const canWrite = ctx.canWrite();

  let selectedProviderName = aiMode.default_provider && usable.some((p) => p.name === aiMode.default_provider)
    ? aiMode.default_provider
    : (usable[0] ? usable[0].name : '');
  if (!selectedProviderName && usable.length > 0) selectedProviderName = usable[0].name;

  const providerSel = selectEl(
    usable.length
      ? usable.map((p) => ({ value: p.name, label: `${p.name} (${p.type})` }))
      : [{ value: '', label: 'No usable providers' }],
    selectedProviderName,
    () => { updateModels(); },
    { 'aria-label': 'Provider' },
  );
  const modelSel = selectEl([{ value: '', label: 'Default model' }], '', null, { 'aria-label': 'Model' });

  function updateModels() {
    const p = usable.find((x) => x.name === providerSel.value);
    const models = uniqueModels(p);
    modelSel.replaceChildren(h('option', { value: '' }, 'Default model'));
    for (const m of models) modelSel.appendChild(h('option', { value: m }, m));
    modelSel.value = p && p.model ? p.model : '';
  }
  updateModels();

  const projectSel = selectEl([
    { value: '', label: 'No project context' },
    ...projects.map((p) => ({ value: p.id, label: `${p.name || p.id}` })),
  ], ctx.params.get('project') || '', null, { 'aria-label': 'Project context' });
  const findingSel = selectEl([
    { value: '', label: 'No finding context' },
    ...findings.map((f) => ({ value: f.id, label: `${truncate(f.title || f.rule_id || f.id, 52)} (${f.id})` })),
  ], ctx.params.get('finding') || '', null, { 'aria-label': 'Finding context' });
  const scanSel = selectEl([
    { value: '', label: 'No scan context' },
    ...scans.map((s) => ({ value: s.id, label: `${s.id} / ${s.status} / ${(s.types || []).join(',')}` })),
  ], ctx.params.get('scan') || '', null, { 'aria-label': 'Scan context' });

  const availabilityBanner = (!aiMode.available || usable.length === 0)
    ? h('div', { class: 'alert alert-danger' }, 'AI unavailable: configure a provider in Settings')
    : null;

  const controls = h('div', { class: 'panel' },
    h('div', { class: 'card-header' },
      h('div', {},
        h('div', { class: 'card-title' }, 'New chat options'),
        h('div', { class: 'card-subtitle' }, 'Provider, model, and optional context for a new session'),
      ),
    ),
    availabilityBanner,
    h('div', { class: 'chat-selects' },
      h('div', { class: 'field' }, h('label', {}, 'Provider'), providerSel),
      h('div', { class: 'field' }, h('label', {}, 'Model'), modelSel),
      h('div', { class: 'field' }, h('label', {}, 'Project context'), projectSel),
    ),
    h('div', { class: 'chat-selects' },
      h('div', { class: 'field' }, h('label', {}, 'Finding context'), findingSel),
      h('div', { class: 'field' }, h('label', {}, 'Scan context'), scanSel),
      h('div', { class: 'field' }, h('label', {}, 'Context note'),
        h('div', { class: 'hint' }, 'Only redacted context is sent to the model.')),
    ),
  );

  const sessionsHost = h('div', { class: 'session-list' });
  const newChatBtn = h('button', {
    class: 'btn btn-primary btn-block', type: 'button', disabled: !canWrite,
    onClick: async () => {
      if (!canWrite) { toast('Viewer role cannot create chats.', 'error'); return; }
      newChatBtn.disabled = true;
      try {
        const body = {
          provider: providerSel.value || '',
          model: modelSel.value || '',
          project_id: projectSel.value || '',
          finding_id: findingSel.value || '',
          scan_id: scanSel.value || '',
        };
        const cs = await api('/api/ai/chat/sessions', { method: 'POST', body });
        toast('Chat session created.', 'success');
        location.hash = `#/chat/${encodeURIComponent(cs.id)}`;
      } catch (err) {
        newChatBtn.disabled = false;
        toast(err.message || 'Could not create chat session.', 'error');
      }
    },
  }, 'New chat');

  function renderSessions() {
    sessionsHost.replaceChildren();
    if (sessions.length === 0) {
      sessionsHost.appendChild(emptyState('No chat sessions yet. Start a new chat.', true));
      return;
    }
    for (const cs of sessions) {
      const item = h('div', {
        class: `session-item${sessionId === cs.id ? ' active' : ''}`,
        role: 'button',
        tabindex: '0',
        onClick: () => { location.hash = `#/chat/${encodeURIComponent(cs.id)}`; },
        onKeydown: (e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            location.hash = `#/chat/${encodeURIComponent(cs.id)}`;
          }
        },
      },
      h('div', { class: 'session-main' },
        h('div', { class: 'session-title' }, cs.title || 'New chat'),
        h('div', { class: 'session-meta' }, `${cs.provider || 'default provider'} / ${fmtTimestamp(cs.updated_at || cs.created_at)}`),
      ),
      canWrite ? h('button', {
        class: 'icon-btn',
        type: 'button',
        'aria-label': 'Delete chat session',
        onClick: (e) => {
          e.stopPropagation();
          confirmModal('Delete chat session', `Delete "${cs.title || 'New chat'}" and its messages?`, 'Delete', async () => {
            try {
              await api(`/api/ai/chat/sessions/${encodeURIComponent(cs.id)}`, { method: 'DELETE' });
              toast('Chat session deleted.', 'success');
              if (sessionId === cs.id) {
                location.hash = '#/chat';
              } else {
                sessions = sessions.filter((x) => x.id !== cs.id);
                renderSessions();
              }
            } catch (err) {
              toast(err.message || 'Could not delete chat session.', 'error');
            }
          });
        },
      }, 'x') : null,
      );
      sessionsHost.appendChild(item);
    }
  }

  const sessionTitle = h('div', { class: 'card-title' }, 'Chat');
  const sessionMeta = h('div', { class: 'card-subtitle' }, 'Select a session or create a new chat.');
  const threadHost = h('div', { class: 'chat-thread' });
  const chatError = h('div', { class: 'alert alert-danger', hidden: true, role: 'alert' });
  const composerInput = h('textarea', {
    placeholder: 'Ask about a finding, scan, or remediation',
    'aria-label': 'Message',
    disabled: !canWrite,
  });
  const sendBtn = h('button', { class: 'btn btn-primary', type: 'submit', disabled: !canWrite }, 'Send');
  const composer = h('form', {
    class: 'chat-composer',
    onSubmit: async (e) => {
      e.preventDefault();
      if (!sessionId) { toast('Select or create a chat session first.', 'error'); return; }
      const content = composerInput.value.trim();
      if (!content) { toast('Message content is required.', 'error'); return; }
      chatError.hidden = true;
      sendBtn.disabled = true;
      composerInput.disabled = true;
      try {
        const res = await api(`/api/ai/chat/sessions/${encodeURIComponent(sessionId)}/messages`, {
          method: 'POST',
          body: { content, stream: false },
        });
        composerInput.value = '';
        appendMessage(res.user_message || { role: 'user', content });
        appendMessage(res.message || { role: 'assistant', content: '' });
        threadHost.scrollTop = threadHost.scrollHeight;
        const sessData = await api('/api/ai/chat/sessions').catch(() => null);
        if (sessData && ctx.alive()) {
          sessions = sessData.sessions || sessions;
          renderSessions();
        }
      } catch (err) {
        chatError.textContent = err.message || 'AI request failed.';
        chatError.hidden = false;
      } finally {
        sendBtn.disabled = !canWrite;
        composerInput.disabled = !canWrite;
      }
    },
  },
  h('div', { class: 'chat-composer-row' }, composerInput, sendBtn),
  );

  function appendMessage(msg) {
    const role = msg.role === 'assistant' ? 'assistant' : 'user';
    const node = h('div', { class: `msg ${role}` },
      h('div', { class: 'msg-role' }, role === 'assistant' ? 'Assistant' : 'You'),
      h('div', {}, msg.content || ''),
    );
    threadHost.appendChild(node);
  }

  const redactionNotice = h('div', { class: 'alert alert-info' },
    'Secrets and sensitive values are redacted before any AI request. Source data leaves this machine only when an admin enables external providers and approves data sharing.');

  let sessionData = null;
  let messages = [];
  if (sessionId) {
    try {
      const data = await api(`/api/ai/chat/sessions/${encodeURIComponent(sessionId)}`);
      if (!ctx.alive()) return;
      sessionData = data.session;
      messages = data.messages || [];
    } catch (err) {
      if (!ctx.alive()) return;
      sessionTitle.textContent = 'Chat';
      sessionMeta.textContent = err.message || 'Chat session not found.';
      threadHost.replaceChildren(errorState(err.message || 'Chat session not found.'));
    }
  }
  if (sessionData) {
    sessionTitle.textContent = sessionData.title || 'New chat';
    const ctxParts = [];
    if (sessionData.project_id) ctxParts.push(`project ${sessionData.project_id}`);
    if (sessionData.finding_id) ctxParts.push(`finding ${sessionData.finding_id}`);
    if (sessionData.scan_id) ctxParts.push(`scan ${sessionData.scan_id}`);
    sessionMeta.textContent = `${sessionData.provider || 'default provider'} / ${sessionData.model || 'default model'} / ${ctxParts.length ? ctxParts.join(', ') : 'no context'}`;
    if (messages.length === 0) {
      threadHost.replaceChildren(emptyState('No messages yet. Send a question to the configured provider.'));
    } else {
      threadHost.replaceChildren();
      for (const m of messages) appendMessage(m);
    }
  } else if (sessionId) {
    if (!threadHost.childNodes.length) threadHost.replaceChildren(errorState('Chat session not found.'));
  } else {
    threadHost.replaceChildren(emptyState('No chat selected. Select a session or start a new chat.'));
  }

  renderSessions();

  const sessionsPanel = h('div', { class: 'panel' },
    h('div', { class: 'card-header' },
      h('div', { class: 'card-title' }, 'Sessions'),
      h('span', { class: 'hint' }, `${fmtInt(sessions.length)} total`),
    ),
    h('div', { class: 'stack-sm' }, newChatBtn, sessionsHost),
  );

  const chatPanel = h('div', { class: 'panel chat-main' },
    h('div', { class: 'card-header' },
      h('div', {}, sessionTitle, sessionMeta),
    ),
    availabilityBanner ? availabilityBanner : null,
    redactionNotice,
    threadHost,
    chatError,
    composer,
  );

  root.replaceChildren(
    pageHeader('AI chat', 'Ask the configured provider about findings, scans, and remediation. Replies come from the provider and are never fabricated.'),
    aiWarningBanner(),
    h('div', { class: 'stack' }, controls, h('div', { class: 'chat-layout' }, sessionsPanel, chatPanel)),
  );
}

export async function renderAnalysis(root, ctx) {
  ctx.setTitle('AI analysis');
  const [providersData, scansData, auditsData, benchData] = await Promise.all([
    api('/api/ai/providers'),
    api('/api/scans?limit=30'),
    api('/api/ai/audits?limit=200').catch(() => ({ audits: [] })),
    api('/api/ai/benchmarks?limit=10').catch(() => ({ evaluations: [] })),
  ]);
  if (!ctx.alive()) return;
  const providers = providersData.providers || [];
  const aiMode = providersData.ai_mode || {};
  const scans = scansData.scans || [];
  const audits = auditsData.audits || [];
  const aiTotals = auditsData.totals || { calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, cost_usd: 0, models: [] };
  const evals = benchData.evaluations || [];
  const investigations = await Promise.all(scans.map(async (sc) => {
    try {
      const inv = await api(`/api/investigations/${encodeURIComponent(sc.id)}`);
      return inv ? { scan: sc, inv } : null;
    } catch {
      return null;
    }
  }));
  if (!ctx.alive()) return;
  const items = investigations.filter(Boolean);

  const modeItems = [
    { label: 'AI available', value: aiMode.available ? 'Yes' : 'No' },
    { label: 'Default provider', value: aiMode.default_provider || 'n/a' },
    { label: 'Default model', value: aiMode.default_model || 'n/a' },
    { label: 'External providers', value: aiMode.external_enabled ? 'Enabled' : 'Disabled' },
    { label: 'Data sharing approved', value: aiMode.data_sharing_approved ? 'Yes' : 'No' },
    { label: 'Usable providers', value: (aiMode.providers || []).join(', ') || 'none' },
    { label: 'Model benchmark', value: aiMode.model_qualified ? `Qualified${aiMode.model_eval ? ` (precision ${Math.round((aiMode.model_eval.precision || 0) * 100)}%, false rejections ${Math.round((aiMode.model_eval.false_reject_rate || 0) * 100)}%)` : ''}` : 'Not qualified: suggestion-only' },
  ];

  const providerTable = providers.length === 0
    ? emptyState('No AI providers configured. Add one in Settings.', true)
    : (() => {
      const thead = h('thead', {}, h('tr', {},
        h('th', {}, 'Provider'), h('th', {}, 'Type'), h('th', {}, 'Model'),
        h('th', {}, 'External'), h('th', {}, 'Usable'), h('th', {}, 'Status'),
      ));
      const tbody = h('tbody', {}, providers.map((p) => h('tr', {},
        h('td', {}, p.name),
        h('td', {}, p.type || 'n/a'),
        h('td', {}, p.model || 'n/a'),
        h('td', {}, p.external ? 'Yes' : 'No'),
        h('td', {}, p.usable ? 'Yes' : 'No'),
        h('td', {},
          p.usable
            ? h('span', { class: 'chip status-confirmed' }, 'Usable')
            : h('span', { class: 'chip status-rejected' }, p.blocked_reason || 'Unavailable'),
        ),
      )));
      return h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
    })();

  const providerSection = card('Provider status', h('div', { class: 'stack' },
    aiMode.available ? null : h('div', { class: 'alert alert-warning' }, 'AI unavailable: configure a provider in Settings'),
    h('div', { class: 'meta-grid' }, modeItems.map((m) => h('div', { class: 'meta-item' },
      h('div', { class: 'meta-label' }, m.label),
      h('div', { class: 'meta-value' }, m.value),
    ))),
    providerTable,
    h('div', { class: 'btn-row' }, h('a', { class: 'btn btn-secondary btn-small', href: '#/settings' }, 'Open settings')),
  ));

  const invCards = [];
  if (items.length === 0) {
    invCards.push(emptyState('No investigations recorded yet. Run a scan with findings that need investigation.'));
  } else {
    for (const { scan, inv } of items) {
      const hypotheses = Array.isArray(inv.hypotheses) ? inv.hypotheses : [];
      const tasks = Array.isArray(inv.tasks) ? inv.tasks : [];
      const questions = Array.isArray(inv.questions) ? inv.questions : [];
      const body = h('div', { class: 'stack' },
        h('div', { class: 'meta-grid' },
          h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Scan'),
            h('div', { class: 'meta-value' }, h('a', { href: `#/scans/${encodeURIComponent(scan.id)}` }, scan.id))),
          h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Status'),
            h('div', { class: 'meta-value' }, inv.status || 'n/a')),
          h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Budget'),
            h('div', { class: 'meta-value' }, `${fmtInt(inv.used ?? 0)} / ${fmtInt(inv.budget ?? 0)}`)),
          h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Provider'),
            h('div', { class: 'meta-value' }, inv.provider || 'n/a')),
        ),
        inv.summary ? h('p', { class: 'secondary break' }, inv.summary) : null,
        hypotheses.length ? h('div', {},
          h('div', { class: 'section-label' }, 'Hypotheses'),
          h('ul', { class: 'plain-list' }, hypotheses.map((hyp) => h('li', {},
            h('div', { class: 'chip-row' },
              h('span', { class: 'chip plain' }, hyp.status || 'open'),
              h('span', { class: 'cell-main break' }, hyp.statement || ''),
              hyp.finding_id ? h('a', { class: 'chip plain', href: `#/findings/${encodeURIComponent(hyp.finding_id)}` }, hyp.finding_id) : null,
            ),
            hyp.reason ? h('div', { class: 'cell-sub break' }, hyp.reason) : null,
            Array.isArray(hyp.evidence) && hyp.evidence.length
              ? h('ul', { class: 'plain-list' }, hyp.evidence.map((ev) => h('li', { class: 'cell-sub break' }, String(ev))))
              : null,
          ))),
        ) : null,
        tasks.length ? h('div', {},
          h('div', { class: 'section-label' }, 'Tasks'),
          h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
            h('thead', {}, h('tr', {},
              h('th', {}, 'Kind'), h('th', {}, 'Target'), h('th', {}, 'Status'), h('th', {}, 'Result'), h('th', {}, 'Finding'),
            )),
            h('tbody', {}, tasks.map((t) => h('tr', {},
              h('td', {}, t.kind || 'n/a'),
              h('td', {}, h('span', { class: 'mono break' }, t.target || 'n/a')),
              h('td', {}, t.status || 'n/a'),
              h('td', {}, h('span', { class: 'break' }, truncate(t.result || 'n/a', 120))),
              h('td', {}, t.finding_id ? h('a', { href: `#/findings/${encodeURIComponent(t.finding_id)}` }, t.finding_id) : 'n/a'),
            ))),
          )),
        ) : null,
        questions.length ? h('div', {},
          h('div', { class: 'section-label' }, 'Unresolved questions'),
          h('ul', { class: 'plain-list' }, questions.map((q) => h('li', { class: 'break' }, String(q)))),
        ) : null,
      );
      invCards.push(card(`Investigation / ${scan.id}`, body, {
        subtitle: `${labelStatus(scan.status)} / ${(scan.types || []).map((t) => labelEngine(t)).join(', ')}`,
      }));
    }
  }

  const auditTable = audits.length === 0
    ? emptyState('No AI calls recorded.', true)
    : (() => {
      const thead = h('thead', {}, h('tr', {},
        h('th', {}, 'Time'), h('th', {}, 'Provider'), h('th', {}, 'Model'), h('th', {}, 'Task'),
        h('th', { class: 'num' }, 'Prompt'), h('th', { class: 'num' }, 'Completion'),
        h('th', { class: 'num' }, 'Cost USD'), h('th', { class: 'num' }, 'Redactions'),
        h('th', { class: 'num' }, 'Duration'), h('th', {}, 'External'), h('th', {}, 'Error'),
      ));
      const tbody = h('tbody', {}, audits.map((a) => h('tr', {},
        h('td', { class: 'nowrap' }, fmtTimestamp(a.timestamp)),
        h('td', {}, a.provider || 'n/a'),
        h('td', {}, a.model || 'n/a'),
        h('td', {}, a.task || 'n/a'),
        h('td', { class: 'num' }, fmtInt(a.prompt_tokens ?? 0)),
        h('td', { class: 'num' }, fmtInt(a.completion_tokens ?? 0)),
        h('td', { class: 'num' }, Number(a.cost_usd || 0).toFixed(4)),
        h('td', { class: 'num' }, fmtInt(a.redactions ?? 0)),
        h('td', { class: 'num' }, fmtDurationMs(a.duration_ms ?? 0)),
        h('td', {}, a.external ? 'Yes' : 'No'),
        h('td', {}, a.error ? h('span', { class: 'break', title: a.error }, truncate(a.error, 60)) : '-'),
      )));
      return h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
    })();

  const usageCell = (label, value, sub) => h('div', { class: 'ai-usage-cell' },
    h('span', { class: 'ai-usage-label' }, label),
    h('strong', { class: 'ai-usage-value', title: fmtInt(value) }, fmtTokens(value)),
    sub ? h('span', { class: 'ai-usage-sub' }, sub) : null);
  const totalUsageCard = card('Total AI token usage', h('div', { class: 'ai-usage-grid' },
    usageCell('Total tokens', aiTotals.total_tokens || 0, `${fmtInt(aiTotals.calls || 0)} calls overall`),
    usageCell('Prompt tokens', aiTotals.prompt_tokens || 0, 'input'),
    usageCell('Completion tokens', aiTotals.completion_tokens || 0, 'output'),
    h('div', { class: 'ai-usage-cell' },
      h('span', { class: 'ai-usage-label' }, 'Cost'),
      h('strong', { class: 'ai-usage-value' }, `$${Number(aiTotals.cost_usd || 0).toFixed(4)}`),
      h('span', { class: 'ai-usage-sub' }, (aiTotals.models || []).join(', ') || 'n/a')),
  ), { subtitle: 'Across all scans, chat, benchmarks and AI assistance' });

  const providerInput = h('input', { type: 'text', value: aiMode.default_provider || '', placeholder: 'provider name' });
  const suggestModel = (aiMode.default_provider === 'opencode-go') ? 'mimo-v2.6-flash' : '';
  const modelInput = h('input', { type: 'text', value: suggestModel, placeholder: `small model name (default ${aiMode.default_model || 'provider model'})` });
  const benchStatus = h('div', { class: 'hint' }, aiMode.model_qualified
    ? `Current model ${aiMode.default_model || ''} is qualified. Re-run with a different model to qualify it too.`
    : `Current model ${aiMode.default_model || ''} is not qualified, so AI findings are suggestions only. Use a small model here to avoid burning your main model quota.`);
  const benchResult = h('div', { class: 'stack' });
  const benchBtn = h('button', { class: 'btn', type: 'button' }, 'Run benchmark');
  benchBtn.addEventListener('click', async () => {
    benchBtn.disabled = true;
    const old = benchBtn.textContent;
    benchBtn.textContent = 'Running benchmark...';
    benchStatus.textContent = 'Running benchmark on the fixed AI review fixtures. This makes several small model calls and can take a minute.';
    try {
      const res = await api('/api/ai/benchmarks', { method: 'POST', body: { provider: providerInput.value.trim(), model: modelInput.value.trim() } });
      const ev = res.evaluation || {};
      benchStatus.textContent = ev.passed ? 'Benchmark passed: this model is qualified for automatic validation, rejection and duplicate merging.' : 'Benchmark failed: this model stays suggestion-only and cannot auto-reject or merge findings.';
      const pct = (v) => `${Math.round((Number(v) || 0) * 100)}%`;
      const cell = (label, value, sub) => h('div', { class: 'ai-usage-cell' },
        h('span', { class: 'ai-usage-label' }, label),
        h('strong', { class: 'ai-usage-value' }, value),
        sub ? h('span', { class: 'ai-usage-sub' }, sub) : null);
      benchResult.replaceChildren(h('div', { class: 'ai-usage-grid' },
        cell('Result', ev.passed ? 'Qualified' : 'Not qualified', `${ev.provider || ''} / ${ev.model || ''}`),
        cell('Recall', pct(ev.recall), `${ev.true_positives ?? 0}/${ev.expected_total ?? 0} planted issues`),
        cell('Precision', pct(ev.precision), 'AI candidates matched'),
        cell('False rejections', pct(ev.false_reject_rate), 'true positives rejected'),
        cell('Safe false positives', String(ev.safe_false_positives ?? 0), 'in safe fixture'),
        cell('Fix quality', pct(ev.fix_quality), `${ev.duplicates_merged ?? 0} duplicates merged`),
      ), ev.notes ? h('div', { class: 'hint break' }, ev.notes) : null);
      if (!res.warnings || res.warnings.length === 0) toast('Benchmark finished', 'success');
    } catch (err) {
      benchStatus.textContent = `Benchmark failed: ${err.message || err}`;
      toast('Benchmark failed', 'error');
    } finally {
      benchBtn.disabled = false;
      benchBtn.textContent = old;
    }
  });
  const evalRows = evals.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {},
      h('th', {}, 'Time'), h('th', {}, 'Model'), h('th', {}, 'Result'),
      h('th', { class: 'num' }, 'Recall'), h('th', { class: 'num' }, 'Precision'),
      h('th', { class: 'num' }, 'False rejections'), h('th', { class: 'num' }, 'Calls'))),
    h('tbody', {}, evals.map((ev) => h('tr', {},
      h('td', { class: 'nowrap' }, fmtTimestamp(ev.evaluated_at)),
      h('td', {}, h('div', {}, ev.model || 'n/a'), h('div', { class: 'hint' }, ev.provider || '')),
      h('td', {}, ev.passed ? h('span', { class: 'chip ok' }, 'Qualified') : h('span', { class: 'chip warn' }, 'Suggestion only')),
      h('td', { class: 'num' }, `${Math.round((ev.recall || 0) * 100)}%`),
      h('td', { class: 'num' }, `${Math.round((ev.precision || 0) * 100)}%`),
      h('td', { class: 'num' }, `${Math.round((ev.false_reject_rate || 0) * 100)}%`),
      h('td', { class: 'num' }, fmtInt(ev.calls || 0)),
    ))))) : emptyState('No model benchmarks yet. Run one with a small model to qualify it for automatic validation.', true);
  const benchCard = card('Model benchmark and quality gate', h('div', { class: 'stack' },
    h('div', { class: 'hint' }, 'A model must pass the fixed 5-vulnerability benchmark (recall at least 50%, precision at least 70%, false rejections at most 20%, no false positives on the safe fixture, fix quality at least 60%) before it can automatically reject findings or merge duplicates. Unqualified models only produce unverified AI suggestions.'),
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', {}, 'Provider'), providerInput),
      h('div', { class: 'field' }, h('label', {}, 'Model'), modelInput),
      h('div', { class: 'field' }, h('label', {}, ' '), benchBtn)),
    benchStatus, benchResult,
    h('div', { class: 'hint' }, 'Recent evaluations'),
    evalRows,
  ), { subtitle: aiMode.model_qualified ? 'Current default model: qualified' : 'Current default model: suggestion-only' });

  root.replaceChildren(
    aiWarningBanner(),
    pageHeader('AI analysis', 'Investigation state per scan, AI token usage, audit log, and provider availability.', [
      h('button', { class: 'btn btn-secondary', type: 'button', onClick: () => ctx.refresh() }, 'Refresh'),
    ]),
    h('div', { class: 'stack' },
      totalUsageCard,
      benchCard,
      providerSection,
      card('Investigations', h('div', { class: 'stack' }, invCards), { subtitle: `${fmtInt(items.length)} investigations` }),
      card('AI audit log', auditTable, { subtitle: `${fmtInt(audits.length)} entries` }),
    ),
  );
}

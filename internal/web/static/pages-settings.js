import {
  api, h, pageHeader, card, emptyState, errorState, loadingState, selectEl, toast,
  confirmModal, copyText, fmtTimestamp, fmtInt, aiWarningBanner,
} from './common.js';

function formField(id, labelText, control, hint) {
  const box = h('div', { class: 'field' },
    h('label', { for: id }, labelText),
    control,
  );
  if (hint) box.appendChild(h('div', { class: 'hint' }, hint));
  return box;
}

function checkboxField(id, labelText, control, hint) {
  const box = h('div', { class: 'field' },
    h('label', { class: 'checkbox-row', for: id }, control, h('span', {}, labelText)),
  );
  if (hint) box.appendChild(h('div', { class: 'hint' }, hint));
  return box;
}

function numberOrUndefined(input) {
  const raw = String(input.value ?? '').trim();
  if (raw === '') return undefined;
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function renderAiProvidersSection(settings, providersData, isAdmin) {
  const ai = settings.ai || {};
  const configProviders = ai.providers || {};
  const providerInfos = new Map((providersData.providers || []).map((p) => [p.name, p]));
  const providerNames = Object.keys(configProviders).sort();

  const externalCheck = h('input', {
    type: 'checkbox', id: 'ai-external-enabled', checked: Boolean(ai.external_providers_enabled), disabled: !isAdmin,
  });
  const sharingCheck = h('input', {
    type: 'checkbox', id: 'ai-data-sharing', checked: Boolean(ai.data_sharing_approved), disabled: !isAdmin,
  });
  const defaultOptions = providerNames.length
    ? providerNames.map((n) => ({ value: n, label: n }))
    : [{ value: '', label: 'No providers' }];
  if (ai.default_provider && !providerNames.includes(ai.default_provider)) {
    defaultOptions.push({ value: ai.default_provider, label: ai.default_provider });
  }
  const defaultSel = selectEl(defaultOptions, ai.default_provider || '', null, {
    id: 'ai-default-provider', 'aria-label': 'Default provider', disabled: !isAdmin,
  });

  const providerEntries = [];
  const providersHost = h('div', { class: 'provider-list' });
  let newIndex = 0;

  function addProviderCard(entry) {
    const idx = newIndex++;
    const nameInput = entry.nameInput || h('input', {
      type: 'text', id: `provider-name-${idx}`, value: entry.name || '',
      placeholder: 'Provider name', disabled: !isAdmin,
    });
    if (!entry.isNew) {
      nameInput.dataset.name = entry.name;
      nameInput.readOnly = true;
    }
    const typeSel = selectEl([
      { value: 'ollama', label: 'Ollama' },
      { value: 'openai_compatible', label: 'OpenAI compatible (local)' },
      { value: 'external_openai', label: 'External OpenAI compatible' },
      { value: 'external_anthropic', label: 'External Anthropic' },
    ], entry.type || 'ollama', null, {
      id: `provider-type-${idx}`, 'aria-label': 'Provider type', disabled: !isAdmin,
    });
    const baseInput = h('input', {
      type: 'url', id: `provider-base-${idx}`, value: entry.base_url || '',
      placeholder: 'http://127.0.0.1:11434', disabled: !isAdmin,
    });
    const modelInput = h('input', {
      type: 'text', id: `provider-model-${idx}`, value: entry.model || '',
      placeholder: 'Model name', disabled: !isAdmin,
    });
    const fastInput = h('input', {
      type: 'text', id: `provider-fast-${idx}`, value: entry.fast_model || '',
      placeholder: 'Fast model name', disabled: !isAdmin,
    });
    const envInput = h('input', {
      type: 'text', id: `provider-env-${idx}`, value: '',
      placeholder: 'Environment variable name (optional)', disabled: !isAdmin,
    });
    const externalCheck = h('input', {
      type: 'checkbox', id: `provider-external-${idx}`,
      checked: Boolean(entry.external || String(entry.type || '').startsWith('external')),
      disabled: !isAdmin,
    });
    const maxCtxInput = h('input', {
      type: 'number', id: `provider-maxctx-${idx}`, min: '0',
      value: entry.max_context ?? '', disabled: !isAdmin,
    });
    const timeoutInput = h('input', {
      type: 'number', id: `provider-timeout-${idx}`, min: '0',
      value: entry.timeout_sec ?? '', disabled: !isAdmin,
    });
    const costInInput = h('input', {
      type: 'number', id: `provider-cost-in-${idx}`, min: '0', step: '0.0001',
      value: entry.input_cost_per_1m ?? '', disabled: !isAdmin,
    });
    const costOutInput = h('input', {
      type: 'number', id: `provider-cost-out-${idx}`, min: '0', step: '0.0001',
      value: entry.output_cost_per_1m ?? '', disabled: !isAdmin,
    });
    const headersInput = h('input', {
      type: 'text', id: `provider-headers-${idx}`,
      value: entry.headers && Object.keys(entry.headers).length ? JSON.stringify(entry.headers) : '',
      placeholder: '{"x-opencode-session":"vulnera"}', disabled: !isAdmin,
    });

    const info = providerInfos.get(entry.name);
    const statusNode = info
      ? (info.usable
        ? h('span', { class: 'chip status-confirmed' }, 'Usable')
        : h('span', { class: 'chip status-rejected' }, info.blocked_reason || 'Blocked'))
      : h('span', { class: 'chip plain' }, entry.isNew ? 'New' : 'Configured');

    const head = h('div', { class: 'template-head' },
      h('div', {},
        h('div', { class: 'card-title' }, entry.isNew ? (entry.name || 'New provider') : entry.name),
        info ? h('div', { class: 'card-subtitle' }, `${info.type || 'provider'} / ${info.model || 'no model'}`) : null,
      ),
      h('div', { class: 'chip-row' }, statusNode),
    );

    const body = h('div', { class: 'stack-sm' },
      head,
      h('div', { class: 'form-grid' },
        formField(`provider-name-${idx}`, 'Name', nameInput),
        formField(`provider-type-${idx}`, 'Type', typeSel),
        formField(`provider-base-${idx}`, 'Base URL', baseInput),
        formField(`provider-model-${idx}`, 'Model', modelInput),
        formField(`provider-fast-${idx}`, 'Fast model', fastInput),
        formField(`provider-env-${idx}`, 'API key environment variable', envInput,
          'Redacted for security. Leave blank to keep the current value.'),
        formField(`provider-maxctx-${idx}`, 'Max context', maxCtxInput),
        formField(`provider-timeout-${idx}`, 'Timeout seconds', timeoutInput),
        formField(`provider-cost-in-${idx}`, 'Input cost per 1M tokens', costInInput),
        formField(`provider-cost-out-${idx}`, 'Output cost per 1M tokens', costOutInput),
        formField(`provider-headers-${idx}`, 'Extra headers (JSON)', headersInput,
          'Optional HTTP headers sent with provider requests. Example for OpenCode Go: {"x-opencode-session":"vulnera-scanner"}'),
        checkboxField(`provider-external-${idx}`, 'External provider', externalCheck,
          'Requires both external providers enabled and data sharing approved.'),
      ),
    );
    const cardEl = h('div', { class: 'provider-card' }, body);
    providersHost.appendChild(cardEl);
    const ref = {
      isNew: Boolean(entry.isNew), name: entry.name || '',
      nameInput, typeSel, baseInput, modelInput, fastInput, envInput,
      externalCheck, maxCtxInput, timeoutInput, costInInput, costOutInput, headersInput,
    };
    providerEntries.push(ref);
    return ref;
  }

  for (const name of providerNames) {
    addProviderCard({ name, ...configProviders[name], isNew: false });
  }

  const addBtn = h('button', {
    class: 'btn btn-secondary btn-small', type: 'button', disabled: !isAdmin,
    onClick: () => addProviderCard({ isNew: true, name: '', type: 'openai_compatible' }),
  }, 'Add provider');

  const saveError = h('div', { class: 'form-error', role: 'alert', hidden: true });
  const saveBtn = h('button', {
    class: 'btn btn-primary', type: 'submit', disabled: !isAdmin,
  }, 'Save AI settings');
  const form = h('form', {
    class: 'stack',
    onSubmit: async (e) => {
      e.preventDefault();
      saveError.hidden = true;
      const providersPayload = {};
      for (const entry of providerEntries) {
        const name = (entry.isNew ? entry.nameInput.value : (entry.nameInput.dataset.name || entry.name)).trim();
        if (!name) {
          saveError.textContent = 'Every provider card needs a name.';
          saveError.hidden = false;
          return;
        }
        const payload = {
          type: entry.typeSel.value,
          base_url: entry.baseInput.value.trim(),
          model: entry.modelInput.value.trim(),
          fast_model: entry.fastInput.value.trim(),
          external: entry.externalCheck.checked,
        };
        const maxCtx = numberOrUndefined(entry.maxCtxInput);
        if (maxCtx !== undefined) payload.max_context = maxCtx;
        const timeout = numberOrUndefined(entry.timeoutInput);
        if (timeout !== undefined) payload.timeout_sec = timeout;
        const costIn = numberOrUndefined(entry.costInInput);
        if (costIn !== undefined) payload.input_cost_per_1m = costIn;
        const costOut = numberOrUndefined(entry.costOutInput);
        if (costOut !== undefined) payload.output_cost_per_1m = costOut;
        const envName = entry.envInput.value.trim();
        if (envName) payload.api_key_env = envName;
        const headersText = entry.headersInput ? entry.headersInput.value.trim() : '';
        if (headersText) {
          let parsed;
          try {
            parsed = JSON.parse(headersText);
          } catch {
            saveError.textContent = `Provider ${name}: extra headers must be a valid JSON object.`;
            saveError.hidden = false;
            return;
          }
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            saveError.textContent = `Provider ${name}: extra headers must be a JSON object of header names to values.`;
            saveError.hidden = false;
            return;
          }
          payload.headers = parsed;
        }
        providersPayload[name] = payload;
      }
      const prevExternal = Boolean(ai.external_providers_enabled);
      const prevSharing = Boolean(ai.data_sharing_approved);
      const enablingExternal = (externalCheck.checked && !prevExternal) || (sharingCheck.checked && !prevSharing);
      const doSave = async () => {
        saveBtn.disabled = true;
        try {
          await api('/api/settings', {
            method: 'PUT',
            body: {
              ai: {
                external_providers_enabled: externalCheck.checked,
                data_sharing_approved: sharingCheck.checked,
                default_provider: defaultSel.value,
                providers: providersPayload,
              },
            },
          });
          toast('AI settings saved.', 'success');
          ctxRefresh();
        } catch (err) {
          saveBtn.disabled = false;
          saveError.textContent = err.message || 'Could not save AI settings.';
          saveError.hidden = false;
          toast(err.message || 'Could not save AI settings.', 'error');
        }
      };
      if (enablingExternal) {
        confirmModal(
          'Allow external AI data flow',
          'Enabling external providers or data sharing permits redacted source snippets and findings to leave this machine for configured external AI providers. Local providers are unaffected. Save these settings?',
          'Allow and save',
          doSave,
        );
        return;
      }
      await doSave();
    },
  },
  h('div', { class: 'grid-2' },
    checkboxField('ai-external-enabled', 'Enable external providers', externalCheck,
      'External providers stay disabled unless both this and data sharing approval are enabled.'),
    checkboxField('ai-data-sharing', 'Approve data sharing', sharingCheck,
      'Required together with external providers before any source data leaves this machine.'),
  ),
  h('div', { class: 'field' },
    h('label', { for: 'ai-default-provider' }, 'Default provider'),
    defaultSel,
  ),
  h('div', { class: 'section-label' }, 'Providers'),
  providersHost,
  h('div', { class: 'btn-row' }, addBtn),
  saveError,
  h('div', { class: 'btn-row' }, saveBtn,
    !isAdmin ? h('span', { class: 'hint' }, 'Changing AI settings requires the admin role.') : null),
  );
  let ctxRefresh = () => {};
  return {
    node: form,
    setRefresh(fn) { ctxRefresh = fn; },
  };
}

function renderKeysSection(ctx, initialKeys) {
  if (!ctx.isAdmin()) {
    return h('div', { class: 'stack-sm' },
      emptyState('Provider key management requires the admin role.', true));
  }
  const listHost = h('div', {});
  async function refresh() {
    try {
      const data = await api('/api/keys');
      if (!ctx.alive()) return;
      renderList(data.keys || []);
    } catch (err) {
      listHost.replaceChildren(errorState(err.message || 'Could not load keys.', refresh));
    }
  }
  function renderList(keys) {
    if (keys.length === 0) {
      listHost.replaceChildren(emptyState('No provider keys stored yet.', true));
      return;
    }
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Provider'),
      h('th', {}, 'Label'),
      h('th', {}, 'Owner'),
      h('th', {}, 'Last 4'),
      h('th', {}, 'Created'),
      h('th', {}, 'Last used'),
      h('th', {}, 'Actions'),
    ));
    const tbody = h('tbody', {}, keys.map((k) => {
      const testBtn = h('button', {
        class: 'btn btn-secondary btn-small', type: 'button',
        onClick: async () => {
          testBtn.disabled = true;
          try {
            const res = await api(`/api/keys/${encodeURIComponent(k.id)}/test`, { method: 'POST' });
            const models = Array.isArray(res.models) && res.models.length ? ` Models: ${res.models.join(', ')}.` : '';
            toast(`Key for ${k.provider} reachable.${models}`, 'success');
          } catch (err) {
            toast(err.message || 'Key test failed.', 'error');
          } finally {
            testBtn.disabled = false;
          }
        },
      }, 'Test');
      const delBtn = h('button', {
        class: 'btn btn-danger btn-small', type: 'button',
        onClick: () => {
          confirmModal('Delete provider key', `Delete key ending in ${k.last4 || '****'} for ${k.provider}?`, 'Delete key', async () => {
            try {
              await api(`/api/keys/${encodeURIComponent(k.id)}`, { method: 'DELETE' });
              toast('Key deleted.', 'success');
              await refresh();
            } catch (err) {
              toast(err.message || 'Could not delete key.', 'error');
            }
          });
        },
      }, 'Delete');
      return h('tr', {},
        h('td', {}, k.provider || 'n/a'),
        h('td', {}, k.label || '-'),
        h('td', {}, k.owner || 'workspace'),
        h('td', { class: 'mono' }, k.last4 ? `****${k.last4}` : '****'),
        h('td', { class: 'nowrap' }, fmtTimestamp(k.created_at)),
        h('td', { class: 'nowrap' }, k.last_used_at ? fmtTimestamp(k.last_used_at) : 'Never'),
        h('td', {}, h('div', { class: 'btn-row' }, testBtn, delBtn)),
      );
    }));
    listHost.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody)));
  }

  const providerInput = h('input', {
    type: 'text', id: 'key-provider', placeholder: 'local-openai', autocomplete: 'off',
  });
  const labelInput = h('input', {
    type: 'text', id: 'key-label', placeholder: 'Production key', autocomplete: 'off',
  });
  const keyInput = h('input', {
    type: 'password', id: 'key-value', placeholder: 'Write-only secret value', autocomplete: 'new-password',
  });
  const errBox = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const addBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Add key');
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      if (!providerInput.value.trim() || !keyInput.value.trim()) {
        errBox.textContent = 'Provider and key value are required.';
        errBox.hidden = false;
        return;
      }
      addBtn.disabled = true;
      try {
        await api('/api/keys', {
          method: 'POST',
          body: {
            provider: providerInput.value.trim(),
            label: labelInput.value.trim(),
            key: keyInput.value.trim(),
          },
        });
        toast('Key added. Only metadata is shown from now on.', 'success');
        keyInput.value = '';
        labelInput.value = '';
        await refresh();
      } catch (err) {
        errBox.textContent = err.message || 'Could not add key.';
        errBox.hidden = false;
        toast(err.message || 'Could not add key.', 'error');
      } finally {
        addBtn.disabled = false;
      }
    },
  },
  formField('key-provider', 'Provider', providerInput, 'Use the provider name from AI settings.'),
  formField('key-label', 'Label', labelInput),
  formField('key-value', 'Key value', keyInput, 'Write-only. The key is encrypted at rest and never returned by the API.'),
  errBox,
  h('div', { class: 'btn-row full' }, addBtn),
  );

  renderList(initialKeys || []);
  return h('div', { class: 'stack' }, form, listHost);
}

function renderTokensSection(ctx, initialTokens) {
  const listHost = h('div', {});
  const revealHost = h('div', {});

  function renderList(tokens) {
    if (tokens.length === 0) {
      listHost.replaceChildren(emptyState('No personal access tokens yet.', true));
      return;
    }
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Name'),
      h('th', {}, 'Prefix'),
      h('th', {}, 'Created'),
      h('th', {}, 'Last used'),
      h('th', {}, 'Expires'),
      h('th', {}, 'Actions'),
    ));
    const tbody = h('tbody', {}, tokens.map((t) => h('tr', {},
      h('td', {}, t.name || 'token'),
      h('td', {}, h('span', { class: 'mono' }, t.prefix ? `${t.prefix}...` : 'n/a')),
      h('td', { class: 'nowrap' }, fmtTimestamp(t.created_at)),
      h('td', { class: 'nowrap' }, t.last_used_at ? fmtTimestamp(t.last_used_at) : 'Never'),
      h('td', { class: 'nowrap' }, t.expires_at ? fmtTimestamp(t.expires_at) : 'Never'),
      h('td', {}, h('button', {
        class: 'btn btn-danger btn-small', type: 'button',
        onClick: () => {
          confirmModal('Delete token', `Delete personal access token "${t.name || t.id}"?`, 'Delete token', async () => {
            try {
              await api(`/api/tokens/${encodeURIComponent(t.id)}`, { method: 'DELETE' });
              toast('Token deleted.', 'success');
              const data = await api('/api/tokens').catch(() => null);
              if (data && ctx.alive()) renderList(data.tokens || []);
            } catch (err) {
              toast(err.message || 'Could not delete token.', 'error');
            }
          });
        },
      }, 'Delete')),
    )));
    listHost.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody)));
  }

  const nameInput = h('input', {
    type: 'text', id: 'token-name', placeholder: 'CI token', autocomplete: 'off',
  });
  const expiresInput = h('input', {
    type: 'number', id: 'token-expires', min: '0', placeholder: '30',
  });
  const errBox = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const createBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Create token');
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      createBtn.disabled = true;
      try {
        const body = { name: nameInput.value.trim() };
        const days = numberOrUndefined(expiresInput);
        if (days !== undefined && days > 0) body.expires_in_days = days;
        const created = await api('/api/tokens', { method: 'POST', body });
        nameInput.value = '';
        expiresInput.value = '';
        const copyBtn = h('button', {
          class: 'btn btn-secondary btn-small', type: 'button',
          onClick: async () => {
            const ok = await copyText(created.token || '');
            toast(ok ? 'Token copied.' : 'Could not copy token.', ok ? 'success' : 'error');
          },
        }, 'Copy token');
        revealHost.replaceChildren(h('div', { class: 'token-reveal', role: 'status' },
          h('div', { class: 'event-action' }, 'Token created. Copy it now. It is shown only once.'),
          h('div', { class: 'token-value' }, created.token || ''),
          h('div', { class: 'btn-row' }, copyBtn),
        ));
        toast('Personal access token created.', 'success');
        const data = await api('/api/tokens').catch(() => null);
        if (data && ctx.alive()) renderList(data.tokens || []);
      } catch (err) {
        errBox.textContent = err.message || 'Could not create token.';
        errBox.hidden = false;
        toast(err.message || 'Could not create token.', 'error');
      } finally {
        createBtn.disabled = false;
      }
    },
  },
  formField('token-name', 'Token name', nameInput),
  formField('token-expires', 'Expires in days', expiresInput, 'Leave blank for no expiry.'),
  errBox,
  h('div', { class: 'btn-row full' }, createBtn),
  );

  renderList(initialTokens || []);
  return h('div', { class: 'stack' }, revealHost, form, listHost);
}

function renderBrandingSection(settings, isAdmin) {
  const branding = settings.branding || {};
  const orgInput = h('input', {
    type: 'text', id: 'branding-org', value: branding.org || '', placeholder: 'Organization name', disabled: !isAdmin,
  });
  const colorValue = /^#[0-9a-fA-F]{6}$/.test(String(branding.color || '')) ? branding.color : '#4F8CFF';
  const colorInput = h('input', {
    type: 'color', id: 'branding-color', value: colorValue, disabled: !isAdmin,
  });
  const errBox = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit', disabled: !isAdmin }, 'Save branding');
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      saveBtn.disabled = true;
      try {
        await api('/api/settings', {
          method: 'PUT',
          body: { branding: { org: orgInput.value.trim(), color: colorInput.value } },
        });
        toast('Branding saved.', 'success');
      } catch (err) {
        errBox.textContent = err.message || 'Could not save branding.';
        errBox.hidden = false;
        toast(err.message || 'Could not save branding.', 'error');
      } finally {
        saveBtn.disabled = !isAdmin;
      }
    },
  },
  formField('branding-org', 'Organization name', orgInput, 'Used in report headers and templates.'),
  formField('branding-color', 'Brand color', colorInput, 'Hex color used by reports that accept branding.'),
  errBox,
  h('div', { class: 'btn-row full' }, saveBtn),
  );
  return form;
}

function renderScanDefaultsSection(settings, isAdmin) {
  const scan = settings.scan || {};
  const concurrencyInput = h('input', {
    type: 'number', id: 'scan-concurrency', min: '1', value: scan.concurrency ?? '', disabled: !isAdmin,
  });
  const maxBytesInput = h('input', {
    type: 'number', id: 'scan-max-bytes', min: '1', value: scan.max_file_bytes ?? '', disabled: !isAdmin,
  });
  const intensitySel = selectEl([
    { value: 'light', label: 'Light' },
    { value: 'standard', label: 'Standard' },
    { value: 'thorough', label: 'Thorough' },
  ], scan.intensity || 'standard', null, { id: 'scan-intensity', disabled: !isAdmin });
  const maxReqInput = h('input', {
    type: 'number', id: 'scan-max-req', min: '0', value: scan.max_requests ?? '', disabled: !isAdmin,
  });
  const timeoutInput = h('input', {
    type: 'number', id: 'scan-timeout', min: '0', value: scan.timeout_sec ?? '', disabled: !isAdmin,
  });
  const failOnSel = selectEl([
    { value: 'critical', label: 'Critical' },
    { value: 'high', label: 'High' },
    { value: 'medium', label: 'Medium' },
    { value: 'low', label: 'Low' },
    { value: 'info', label: 'Info' },
  ], scan.fail_on || 'high', null, { id: 'scan-fail-on', disabled: !isAdmin });
  const useToolsCheck = h('input', {
    type: 'checkbox', id: 'scan-use-tools', checked: Boolean(scan.use_tools), disabled: !isAdmin,
  });
  const excludesInput = h('textarea', {
    id: 'scan-excludes', rows: '5', disabled: !isAdmin,
  }, (scan.excludes || []).join('\n'));
  const errBox = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit', disabled: !isAdmin }, 'Save scan defaults');
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      saveBtn.disabled = true;
      const excludes = excludesInput.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const payload = {
        excludes,
        intensity: intensitySel.value,
        fail_on: failOnSel.value,
        use_tools: useToolsCheck.checked,
      };
      const concurrency = numberOrUndefined(concurrencyInput);
      if (concurrency !== undefined) payload.concurrency = concurrency;
      const maxBytes = numberOrUndefined(maxBytesInput);
      if (maxBytes !== undefined) payload.max_file_bytes = maxBytes;
      const maxReq = numberOrUndefined(maxReqInput);
      if (maxReq !== undefined) payload.max_requests = maxReq;
      const timeout = numberOrUndefined(timeoutInput);
      if (timeout !== undefined) payload.timeout_sec = timeout;
      try {
        await api('/api/settings', { method: 'PUT', body: { scan: payload } });
        toast('Scan defaults saved.', 'success');
      } catch (err) {
        errBox.textContent = err.message || 'Could not save scan defaults.';
        errBox.hidden = false;
        toast(err.message || 'Could not save scan defaults.', 'error');
      } finally {
        saveBtn.disabled = !isAdmin;
      }
    },
  },
  formField('scan-concurrency', 'Concurrency', concurrencyInput),
  formField('scan-max-bytes', 'Max file bytes', maxBytesInput),
  formField('scan-intensity', 'Intensity', intensitySel),
  formField('scan-max-req', 'Max requests', maxReqInput),
  formField('scan-timeout', 'Timeout seconds', timeoutInput),
  formField('scan-fail-on', 'Default fail on severity', failOnSel),
  checkboxField('scan-use-tools', 'Use installed external tools', useToolsCheck),
  formField('scan-excludes', 'Excluded paths', excludesInput, 'One path or directory name per line.'),
  errBox,
  h('div', { class: 'btn-row full' }, saveBtn),
  );
  return form;
}

function buildUsersSection(users, ctx) {
  const usernameInput = h('input', {
    type: 'text', id: 'user-username', placeholder: 'username', autocomplete: 'off',
  });
  const displayInput = h('input', {
    type: 'text', id: 'user-display', placeholder: 'Display name', autocomplete: 'off',
  });
  const passwordInput = h('input', {
    type: 'password', id: 'user-password', placeholder: 'Minimum 8 characters', autocomplete: 'new-password',
  });
  const roleSel = selectEl([
    { value: 'viewer', label: 'Viewer' },
    { value: 'analyst', label: 'Analyst' },
    { value: 'admin', label: 'Admin' },
  ], 'viewer', null, { id: 'user-role' });
  const errBox = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const addBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Create user');
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      addBtn.disabled = true;
      try {
        await api('/api/users', {
          method: 'POST',
          body: {
            username: usernameInput.value.trim(),
            display_name: displayInput.value.trim(),
            password: passwordInput.value,
            role: roleSel.value,
          },
        });
        toast('User created.', 'success');
        ctx.refresh();
      } catch (err) {
        addBtn.disabled = false;
        errBox.textContent = err.message || 'Could not create user.';
        errBox.hidden = false;
        toast(err.message || 'Could not create user.', 'error');
      }
    },
  },
  formField('user-username', 'Username', usernameInput),
  formField('user-display', 'Display name', displayInput),
  formField('user-password', 'Password', passwordInput),
  formField('user-role', 'Role', roleSel),
  errBox,
  h('div', { class: 'btn-row full' }, addBtn),
  );

  let table;
  if (!users.length) {
    table = emptyState('No users found.', true);
  } else {
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Username'),
      h('th', {}, 'Display name'),
      h('th', {}, 'Role'),
      h('th', {}, 'Created'),
      h('th', {}, 'Last login'),
      h('th', {}, 'Actions'),
    ));
    const tbody = h('tbody', {}, users.map((u) => {
      const userRoleSel = selectEl([
        { value: 'viewer', label: 'Viewer' },
        { value: 'analyst', label: 'Analyst' },
        { value: 'admin', label: 'Admin' },
      ], u.role || 'viewer', async () => {
        const previous = u.role || 'viewer';
        userRoleSel.disabled = true;
        try {
          await api(`/api/users/${encodeURIComponent(u.id)}`, {
            method: 'PATCH', body: { role: userRoleSel.value },
          });
          toast('User role updated.', 'success');
          ctx.refresh();
        } catch (err) {
          userRoleSel.value = previous;
          userRoleSel.disabled = false;
          toast(err.message || 'Could not update role.', 'error');
        }
      }, { 'aria-label': `Role for ${u.username}` });
      const isSelf = ctx.user && ctx.user.id === u.id;
      const delBtn = h('button', {
        class: 'btn btn-danger btn-small', type: 'button', disabled: isSelf,
        title: isSelf ? 'You cannot delete the current user.' : 'Delete user',
        onClick: () => {
          confirmModal('Delete user', `Delete user "${u.username}" and their sessions and tokens?`, 'Delete user', async () => {
            try {
              await api(`/api/users/${encodeURIComponent(u.id)}`, { method: 'DELETE' });
              toast('User deleted.', 'success');
              ctx.refresh();
            } catch (err) {
              toast(err.message || 'Could not delete user.', 'error');
            }
          });
        },
      }, 'Delete');
      return h('tr', {},
        h('td', {}, h('span', { class: 'mono' }, u.username || 'n/a')),
        h('td', {}, u.display_name || '-'),
        h('td', {}, userRoleSel),
        h('td', { class: 'nowrap' }, fmtTimestamp(u.created_at)),
        h('td', { class: 'nowrap' }, u.last_login_at ? fmtTimestamp(u.last_login_at) : 'Never'),
        h('td', {}, delBtn),
      );
    }));
    table = h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
  }
  return h('div', { class: 'stack' }, form, table);
}

export async function renderSettings(root, ctx) {
  ctx.setTitle('Settings');
  const isAdmin = ctx.isAdmin();
  let settings;
  let providersData;
  let tokensData;
  let keysData = { keys: [] };
  let usersData = { users: [] };
  let schedulesData = { schedules: [] };
  let projectsData = { projects: [] };
  let webhooksData = { webhooks: [], deliveries: [] };
  try {
    const results = await Promise.all([
      api('/api/settings'),
      api('/api/ai/providers').catch(() => ({ providers: [], ai_mode: {} })),
      api('/api/tokens').catch(() => ({ tokens: [] })),
      isAdmin ? api('/api/keys').catch(() => ({ keys: [] })) : Promise.resolve({ keys: [] }),
      isAdmin ? api('/api/users').catch(() => ({ users: [] })) : Promise.resolve({ users: [] }),
      api('/api/schedules').catch(() => ({ schedules: [] })),
      api('/api/projects').catch(() => ({ projects: [] })),
      isAdmin ? api('/api/webhooks').catch(() => ({ webhooks: [], deliveries: [] })) : Promise.resolve({ webhooks: [], deliveries: [] }),
    ]);
    settings = results[0];
    providersData = results[1];
    tokensData = results[2];
    keysData = results[3];
    usersData = results[4];
    schedulesData = results[5] || { schedules: [] };
    projectsData = results[6] || { projects: [] };
    webhooksData = results[7] || { webhooks: [], deliveries: [] };
  } catch (err) {
    if (!ctx.alive()) return;
    root.replaceChildren(
      pageHeader('Settings', 'AI providers, keys, tokens, branding, scan defaults, and users.'),
      errorState(err.message || 'Could not load settings.', ctx.refresh),
    );
    return;
  }
  if (!ctx.alive()) return;

  const aiSection = renderAiProvidersSection(settings, providersData, isAdmin);
  aiSection.setRefresh(() => ctx.refresh());

  root.replaceChildren(
    pageHeader('Settings', 'AI providers, BYOK keys, personal access tokens, branding, scan defaults, and users.'),
    h('div', { class: 'stack' },
      card('AI providers', h('div', { class: 'stack-sm' }, aiWarningBanner(), aiSection.node), {
        subtitle: 'External providers require both toggles before use. Local models keep code on this machine.',
      }),
      card('AI budget', renderBudgetSection(settings, isAdmin), {
        subtitle: 'Monthly cap for external provider spend. Local providers are never blocked.',
      }),
      card('Scheduled scans', renderSchedulesSection(schedulesData.schedules || [], projectsData.projects || [], ctx), {
        subtitle: 'Run scans automatically on an interval and alert on new high and critical findings.',
      }),
      isAdmin
        ? card('Alert webhooks', renderWebhooksSection(webhooksData.webhooks || [], webhooksData.deliveries || [], ctx), {
          subtitle: 'Send scan and new-finding alerts to generic webhooks, Slack, Discord, Telegram or email.',
        })
        : card('Alert webhooks', emptyState('Webhook settings require the admin role.', true)),
      card('BYOK keys', renderKeysSection(ctx, keysData.keys || []), {
        subtitle: 'Write-only provider keys encrypted at rest. Only metadata and the last four characters are shown.',
      }),
      card('Personal access tokens', renderTokensSection(ctx, tokensData.tokens || []), {
        subtitle: 'Tokens authenticate CLI and CI requests with the Authorization Bearer header.',
      }),
      card('Branding', renderBrandingSection(settings, isAdmin)),
      card('Scan defaults', renderScanDefaultsSection(settings, isAdmin)),
      isAdmin
        ? card('Users', buildUsersSection(usersData.users || [], ctx), {
          subtitle: `${fmtInt((usersData.users || []).length)} users`,
        })
        : card('Users', emptyState('User administration requires the admin role.', true)),
    ),
  );
}

export async function renderUsersPage(root, ctx) {
  ctx.setTitle('Users');
  if (!ctx.isAdmin()) {
    root.replaceChildren(
      pageHeader('Users', 'Manage accounts and roles.'),
      emptyState('Admin role required to manage users.'),
    );
    return;
  }
  let data;
  try {
    data = await api('/api/users');
  } catch (err) {
    if (!ctx.alive()) return;
    root.replaceChildren(
      pageHeader('Users', 'Manage accounts and roles.'),
      errorState(err.message || 'Could not load users.', ctx.refresh),
    );
    return;
  }
  if (!ctx.alive()) return;
  const users = data.users || [];
  root.replaceChildren(
    pageHeader('Users', 'Manage accounts and roles.', [
      h('button', { class: 'btn btn-secondary', type: 'button', onClick: () => ctx.refresh() }, 'Refresh'),
    ]),
    card('Users', buildUsersSection(users, ctx), { subtitle: `${fmtInt(users.length)} users` }),
  );
}


function renderBudgetSection(settings, isAdmin) {
  const current = Number((settings && settings.ai && settings.ai.monthly_budget_usd) || 0);
  const input = h('input', { type: 'number', min: '0', step: '0.01', id: 'ai-budget', value: String(current), disabled: !isAdmin });
  const btn = h('button', { class: 'btn btn-primary', type: 'button', disabled: !isAdmin }, 'Save budget');
  const error = h('div', { class: 'form-error', role: 'alert', hidden: true });
  btn.addEventListener('click', async () => {
    const value = Number(input.value);
    if (!Number.isFinite(value) || value < 0) {
      error.textContent = 'Enter a budget of 0 or more (0 disables the cap).';
      error.hidden = false;
      return;
    }
    btn.disabled = true;
    error.hidden = true;
    try {
      await api('/api/settings', { method: 'PUT', body: { ai: { monthly_budget_usd: value } } });
      toast(value === 0 ? 'AI budget cap disabled.' : `AI monthly budget set to $${value.toFixed(2)}.`, 'success');
    } catch (err) {
      error.textContent = err.message || 'Could not save budget.';
      error.hidden = false;
    } finally {
      btn.disabled = !isAdmin;
    }
  });
  return h('div', { class: 'stack-sm' },
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', { for: 'ai-budget' }, 'Monthly budget (USD, 0 = no cap)'), input,
        h('div', { class: 'hint' }, 'Applies to external providers only. When the cap is reached, external calls are blocked and local providers still work.')),
      h('div', { class: 'field' }, h('label', {}, '\u00a0'), h('div', { class: 'btn-row' }, btn)),
    ),
    error,
  );
}

function renderSchedulesSection(schedules, projects, ctx) {
  const canWrite = ctx.canWrite();
  const host = h('div', { class: 'stack-sm' });
  if (!schedules.length) {
    host.appendChild(emptyState('No scheduled scans yet.', true));
  } else {
    const rows = schedules.map((sch) => {
      const proj = projects.find((p) => p.id === sch.project_id);
      const del = h('button', { class: 'btn btn-danger btn-small', type: 'button', disabled: !canWrite }, 'Delete');
      del.addEventListener('click', () => {
        confirmModal('Delete schedule', `Delete schedule "${sch.name || sch.id}"?`, 'Delete', async () => {
          try {
            await api(`/api/schedules/${encodeURIComponent(sch.id)}`, { method: 'DELETE' });
            toast('Schedule deleted.', 'success');
            ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not delete schedule.', 'error');
          }
        });
      });
      const next = sch.next_run_at ? fmtTimestamp(sch.next_run_at) : 'paused';
      return h('tr', {},
        h('td', {}, h('div', { class: 'cell-main' }, sch.name || 'Scheduled scan'), h('div', { class: 'cell-sub' }, `${proj ? proj.name : sch.project_id} / ${(sch.types || []).join(', ')}`)),
        h('td', {}, `every ${fmtInt(sch.interval_minutes)} min`),
        h('td', {}, sch.enabled ? 'enabled' : 'disabled'),
        h('td', { class: 'nowrap' }, next),
        h('td', {}, del),
      );
    });
    const thead = h('thead', {}, h('tr', {}, h('th', {}, 'Schedule'), h('th', {}, 'Interval'), h('th', {}, 'State'), h('th', {}, 'Next run'), h('th', {}, '')));
    host.appendChild(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, h('tbody', {}, rows))));
  }
  if (!canWrite) return host;
  const projectSel = selectEl(
    projects.length ? projects.map((p) => ({ value: p.id, label: p.name || p.id })) : [{ value: '', label: 'No projects' }],
    projects.length ? projects[0].id : '', null, { id: 'sch-project', 'aria-label': 'Project' },
  );
  const nameInput = h('input', { type: 'text', id: 'sch-name', placeholder: 'Nightly scan' });
  const intervalInput = h('input', { type: 'number', id: 'sch-interval', min: '5', value: '1440' });
  const typesInput = h('input', { type: 'text', id: 'sch-types', value: 'sast,secrets,sca,iac' });
  const aiCheck = h('input', { type: 'checkbox', id: 'sch-ai' });
  const toolsCheck = h('input', { type: 'checkbox', id: 'sch-tools' });
  const enabledCheck = h('input', { type: 'checkbox', id: 'sch-enabled', checked: true });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'button' }, 'Add schedule');
  const error = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  saveBtn.addEventListener('click', async () => {
    const interval = Number(intervalInput.value);
    if (!projectSel.value) { error.textContent = 'Create a project first.'; error.hidden = false; return; }
    if (!Number.isFinite(interval) || interval < 5) { error.textContent = 'Interval must be at least 5 minutes.'; error.hidden = false; return; }
    const types = typesInput.value.split(',').map((t) => t.trim()).filter(Boolean);
    saveBtn.disabled = true;
    error.hidden = true;
    try {
      await api('/api/schedules', { method: 'POST', body: {
        project_id: projectSel.value, name: nameInput.value.trim(), interval_minutes: interval,
        types, ai: aiCheck.checked, use_tools: toolsCheck.checked, enabled: enabledCheck.checked,
      } });
      toast('Schedule saved.', 'success');
      ctx.refresh();
    } catch (err) {
      error.textContent = err.message || 'Could not save schedule.';
      error.hidden = false;
      saveBtn.disabled = false;
    }
  });
  host.appendChild(h('div', { class: 'divider' }));
  host.appendChild(h('div', { class: 'section-label' }, 'Add schedule'));
  host.appendChild(h('div', { class: 'form-grid' },
    formField('sch-project', 'Project', projectSel),
    formField('sch-name', 'Name', nameInput),
    formField('sch-interval', 'Every N minutes', intervalInput),
    formField('sch-types', 'Scan types', typesInput),
    h('label', { class: 'checkbox-row', for: 'sch-ai' }, aiCheck, 'Enable AI'),
    h('label', { class: 'checkbox-row', for: 'sch-tools' }, toolsCheck, 'Use tools'),
    h('label', { class: 'checkbox-row', for: 'sch-enabled' }, enabledCheck, 'Enabled'),
    error,
    h('div', { class: 'btn-row full' }, saveBtn),
  ));
  return host;
}

function renderWebhooksSection(webhooks, deliveries, ctx) {
  const host = h('div', { class: 'stack-sm' });
  if (!webhooks.length) {
    host.appendChild(emptyState('No alert webhooks configured yet.', true));
  } else {
    const rows = webhooks.map((wh) => {
      const testBtn = h('button', { class: 'btn btn-secondary btn-small', type: 'button' }, 'Test');
      testBtn.addEventListener('click', async () => {
        testBtn.disabled = true;
        testBtn.textContent = 'Sending...';
        try {
          const res = await api(`/api/webhooks/${encodeURIComponent(wh.id)}/test`, { method: 'POST' });
          if (res && res.ok) {
            toast(`Test sent (${res.status}).`, 'success');
          } else {
            toast(`Test failed: ${(res && (res.error || res.status)) || 'unknown error'}`, 'error');
          }
          ctx.refresh();
        } catch (err) {
          toast(err.message || 'Could not send test alert.', 'error');
          testBtn.disabled = false;
          testBtn.textContent = 'Test';
        }
      });
      const delBtn = h('button', { class: 'btn btn-danger btn-small', type: 'button' }, 'Delete');
      delBtn.addEventListener('click', () => {
        confirmModal('Delete webhook', `Delete alert channel "${wh.name}"?`, 'Delete', async () => {
          try {
            await api(`/api/webhooks/${encodeURIComponent(wh.id)}`, { method: 'DELETE' });
            toast('Webhook deleted.', 'success');
            ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not delete webhook.', 'error');
          }
        });
      });
      return h('tr', {},
        h('td', {}, h('div', { class: 'cell-main' }, wh.name), h('div', { class: 'cell-sub' }, `${wh.type} / ${wh.url}`)),
        h('td', {}, (wh.events || []).join(', ')),
        h('td', {}, wh.enabled ? 'enabled' : 'disabled'),
        h('td', {}, wh.last_status || 'never sent', wh.last_sent_at ? h('div', { class: 'cell-sub' }, fmtTimestamp(wh.last_sent_at)) : null),
        h('td', { class: 'nowrap' }, h('div', { class: 'btn-row' }, testBtn, delBtn)),
      );
    });
    const thead = h('thead', {}, h('tr', {}, h('th', {}, 'Channel'), h('th', {}, 'Events'), h('th', {}, 'State'), h('th', {}, 'Last delivery'), h('th', {}, '')));
    host.appendChild(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, h('tbody', {}, rows))));
  }
  const typeSel = selectEl([
    { value: 'generic', label: 'Generic JSON webhook (HMAC signed)' },
    { value: 'slack', label: 'Slack incoming webhook' },
    { value: 'discord', label: 'Discord webhook' },
    { value: 'telegram', label: 'Telegram bot' },
    { value: 'email', label: 'Email (SMTP)' },
  ], 'generic', null, { id: 'wh-type', 'aria-label': 'Webhook type' });
  const nameInput = h('input', { type: 'text', id: 'wh-name', placeholder: 'Security alerts' });
  const urlInput = h('input', { type: 'url', id: 'wh-url', placeholder: 'https://example.com/hooks/vulnera' });
  const secretInput = h('input', { type: 'password', id: 'wh-secret', placeholder: 'Optional HMAC secret or SMTP password in URL', autocomplete: 'new-password' });
  const chatInput = h('input', { type: 'text', id: 'wh-chat', placeholder: 'Telegram chat id (telegram only)' });
  const eventsInput = h('input', { type: 'text', id: 'wh-events', value: 'scan.completed,finding.new_high' });
  const enabledCheck = h('input', { type: 'checkbox', id: 'wh-enabled', checked: true });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'button' }, 'Add webhook');
  const error = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  saveBtn.addEventListener('click', async () => {
    if (!nameInput.value.trim() || !urlInput.value.trim()) {
      error.textContent = 'Name and URL are required.';
      error.hidden = false;
      return;
    }
    saveBtn.disabled = true;
    error.hidden = true;
    try {
      await api('/api/webhooks', { method: 'POST', body: {
        name: nameInput.value.trim(), type: typeSel.value, url: urlInput.value.trim(),
        secret: secretInput.value, chat_id: chatInput.value.trim(),
        events: eventsInput.value.split(',').map((e) => e.trim()).filter(Boolean),
        enabled: enabledCheck.checked,
      } });
      toast('Webhook saved.', 'success');
      ctx.refresh();
    } catch (err) {
      error.textContent = err.message || 'Could not save webhook.';
      error.hidden = false;
      saveBtn.disabled = false;
    }
  });
  host.appendChild(h('div', { class: 'divider' }));
  host.appendChild(h('div', { class: 'section-label' }, 'Add alert channel'));
  host.appendChild(h('div', { class: 'form-grid' },
    formField('wh-type', 'Type', typeSel),
    formField('wh-name', 'Name', nameInput),
    formField('wh-url', 'URL', urlInput, 'Slack, Discord and Telegram use their incoming webhook URL. Email uses smtp://user:pass@host:port?to=security@example.com'),
    formField('wh-secret', 'Secret', secretInput, 'Generic webhooks are signed with X-Vulnera-Signature: sha256=... Leave blank to keep an existing secret.'),
    formField('wh-chat', 'Chat ID', chatInput),
    formField('wh-events', 'Events', eventsInput, 'Comma separated: scan.completed, finding.new_high'),
    h('label', { class: 'checkbox-row', for: 'wh-enabled' }, enabledCheck, 'Enabled'),
    error,
    h('div', { class: 'btn-row full' }, saveBtn),
  ));
  if (deliveries.length) {
    host.appendChild(h('div', { class: 'section-label' }, 'Recent deliveries'));
    host.appendChild(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Event'), h('th', {}, 'Status'), h('th', {}, 'Error'))),
      h('tbody', {}, deliveries.slice(0, 10).map((d) => h('tr', {},
        h('td', { class: 'nowrap' }, fmtTimestamp(d.created_at)),
        h('td', {}, d.event || ''),
        h('td', {}, d.status || ''),
        h('td', { class: 'break' }, d.error || ''),
      ))),
    )));
  }
  return host;
}

import {
  api, h, pageHeader, card, emptyState, errorState, loadingState, toast,
  fmtInt, fmtPct, fmtTimestamp, fmtDurationMs,
} from './common.js';
import { lineChart } from './charts.js';

function ratio(a, b) {
  return b > 0 ? a / b : 0;
}

function fixtureRows(run) {
  const map = new Map();
  for (const c of run.cases || []) {
    const key = c.fixture || 'unknown';
    const row = map.get(key) || { fixture: key, tp: 0, fp: 0, fn: 0, tn: 0, skipped: 0, total: 0 };
    row.total++;
    if (c.outcome === 'tp') row.tp++;
    else if (c.outcome === 'fp') row.fp++;
    else if (c.outcome === 'fn') row.fn++;
    else if (c.outcome === 'tn') row.tn++;
    else if (c.outcome === 'skipped') row.skipped++;
    map.set(key, row);
  }
  return Array.from(map.values()).map((row) => {
    const precision = ratio(row.tp, row.tp + row.fp);
    const recall = ratio(row.tp, row.tp + row.fn);
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    return { ...row, precision, recall, f1 };
  }).sort((a, b) => a.fixture.localeCompare(b.fixture));
}

function kpiCell(label, value) {
  return h('div', { class: 'kpi-cell' },
    h('div', { class: 'kpi-label' }, label),
    h('div', { class: 'kpi-value' }, value),
  );
}

export async function renderBenchmark(root, ctx) {
  ctx.setTitle('Benchmark');
  const suiteInput = h('input', {
    type: 'text', value: 'all', 'aria-label': 'Benchmark suite', placeholder: 'all',
  });
  const runBtn = h('button', {
    class: 'btn btn-primary', type: 'submit', disabled: !ctx.canWrite(),
  }, 'Run benchmark');
  const runError = h('div', { class: 'form-error', role: 'alert', hidden: true });
  const runForm = h('form', {
    class: 'inline-form',
    onSubmit: async (e) => {
      e.preventDefault();
      runError.hidden = true;
      runBtn.disabled = true;
      const label = runBtn.textContent;
      runBtn.textContent = 'Running...';
      try {
        const run = await api('/api/benchmarks/run', {
          method: 'POST',
          body: { suite: suiteInput.value.trim() || 'all' },
        });
        toast(`Benchmark run complete. F1 ${fmtPct(run.metrics ? run.metrics.f1 : 0)}.`, 'success');
        await load();
      } catch (err) {
        runError.textContent = err.message || 'Could not run benchmark.';
        runError.hidden = false;
        toast(err.message || 'Could not run benchmark.', 'error');
      } finally {
        runBtn.disabled = !ctx.canWrite();
        runBtn.textContent = label;
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Suite'), suiteInput),
  runBtn,
  );
  const content = h('div', { class: 'stack' });

  async function load() {
    content.replaceChildren(loadingState('Loading benchmark history.'));
    try {
      const data = await api('/api/benchmarks?limit=50');
      if (!ctx.alive()) return;
      const runs = data.benchmarks || [];
      if (runs.length === 0) {
        content.replaceChildren(emptyState('No benchmark runs yet. Run the benchmark to record baseline metrics.', true));
        return;
      }
      const latest = runs[0];
      const m = latest.metrics || {};
      const kpis = h('div', { class: 'kpi-strip' },
        kpiCell('TP', fmtInt(m.tp ?? 0)),
        kpiCell('FP', fmtInt(m.fp ?? 0)),
        kpiCell('FN', fmtInt(m.fn ?? 0)),
        kpiCell('TN', fmtInt(m.tn ?? 0)),
        kpiCell('Precision', fmtPct(m.precision ?? 0)),
        kpiCell('Recall', fmtPct(m.recall ?? 0)),
        kpiCell('F1', fmtPct(m.f1 ?? 0)),
        kpiCell('Verify accuracy', fmtPct(m.verify_accuracy ?? 0)),
        kpiCell('Coverage', fmtPct(m.coverage ?? 0)),
        kpiCell('Duration', fmtDurationMs(latest.duration_ms ?? m.duration_ms ?? 0)),
      );

      const regressionBlock = latest.regression
        ? h('div', { class: 'alert alert-danger' },
          h('div', { class: 'event-action' }, 'Regression detected'),
          Array.isArray(latest.regressions) && latest.regressions.length
            ? h('ul', { class: 'plain-list' }, latest.regressions.map((r) => h('li', { class: 'break' }, String(r))))
            : h('div', {}, 'This run regressed against the recorded baseline.'))
        : null;

      const meta = h('div', { class: 'meta-grid' },
        h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Run'), h('div', { class: 'meta-value mono' }, latest.id)),
        h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Suite'), h('div', { class: 'meta-value' }, latest.suite || 'n/a')),
        h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Version'), h('div', { class: 'meta-value' }, latest.version || 'n/a')),
        h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Created'), h('div', { class: 'meta-value' }, fmtTimestamp(latest.created_at))),
        h('div', { class: 'meta-item' }, h('div', { class: 'meta-label' }, 'Baseline'), h('div', { class: 'meta-value mono' }, latest.baseline_id || 'n/a')),
      );

      const history = runs.slice().reverse();
      const points = history.map((r) => ({
        label: String(r.created_at || '').slice(5, 10),
        tooltipLabel: `${r.created_at || ''} ${r.suite || ''}`.trim(),
        value: Number(r.metrics && r.metrics.f1) || 0,
      }));
      const historyChart = lineChart(points, {
        ariaLabel: 'Benchmark F1 history',
        valueFormat: (v) => `${(Number(v) * 100).toFixed(1)}%`,
        min: 0,
        max: 1,
      });

      const rows = fixtureRows(latest);
      const fixtureBody = rows.length
        ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
          h('thead', {}, h('tr', {},
            h('th', {}, 'Fixture'),
            h('th', { class: 'num' }, 'TP'),
            h('th', { class: 'num' }, 'FP'),
            h('th', { class: 'num' }, 'FN'),
            h('th', { class: 'num' }, 'TN'),
            h('th', { class: 'num' }, 'Precision'),
            h('th', { class: 'num' }, 'Recall'),
            h('th', { class: 'num' }, 'F1'),
            h('th', { class: 'num' }, 'Skipped'),
          )),
          h('tbody', {}, rows.map((r) => h('tr', {},
            h('td', {}, r.fixture),
            h('td', { class: 'num' }, fmtInt(r.tp)),
            h('td', { class: 'num' }, fmtInt(r.fp)),
            h('td', { class: 'num' }, fmtInt(r.fn)),
            h('td', { class: 'num' }, fmtInt(r.tn)),
            h('td', { class: 'num' }, fmtPct(r.precision)),
            h('td', { class: 'num' }, fmtPct(r.recall)),
            h('td', { class: 'num' }, fmtPct(r.f1)),
            h('td', { class: 'num' }, fmtInt(r.skipped)),
          ))),
        ))
        : emptyState('No fixture cases recorded for this run.', true);

      content.replaceChildren(
        regressionBlock,
        kpis,
        card('Latest run', meta, { subtitle: `${fmtInt(runs.length)} recorded runs` }),
        card('History', historyChart, { subtitle: 'F1 score per recorded run', className: 'chart-card' }),
        card('Per-fixture results', fixtureBody, { subtitle: 'Latest run outcomes grouped by fixture' }),
      );
    } catch (err) {
      if (!ctx.alive()) return;
      content.replaceChildren(errorState(err.message || 'Could not load benchmark history.', load));
    }
  }

  root.replaceChildren(
    pageHeader('Benchmark', 'Detection metrics against the fixture suite with baseline regression checks.'),
    h('div', { class: 'stack' },
      card('Run benchmark', h('div', { class: 'stack-sm' }, runForm, runError,
        !ctx.canWrite() ? h('span', { class: 'hint' }, 'Running benchmarks requires analyst or admin.') : null)),
      content,
    ),
  );
  await load();
}

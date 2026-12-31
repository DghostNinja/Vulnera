import { PALETTE, h, svgEl, fmtInt, truncate } from './common.js';

function chartWidth() {
  if (typeof window !== 'undefined' && window.innerWidth < 640) return 380;
  return 600;
}

function makeWrap(svg, extraClass = '') {
  const tooltip = h('div', { class: 'chart-tooltip', role: 'tooltip' });
  const wrap = h('div', { class: `chart-wrap ${extraClass}`.trim() }, svg, tooltip);
  return { wrap, tooltip };
}

function showTooltip(wrap, tooltip, event, lines) {
  const arr = Array.isArray(lines) ? lines : [lines];
  tooltip.replaceChildren();
  for (const line of arr) {
    tooltip.appendChild(h('div', {}, String(line)));
  }
  tooltip.style.display = 'block';
  const rect = wrap.getBoundingClientRect();
  let x = event.clientX - rect.left + 10;
  let y = event.clientY - rect.top + 10;
  const tw = tooltip.offsetWidth;
  const th = tooltip.offsetHeight;
  if (x + tw > rect.width) x = Math.max(0, event.clientX - rect.left - tw - 10);
  if (y + th > rect.height) y = Math.max(0, event.clientY - rect.top - th - 10);
  tooltip.style.left = `${Math.max(0, x)}px`;
  tooltip.style.top = `${Math.max(0, y)}px`;
}

function attachTooltip(wrap, tooltip, target, linesFn) {
  const show = (event) => showTooltip(wrap, tooltip, event, linesFn());
  const hide = () => { tooltip.style.display = 'none'; };
  target.addEventListener('mouseenter', show);
  target.addEventListener('mousemove', show);
  target.addEventListener('mouseleave', hide);
  target.addEventListener('touchstart', (event) => {
    const touch = event.touches && event.touches[0];
    if (touch) show(touch);
  }, { passive: true });
  target.addEventListener('touchend', hide, { passive: true });
}

function svgBase(width, height, ariaLabel) {
  return svgEl('svg', {
    class: 'chart-svg',
    viewBox: `0 0 ${width} ${height}`,
    role: 'img',
    'aria-label': ariaLabel || 'Chart',
    preserveAspectRatio: 'xMidYMid meet',
  });
}

export function barChartHorizontal(items, opts = {}) {
  const data = (items || []).filter((it) => it && it.value !== undefined);
  const valueFormat = opts.valueFormat || ((v) => fmtInt(v));
  const width = chartWidth();
  const mobile = width < 500;
  const labelWidth = opts.labelWidth || (mobile ? 104 : 150);
  const rowH = mobile ? 28 : 26;
  const top = 8;
  const bottom = 20;
  const right = 48;
  const left = labelWidth;
  const height = Math.max(80, top + data.length * rowH + bottom);
  const plotW = Math.max(80, width - left - right);
  const maxVal = Math.max(1, ...data.map((d) => Number(d.value) || 0));
  const svg = svgBase(width, height, opts.ariaLabel);
  const ticks = 4;
  for (let t = 0; t <= ticks; t++) {
    const x = left + (plotW * t) / ticks;
    svg.appendChild(svgEl('line', {
      class: 'chart-grid-line',
      x1: x, y1: top, x2: x, y2: height - bottom,
    }));
    svg.appendChild(svgEl('text', {
      class: 'chart-axis-text',
      x, y: height - 5, 'text-anchor': t === 0 ? 'start' : t === ticks ? 'end' : 'middle',
    }, valueFormat((maxVal * t) / ticks)));
  }
  const { wrap, tooltip } = makeWrap(svg);
  data.forEach((item, i) => {
    const y = top + i * rowH;
    const barY = y + 5;
    const barH = 14;
    const val = Number(item.value) || 0;
    const barW = maxVal > 0 ? (val / maxVal) * plotW : 0;
    svg.appendChild(svgEl('rect', {
      x: left, y: barY, width: plotW, height: barH, rx: 2, fill: '#141922',
    }));
    if (barW > 0) {
      svg.appendChild(svgEl('rect', {
        x: left, y: barY, width: Math.max(1.5, barW), height: barH, rx: 2,
        fill: item.color || opts.color || PALETTE.series[0],
      }));
    }
    const label = svgEl('text', {
      class: 'chart-label-text',
      x: left - 8, y: y + 16, 'text-anchor': 'end',
    }, truncate(item.label, opts.maxLabel || 22));
    svg.appendChild(label);
    svg.appendChild(svgEl('text', {
      class: 'chart-value-text',
      x: left + Math.max(0, barW) + 6,
      y: y + 16,
    }, valueFormat(val)));
    const hit = svgEl('rect', {
      x: 0, y, width, height: rowH, fill: 'transparent',
    });
    attachTooltip(wrap, tooltip, hit, () => `${item.label}: ${valueFormat(val)}`);
    svg.appendChild(hit);
  });
  return wrap;
}

export function groupedBarChart(data, series, opts = {}) {
  const rows = data || [];
  const seriesList = series || [];
  const valueFormat = opts.valueFormat || ((v) => fmtInt(v));
  const width = chartWidth();
  const mobile = width < 500;
  const height = mobile ? 240 : 220;
  const pad = { left: 42, right: 14, top: 14, bottom: mobile ? 40 : 36 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  let maxVal = 0;
  for (const row of rows) {
    for (const v of row.values || []) maxVal = Math.max(maxVal, Number(v) || 0);
  }
  maxVal = opts.yMax !== undefined ? opts.yMax : Math.max(1, maxVal);
  if (maxVal <= 0) maxVal = 1;
  const ticks = opts.yTicks || 4;
  if (opts.integerTicks && opts.yMax === undefined) {
    maxVal = Math.max(ticks, Math.ceil(maxVal / ticks) * ticks);
  }
  const svg = svgBase(width, height, opts.ariaLabel);
  for (let t = 0; t <= ticks; t++) {
    const val = (maxVal * t) / ticks;
    const y = pad.top + plotH - (val / maxVal) * plotH;
    svg.appendChild(svgEl('line', {
      class: 'chart-grid-line', x1: pad.left, y1: y, x2: width - pad.right, y2: y,
    }));
    svg.appendChild(svgEl('text', {
      class: 'chart-axis-text', x: pad.left - 6, y: y + 4, 'text-anchor': 'end',
    }, opts.tickFormat ? opts.tickFormat(val) : (opts.integerTicks ? fmtInt(val) : valueFormat(val))));
  }
  const { wrap, tooltip } = makeWrap(svg);
  const n = Math.max(1, rows.length);
  const groupW = plotW / n;
  const innerW = groupW * 0.68;
  const barW = Math.max(2, innerW / Math.max(1, seriesList.length));
  const maxLabels = Math.max(2, opts.maxXLabels || 7);
  const labelIndexes = new Set();
  if (rows.length <= maxLabels) {
    rows.forEach((_, i) => labelIndexes.add(i));
  } else if (rows.length > 0) {
    for (let k = 0; k < maxLabels; k++) {
      labelIndexes.add(Math.round((k * (rows.length - 1)) / (maxLabels - 1)));
    }
  }
  rows.forEach((row, i) => {
    const groupX = pad.left + i * groupW;
    const startX = groupX + (groupW - innerW) / 2;
    const vals = row.values || [];
    seriesList.forEach((ser, si) => {
      const val = Number(vals[si]) || 0;
      const barH = (val / maxVal) * plotH;
      if (barH > 0) {
        svg.appendChild(svgEl('rect', {
          x: startX + si * barW + 0.5,
          y: pad.top + plotH - barH,
          width: Math.max(1.5, barW - 1),
          height: barH,
          rx: 2,
          fill: ser.color || PALETTE.series[si % PALETTE.series.length],
        }));
      }
    });
    if (labelIndexes.has(i)) {
      svg.appendChild(svgEl('text', {
        class: 'chart-axis-text',
        x: groupX + groupW / 2,
        y: height - 12,
        'text-anchor': 'middle',
      }, truncate(row.label, opts.maxLabel || 12)));
    }
    const hit = svgEl('rect', {
      x: groupX, y: pad.top, width: groupW, height: plotH, fill: 'transparent',
    });
    attachTooltip(wrap, tooltip, hit, () => {
      const lines = [row.label];
      seriesList.forEach((ser, si) => {
        lines.push(`${ser.name}: ${valueFormat(Number(vals[si]) || 0)}`);
      });
      return lines;
    });
    svg.appendChild(hit);
  });
  const node = h('div', {});
  node.appendChild(wrap);
  if (seriesList.length > 1) {
    const legend = h('div', { class: 'chart-legend' });
    seriesList.forEach((ser, si) => {
      legend.appendChild(h('span', { class: 'legend-item' },
        h('span', { class: 'legend-swatch', style: { background: ser.color || PALETTE.series[si % PALETTE.series.length] } }),
        ser.name,
      ));
    });
    node.appendChild(legend);
  }
  return node;
}

export function lineChart(points, opts = {}) {
  const data = (points || []).filter((p) => p && p.label !== undefined);
  const valueFormat = opts.valueFormat || ((v) => fmtInt(v));
  const width = chartWidth();
  const height = opts.height || (width < 500 ? 200 : 220);
  const pad = { left: 46, right: 16, top: 14, bottom: 34 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const minVal = opts.min !== undefined ? opts.min : 0;
  const ticks = opts.yTicks || 4;
  let maxVal;
  if (opts.max !== undefined) {
    maxVal = opts.max;
  } else {
    maxVal = Math.max(...data.map((p) => Number(p.value) || 0), 1);
    if (opts.integerTicks) maxVal = Math.max(ticks, Math.ceil(maxVal / ticks) * ticks);
  }
  if (maxVal === minVal) maxVal = minVal + 1;
  const svg = svgBase(width, height, opts.ariaLabel);
  for (let t = 0; t <= ticks; t++) {
    const val = minVal + ((maxVal - minVal) * t) / ticks;
    const y = pad.top + plotH - ((val - minVal) / (maxVal - minVal)) * plotH;
    svg.appendChild(svgEl('line', {
      class: 'chart-grid-line', x1: pad.left, y1: y, x2: width - pad.right, y2: y,
    }));
    const labelText = opts.tickFormat
      ? opts.tickFormat(val)
      : (opts.integerTicks ? fmtInt(Math.round(val)) : valueFormat(val));
    svg.appendChild(svgEl('text', {
      class: 'chart-axis-text', x: pad.left - 6, y: y + 4, 'text-anchor': 'end',
    }, labelText));
  }
  const { wrap, tooltip } = makeWrap(svg);
  const n = data.length;
  const xFor = (i) => pad.left + (n <= 1 ? plotW / 2 : (plotW * i) / (n - 1));
  const yFor = (v) => {
    const val = Number(v) || 0;
    const clamped = Math.max(minVal, Math.min(maxVal, val));
    return pad.top + plotH - ((clamped - minVal) / (maxVal - minVal)) * plotH;
  };
  if (n > 0) {
    if (n === 1 && opts.singleNote) {
      svg.appendChild(svgEl('text', {
        class: 'chart-axis-text', x: pad.left + plotW / 2, y: pad.top + 12,
        'text-anchor': 'middle',
      }, opts.singleNote));
    }
    if (n > 1) {
      const coords = data.map((p, i) => `${xFor(i).toFixed(2)},${yFor(p.value).toFixed(2)}`);
      svg.appendChild(svgEl('polyline', {
        points: coords.join(' '),
        fill: 'none',
        stroke: opts.color || PALETTE.series[0],
        'stroke-width': '2',
        'stroke-linejoin': 'round',
        'stroke-linecap': 'round',
      }));
    }
    const maxLabels = Math.max(2, opts.maxXLabels || 6);
    const labelIndexes = new Set();
    if (n <= maxLabels) {
      data.forEach((_, i) => labelIndexes.add(i));
    } else {
      for (let k = 0; k < maxLabels; k++) {
        labelIndexes.add(Math.round((k * (n - 1)) / (maxLabels - 1)));
      }
    }
    data.forEach((p, i) => {
      const x = xFor(i);
      const y = yFor(p.value);
      svg.appendChild(svgEl('circle', {
        cx: x, cy: y, r: n === 1 ? 4.5 : 3,
        fill: opts.color || PALETTE.series[0],
        stroke: PALETTE.surface, 'stroke-width': '1',
      }));
      if (labelIndexes.has(i)) {
        svg.appendChild(svgEl('text', {
          class: 'chart-axis-text',
          x, y: height - 10,
          'text-anchor': i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle',
        }, truncate(p.label, opts.xLabelMax || 10)));
      }
      const hit = svgEl('circle', { cx: x, cy: y, r: 11, fill: 'transparent' });
      attachTooltip(wrap, tooltip, hit, () => `${p.tooltipLabel || p.label}: ${valueFormat(Number(p.value) || 0)}`);
      svg.appendChild(hit);
    });
  }
  return wrap;
}

export function donutChart(items, opts = {}) {
  const data = (items || []).filter((it) => it && (Number(it.value) || 0) >= 0);
  const total = data.reduce((sum, it) => sum + (Number(it.value) || 0), 0);
  const valueFormat = opts.valueFormat || ((v) => fmtInt(v));
  const size = opts.size || 180;
  const compact = size <= 160;
  const cx = size / 2;
  const cy = size / 2;
  const r = opts.radius || Math.round(size * 0.345);
  const stroke = opts.stroke || Math.round(size * 0.1);
  const C = 2 * Math.PI * r;
  const svg = svgBase(size, size, opts.ariaLabel);
  svg.setAttribute('class', compact ? 'chart-svg donut-svg compact' : 'chart-svg donut-svg');
  svg.appendChild(svgEl('circle', {
    cx, cy, r, fill: 'none', stroke: PALETTE.grid, 'stroke-width': stroke,
  }));
  const { wrap, tooltip } = makeWrap(svg);
  let offset = 0;
  data.forEach((item, i) => {
    const val = Number(item.value) || 0;
    if (val <= 0 || total <= 0) return;
    const frac = val / total;
    const color = item.color || PALETTE.series[i % PALETTE.series.length];
    const seg = svgEl('circle', {
      cx, cy, r,
      fill: 'none',
      stroke: color,
      'stroke-width': stroke,
      'stroke-dasharray': `${frac * C} ${Math.max(0, C - frac * C)}`,
      'stroke-dashoffset': `${-offset * C}`,
      transform: `rotate(-90 ${cx} ${cy})`,
    });
    attachTooltip(wrap, tooltip, seg, () => `${item.label}: ${valueFormat(val)} (${(frac * 100).toFixed(1)}%)`);
    svg.appendChild(seg);
    offset += frac;
  });
  svg.appendChild(svgEl('text', {
    class: 'chart-center-value', x: cx, y: cy + (compact ? 2 : 2), 'text-anchor': 'middle',
  }, opts.centerValue !== undefined ? String(opts.centerValue) : fmtInt(total)));
  if (opts.centerLabel) {
    svg.appendChild(svgEl('text', {
      class: 'chart-center-label', x: cx, y: cy + (compact ? 16 : 18), 'text-anchor': 'middle',
    }, opts.centerLabel));
  }
  const node = h('div', {});
  node.appendChild(wrap);
  if (opts.showLegend !== false && data.filter((it) => (Number(it.value) || 0) > 0).length > 1) {
    const legend = h('div', { class: 'chart-legend' });
    data.forEach((item, i) => {
      const val = Number(item.value) || 0;
      if (val <= 0) return;
      legend.appendChild(h('span', { class: 'legend-item' },
        h('span', { class: 'legend-swatch', style: { background: item.color || PALETTE.series[i % PALETTE.series.length] } }),
        `${item.label} ${valueFormat(val)}`,
      ));
    });
    node.appendChild(legend);
  }
  return node;
}

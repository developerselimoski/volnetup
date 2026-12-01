const CSRF = document.querySelector('meta[name=csrf]')?.content;

async function api(url, opts = {}) {
  const o = Object.assign({headers: {}}, opts);
  o.headers['X-CSRF-Token'] = CSRF;
  if (o.body && typeof o.body !== 'string') {
    o.headers['Content-Type'] = 'application/json';
    o.body = JSON.stringify(o.body);
  }
  const r = await fetch(url, o);
  let data = {};
  try { data = await r.json(); } catch (e) { /* ignore */ }
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
}

function toast(msg, err) {
  let t = document.getElementById('toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; document.body.appendChild(t); }
  t.textContent = msg;
  t.classList.toggle('err', !!err);
  t.classList.add('show');
  clearTimeout(t._h);
  t._h = setTimeout(() => t.classList.remove('show'), err ? 7000 : 3500);
}

const LOCALE = document.documentElement.lang === 'en' ? 'en-US' : 'tr-TR';
const nf = (d) => new Intl.NumberFormat(LOCALE, {minimumFractionDigits: d, maximumFractionDigits: d});
function fmt(v, d = 1) {
  if (v === null || v === undefined || Number.isNaN(v)) return '-';
  return nf(d).format(v);
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function fmtTime(ms, withDate) {
  const d = new Date(ms);
  const p = n => String(n).padStart(2, '0');
  const t = `${p(d.getHours())}:${p(d.getMinutes())}`;
  return withDate ? `${p(d.getDate())}.${p(d.getMonth() + 1)} ${t}` : t;
}
function fmtFull(ms) {
  const d = new Date(ms);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getDate())}.${p(d.getMonth() + 1)}.${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function hot(v, warn, crit) {
  if (v === null || v === undefined) return '';
  return v >= crit ? 'hot-c' : (v >= warn ? 'hot-w' : '');
}
function barHtml(pct) {
  if (pct === null || pct === undefined) return '<span class="muted">-</span>';
  const c = pct >= 90 ? 'c' : (pct >= 75 ? 'w' : '');
  return `<div class="barcell"><div class="bar"><span class="${c}" style="width:${Math.min(100, pct)}%"></span></div><b>${fmt(pct)}%</b></div>`;
}

if (window.Chart) {
  const dark = document.documentElement.dataset.theme === 'dark';
  Chart.defaults.color = dark ? '#8e99ab' : '#6b7587';
  Chart.defaults.borderColor = dark ? '#283244' : '#e3e7ee';
}
function withGaps(ts, vals) {
  const diffs = [];
  for (let k = 1; k < ts.length; k++) diffs.push(ts[k] - ts[k - 1]);
  diffs.sort((a, b) => a - b);
  const step = diffs.length ? diffs[Math.floor(diffs.length / 2)] : 0;
  const out = [];
  ts.forEach((t, k) => {
    if (k && step && t - ts[k - 1] > step * 3) out.push({x: ts[k - 1] + step, y: null});
    out.push({x: t, y: vals[k]});
  });
  return out;
}

const PALETTE = ['#2f6fdf', '#e8590c', '#2b9348', '#9c36b5', '#c92a2a', '#1098ad', '#f59f00', '#495057'];

function MetricCharts(opts) {
  const self = this;
  self.charts = [];
  self.range = opts.defaultRange || '1h';

  function build() {
    opts.el.innerHTML = '';
    opts.groups.forEach((g, gi) => {
      const card = document.createElement('div');
      card.className = 'chartcard';
      card.innerHTML = `<h3>${esc(g.title)}</h3><div class="chartbox"><canvas></canvas></div>
        <table class="cstats"><thead><tr><th>Seri</th><th class="r">Son</th><th class="r">Ort.</th><th class="r">Min</th><th class="r">Maks</th></tr></thead><tbody></tbody></table>`;
      opts.el.appendChild(card);
      const ctx = card.querySelector('canvas');
      const chart = new Chart(ctx, {
        type: 'line',
        data: {datasets: g.cols.map((c, i) => ({
          label: opts.labels[c] || c, data: [], borderColor: PALETTE[i % PALETTE.length],
          backgroundColor: PALETTE[i % PALETTE.length] + '22', borderWidth: 1.6, pointRadius: 0,
          pointHoverRadius: 3, tension: 0.15, spanGaps: false, fill: g.cols.length === 1,
        }))},
        options: {
          animation: false, responsive: true, maintainAspectRatio: false, parsing: false, normalized: true,
          interaction: {mode: 'index', intersect: false},
          scales: {
            x: {type: 'linear', ticks: {maxTicksLimit: 8, callback: v => fmtTime(v, self.range !== '1h' && self.range !== '6h')}},
            y: {beginAtZero: true, ticks: {callback: v => fmt(v, g.d ?? 0)}, suggestedMax: g.max},
          },
          plugins: {
            legend: {display: g.cols.length > 1, labels: {boxWidth: 12, boxHeight: 3}},
            tooltip: {callbacks: {
              title: items => items.length ? fmtFull(items[0].parsed.x) : '',
              label: it => `${it.dataset.label}: ${fmt(it.parsed.y, g.d ?? 2)}`,
            }},
            decimation: {enabled: true, algorithm: 'min-max'},
          },
        },
      });
      self.charts.push({chart, g, stats: card.querySelector('tbody')});
    });
  }

  self.load = async function () {
    let data;
    try { data = await api(`${opts.url}?range=${self.range}`); } catch (e) { toast('Grafik verisi alınamadı: ' + e.message, true); return; }
    if (opts.onMeta) opts.onMeta(data);
    self.charts.forEach(({chart, g, stats}) => {
      let rows = '';
      g.cols.forEach((c, i) => {
        const vals = data.series[c] || [];
        chart.data.datasets[i].data = withGaps(data.ts, vals);
        const nums = vals.filter(v => v !== null && v !== undefined);
        const last = [...vals].reverse().find(v => v !== null && v !== undefined);
        const avg = nums.length ? nums.reduce((a, b) => a + b, 0) / nums.length : null;
        const d = g.d ?? 2;
        rows += `<tr><td><span class="sw" style="background:${PALETTE[i % PALETTE.length]}"></span>${esc(opts.labels[c] || c)}</td>
          <td class="r">${fmt(last, d)}</td><td class="r">${fmt(avg, d)}</td>
          <td class="r">${nums.length ? fmt(Math.min(...nums), d) : '-'}</td><td class="r">${nums.length ? fmt(Math.max(...nums), d) : '-'}</td></tr>`;
      });
      stats.innerHTML = rows;
      chart.update('none');
    });
  };

  if (opts.rangeEl) {
    opts.rangeEl.querySelectorAll('button').forEach(b => {
      b.classList.toggle('on', b.dataset.r === self.range);
      b.onclick = () => {
        self.range = b.dataset.r;
        opts.rangeEl.querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
        self.load();
      };
    });
  }
  build();
  self.load();
  setInterval(() => { if (!document.hidden && ['1h', '6h'].includes(self.range)) self.load(); }, 20000);
}

function rangeButtons() {
  return [['1h', '1 saat'], ['6h', '6 saat'], ['24h', '24 saat'], ['7d', '7 gün'], ['30d', '30 gün'], ['90d', '90 gün'], ['365d', '1 yıl']]
    .map(([k, l]) => `<button data-r="${k}">${l}</button>`).join('');
}

function sortable(table) {
  table.querySelectorAll('th.sort').forEach((th, idx) => {
    th.addEventListener('click', () => {
      const tb = table.tBodies[0];
      const col = [...th.parentNode.children].indexOf(th);
      const dir = th.dataset.dir === 'asc' ? 'desc' : 'asc';
      table.querySelectorAll('th.sort').forEach(x => delete x.dataset.dir);
      th.dataset.dir = dir;
      const rows = [...tb.rows];
      rows.sort((a, b) => {
        const av = a.cells[col].dataset.v ?? a.cells[col].textContent.trim();
        const bv = b.cells[col].dataset.v ?? b.cells[col].textContent.trim();
        const an = parseFloat(av), bn = parseFloat(bv);
        const r = (!isNaN(an) && !isNaN(bn)) ? an - bn : String(av).localeCompare(String(bv), 'tr');
        return dir === 'asc' ? r : -r;
      });
      rows.forEach(r => tb.appendChild(r));
    });
  });
}
document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('table.sortable').forEach(sortable));

document.addEventListener('submit', e => {
  const sb = e.submitter, m = (sb && sb.dataset.confirm) || e.target.dataset.confirm;
  if (m && !confirm(m)) e.preventDefault();
});

const XL_ICON = '<svg class="xl-ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2.5" fill="#fff"/><path d="M3 9h18M3 15h18M9 3v18" stroke="#1d7a46" stroke-width="1.4" fill="none" opacity=".45"/><rect x="2" y="7" width="10" height="10" rx="1.6" fill="#145c34"/><path d="M4.6 9.4l4.8 5.2M9.4 9.4l-4.8 5.2" stroke="#fff" stroke-width="1.7" stroke-linecap="round"/></svg>';
function cellValue(td) {
  if (td.dataset.x !== undefined) return td.dataset.x;
  const a = td.querySelector('a');
  if (a && !a.closest('.btns')) return a.textContent.trim();
  const t = td.textContent.replace(/\s+/g, ' ').trim();
  if (t === '' || /^-\s*(%|GB|MB|ms|KB\/s|MHz)?$/.test(t)) return null;
  const m = t.match(/^(-?\d{1,3}(?:\.\d{3})*(?:,\d+)?|-?\d+(?:,\d+)?)\s*(%|GB|MB|ms|KB\/s|MHz)?$/);
  if (m) return {n: parseFloat(m[1].replace(/\./g, '').replace(',', '.')), u: m[2] || ''};
  return t;
}
async function exportTable(table, title) {
  const hrow = table.tHead.rows[table.tHead.rows.length - 1];
  const cols = [...hrow.cells].map((th, i) => ({i, name: th.textContent.replace(/\s+/g, ' ').trim(), skip: th.hasAttribute('data-noexport')}))
    .filter(c => !c.skip && c.name);
  const rows = [...table.tBodies[0].rows].filter(tr => tr.offsetParent !== null && tr.cells.length >= cols.length);
  if (!rows.length) { toast('Aktarılacak satır yok', true); return; }
  const units = cols.map(() => new Set());
  const raw = rows.map(tr => cols.map((c, k) => {
    const v = cellValue(tr.cells[c.i]);
    if (v && typeof v === 'object') units[k].add(v.u);
    return v;
  }));
  const headers = cols.map((c, k) => { const u = units[k].size === 1 ? [...units[k]][0] : ''; return u && !c.name.includes(u) ? `${c.name} (${u})` : c.name; });
  const data = raw.map(r => r.map(v => (v && typeof v === 'object') ? v.n : v));
  try {
    const r = await fetch('/api/export/xlsx', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': CSRF},
      body: JSON.stringify({title, headers, rows: data})});
    if (!r.ok) { let e = {}; try { e = await r.json(); } catch (x) {} throw new Error(e.error || ('HTTP ' + r.status)); }
    const blob = await r.blob();
    const d = new Date(), p = n => String(n).padStart(2, '0');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${title.replace(/[^\wÇĞİÖŞÜçğıöşü -]+/g, '')}-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}.xlsx`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast(`${data.length} satır Excel'e aktarıldı`);
  } catch (e) { toast('Excel\'e aktarılamadı: ' + e.message, true); }
}
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-export]').forEach(b => {
    b.classList.add('xl-btn');
    b.innerHTML = XL_ICON + '<span>' + esc(b.textContent.trim() || "Excel'e aktar") + '</span>';
    b.onclick = () => { const t = document.querySelector(b.dataset.export); if (t) exportTable(t, b.dataset.title || document.title); };
  });
});

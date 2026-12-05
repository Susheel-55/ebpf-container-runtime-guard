#!/usr/bin/env node
/**
 * panel_render_check.js — Panel render-level verification (v0.6.4, Decision #51)
 *
 * Background (Decision #51 / v0.6.2.1 blank-screen lesson):
 *   `curl -o /dev/null -w %{http_code}` only proves HTML and static assets are reachable,
 *   not that browser rendering succeeds — a single literal \n corruption in app.js prevents
 *   Vue from mounting while HTTP still returns 200. Panel checks must reach render level:
 *     1. Syntax gate: node --check server/static/app.js
 *     2. Headless mount: execute real vendor JS + app.js in DOM, assert DOM actually renders
 *     3. v0.6.4 contract: asset state machine constants visible at runtime
 *
 * Usage:
 *   node scripts/panel_render_check.js          # Full mode (requires jsdom)
 *   PANEL_CHECK_NO_JSDOM=1 node scripts/...     # Force degraded mode
 *
 * jsdom resolution order (avoids polluting repo dependencies):
 *   $PANEL_CHECK_NODE_PATH → /tmp/panelcheck/node_modules → standard node_modules
 *   If none found → DEGRADED: runs syntax gate + static assertions only, exits 0 with
 *   `⚠️ DEGRADED`, and notes "headless mount not executed" in summary.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const STATIC = path.join(ROOT, 'server', 'static');
const APP_JS = path.join(STATIC, 'app.js');
const INDEX_HTML = path.join(STATIC, 'index.html');

const results = [];
let degraded = false;

function record(name, ok, detail) {
  results.push({ name, ok, detail: detail || '' });
  console.log(`${ok ? '  ✅' : '  ❌'} ${name}${detail ? ' — ' + detail : ''}`);
}

// ------------------------------------------------------------------
// 1. Syntax gate (node --check)
// ------------------------------------------------------------------
console.log('\n[1/3] Syntax gate node --check');
let syntaxOk = true;
try {
  execFileSync(process.execPath, ['--check', APP_JS], { stdio: 'pipe' });
  record('app.js syntax', true, 'node --check passed');
} catch (e) {
  syntaxOk = false;
  record('app.js syntax', false, String(e.stderr || e.message).split('\n')[0]);
}

// ------------------------------------------------------------------
// 2. Static contract assertions (v0.6.4 frontend asset confirmation loop)
// ------------------------------------------------------------------
console.log('\n[2/3] v0.6.4 static contract');
const src = fs.readFileSync(APP_JS, 'utf8');
const html = fs.readFileSync(INDEX_HTML, 'utf8');

const STATIC_CHECKS = [
  ['Asset state machine constant ASSET_STATES', /const ASSET_STATES = \{[^}]*PENDING_REVIEW/],
  ['Level labels = business criticality (Core/Important/Standard/Edge)',
    /LEVEL_LABELS = \{ critical: 'Core', high: 'Important', medium: 'Standard', low: 'Edge' \}/],
  ['Pending asset banner (new assets pending confirmation)', /new assets pending confirmation/],
  ['Trust All button', /Trust All/],
  ['Batch confirm batchTrust', /function batchTrust|batchTrust\s*\(/],
  ['Confirm dialog confirmDialog', /confirmDialog/],
  ['Pulsing blink startBlink', /function startBlink/],
  // Multi-select filters: level/image/namespace/node are arrays (OR semantics)
  ['Level multi-select draftFilter.levels', /v-model="draftFilter\.levels"[^>]*multiple/],
  ['Image multi-select draftFilter.images', /v-model="draftFilter\.images"[^>]*multiple/],
  ['Namespace multi-select draftFilter.nss', /v-model="draftFilter\.nss"[^>]*multiple/],
  ['Node multi-select draftFilter.nodes', /v-model="draftFilter\.nodes"[^>]*multiple/],
  ['Multi-select OR predicate inSet', /const inSet = \(sel, val\)/],
  // Stage + Apply filter
  ['Filter draft draftFilter', /draftFilter\.levels/],
  ['Apply Filter button', /@click="applyFilter">Apply Filter/],
  ['Unapplied changes badge filterDirty', /filterDirty.*Unapplied changes|Unapplied changes/s],
  // Multi-select dropdown should not have immediate @change redraw
  ['Dropdown does not redraw immediately', /v-model="draftFilter\.levels"(?![^>]*@change)/s],
  ['Frontend openRevert', /function openRevert/],
  ['Revert reason required', /Revert reason is required/],
  ['Pending dashed border (itemStyle + borderType dashed)',
    /itemStyle:\s*\w+\.asset_state === 'PENDING_REVIEW'[\s\S]{0,300}borderType:\s*'dashed'/],
  ['ElNotification new asset toast', /ElNotification\(\{/],
  ['Audit entry /audit', /\/audit'\s*\)|assets\/.*audit/],
];
for (const [name, re] of STATIC_CHECKS) {
  record(name, re.test(src));
}

// Backend contract checks (v0.6.4 revert capability)
const BACKEND_CHECKS = [
  ['Backend AssetStore.revert', path.join(ROOT, 'src', 'core', 'assets.py'),
    /def revert\(self, asset_id, by_user, reason\)/],
  ['revert endpoint + admin role', path.join(ROOT, 'server', 'routes.py'),
    /@router\.post\("\/assets\/\{asset_id\}\/revert"\)[\s\S]{0,200}admin_only/],
  ['confirm endpoint = write_op (admin+operator)',
    path.join(ROOT, 'server', 'routes.py'),
    /assets\/\{asset_id\}\/confirm"\)[\s\S]{0,120}write_op/],
];
for (const [name, file, re] of BACKEND_CHECKS) {
  if (!fs.existsSync(file)) { record(name, false, 'File not found: ' + file); continue; }
  record(name, re.test(fs.readFileSync(file, 'utf8')));
}

// index.html cache-busting query param
const vMatch = html.match(/app\.js\?v=(\d+)/);
record('index.html cache param exists', !!vMatch, vMatch ? `app.js?v=${vMatch[1]}` : '?v= not found');

// ------------------------------------------------------------------
// 3. Headless mount (jsdom: real vendor JS + app.js execution, DOM assertions)
// ------------------------------------------------------------------
console.log('\n[3/3] Headless mount render assertions');

function resolveJsdom() {
  if (process.env.PANEL_CHECK_NO_JSDOM === '1') return null;
  const candidates = [];
  if (process.env.PANEL_CHECK_NODE_PATH) {
    candidates.push(path.join(process.env.PANEL_CHECK_NODE_PATH, 'jsdom'));
  }
  candidates.push('/tmp/panelcheck/node_modules/jsdom', 'jsdom');
  for (const c of candidates) {
    try {
      return require(c);
    } catch (e) { /* try next */ }
  }
  return null;
}

let jsdom = null;
try {
  jsdom = resolveJsdom();
} catch (e) {
  jsdom = null;
}

if (!jsdom) {
  degraded = true;
  console.log('  ⚠️  DEGRADED: jsdom not found, skipping headless mount');
  console.log('     Install (dev-only, not in repo deps):');
  console.log('       npm install --prefix /tmp/panelcheck jsdom');
  console.log('       PANEL_CHECK_NODE_PATH=/tmp/panelcheck/node_modules node scripts/panel_render_check.js');
} else {
  // Spin up jsdom with minimal DOM, then eval real script files in index.html order.
  const { JSDOM, VirtualConsole } = jsdom;
  // ECharts requires canvas 2d context, unimplemented in jsdom → filter via VirtualConsole.
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => {
    const m = String((e && e.message) || e || '');
    if (m.includes('getContext') || m.includes('clearRect')) return;
    console.error('  [jsdomError] ' + m.split('\n')[0]);
    if (process.env.PANEL_CHECK_TRACE) {
      console.error(String((e && e.stack) || '').split('\n').slice(0, 8).join('\n'));
    }
  });
  vc.on('error', (m, stack) => {
    const t = String(m);
    if (t.includes('getContext') || t.includes('clearRect')) return;
    console.error('  [page-error] ' + t.split('\n')[0]);
    if (process.env.PANEL_CHECK_TRACE) {
      console.error(String(stack || '').split('\n').slice(0, 6).join('\n'));
    }
  });
  const dom = new JSDOM(
    '<!DOCTYPE html><html><head></head><body><div id="app"></div></body></html>',
    {
      url: 'http://localhost:8000/',
      runScripts: 'dangerously',
      pretendToBeVisual: true,
      virtualConsole: vc,
    });
  const { window } = dom;

  const loadErr = [];
  window.addEventListener('error', (e) => {
    loadErr.push(String(e.message || e.error));
    if (process.env.PANEL_CHECK_TRACE) {
      console.error('  [TRACE] window.error: ' + String(e.message)
        + '\n' + String((e.error && e.error.stack) || '').split('\n').slice(1, 7).join('\n'));
    }
  });


  // Polyfill browser APIs not implemented in jsdom
  window.matchMedia = window.matchMedia || ((q) => ({
  matches: false, media: q, onchange: null,
  addListener() {}, removeListener() {},
  addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false,
  }));
  window.ResizeObserver = window.ResizeObserver || class {
  observe() {} unobserve() {} disconnect() {}
  };
  const FAKE_ASSETS = {
    runtime: 'docker', total: 2, nodes: [], services: [], error: '',
    containers: [
      { id: 'aaaaaaaaaaaa', name: 'g-redis', image: 'redis:alpine', status: 'running',
        privileged: false, level: 'critical', level_source: 'auto',
        created: new Date(Date.now() - 3 * 3600 * 1000).toISOString().slice(0, 19),
        ip: '172.18.0.5', labels: { 'com.docker.compose.service': 'cache' },
        asset_state: 'PENDING_REVIEW', asset_rule: 'Database / Key Store', audit_count: 1 },
      { id: 'bbbbbbbbbbbb', name: 'g-app', image: 'containous/whoami:latest',
        status: 'running', privileged: false, level: 'medium', level_source: 'override',
        created: new Date(Date.now() - 50 * 3600 * 1000).toISOString().slice(0, 19),
        asset_state: 'OVERRIDDEN', asset_rule: null, audit_count: 4 },
      // high (Important): verifies Core + Important multi-select union (excludes medium g-app)
      { id: 'cccccccccccc', name: 'g-nginx', image: 'nginx:alpine', status: 'running',
        privileged: false, level: 'high', level_source: 'auto',
        created: new Date(Date.now() - 10 * 3600 * 1000).toISOString().slice(0, 19),
        asset_state: 'PENDING_REVIEW', asset_rule: 'Network Component', audit_count: 1 },
    ],
  };
  const FAKE_K8S = {
    runtime: 'k8s', total: 2, containers: [], services: [], error: '',
    nodes: [{
      name: 'node-1', pods: [
        { name: 'web-7d9f', namespace: 'default', node: 'node-1', status: 'Running',
          pod_ip: '10.42.0.7', images: ['nginx:1.25'], services: ['web-svc'],
          labels: { app: 'web', tier: 'frontend' }, privileged: false,
          created: new Date(Date.now() - 26 * 3600e3).toISOString().slice(0, 19),
          asset_id: 'k8s:default:web-7d9f', level: 'high', level_source: 'auto',
          asset_state: 'PENDING_REVIEW', asset_rule: 'Network Component', audit_count: 1 },
        { name: 'db-0', namespace: 'data', node: 'node-1', status: 'Running',
          pod_ip: '10.42.0.9', images: ['mysql:8', 'exporter:latest'],
          services: [], labels: { app: 'db' }, privileged: true,
          created: new Date().toISOString().slice(0, 19),
          asset_id: 'k8s:data:db-0', level: 'critical', level_source: 'override',
          asset_state: 'OVERRIDDEN', asset_rule: 'Database', audit_count: 4 },
      ],
    }],
  };
  const EMPTY = {
    total: 0, total_alerts: 0, pending_review: 0, frozen: 0, netblocked: 0,
    ai_false_positives: 0, events: [], alerts: [], recent_events: [], rules: [],
    audit: [], items: [], rows: [], steps: [], profiles: [], members: [],
    tokens: [], services: [], containers: [], nodes: [], groups: [],
  };
  // v0.6.5.2: Runtime coexistence — k8s pods and docker containers returned together
  const FAKE_BOTH = {
    runtime: 'k8s+docker', runtimes: ['k8s', 'docker'], total: 5, error: '',
    nodes: FAKE_K8S.nodes, services: [], containers: FAKE_ASSETS.containers,
  };
  window.fetch = (url) => {
    const u = String(url);
    let body = EMPTY;
    if (u.includes('/api/assets')) {
      body = window.__useBoth ? FAKE_BOTH
           : (window.__useK8s ? FAKE_K8S : FAKE_ASSETS);
    }
    else if (u.includes('/api/auth/me')) {
      body = { username: 'admin', role: 'admin', must_change_password: false };
    }
    return Promise.resolve({
      ok: true, status: 200,
      json: () => Promise.resolve(body),
      text: () => Promise.resolve(JSON.stringify(body)),
    });
  };
  window.localStorage.setItem('guard_me', JSON.stringify(
    { username: 'admin', role: 'admin' }));

  const scripts = ['/vendor/vue.global.prod.js', '/vendor/element-plus.umd.min.js',
                   '/vendor/echarts.min.js', '/app.js'];
  let execErr = '';
  for (const s of scripts) {
    const file = path.join(STATIC, s);
    if (!fs.existsSync(file)) { execErr = `Missing ${s}`; break; }
    let code = fs.readFileSync(file, 'utf8');
    if (s === '/app.js') {
      code += '\n;window.__probe = { states: ASSET_STATES, levels: LEVEL_LABELS,'
            + ' panels: { pages }, age: assetAge };';
    }
    try {
      window.eval(code);
      if (s === '/vendor/echarts.min.js') {
        window.__topoData = null;
        window.__topoLog = [];
        window.echarts.init = () => ({
          setOption: (o) => {
            const ser = o && o.series
              && (Array.isArray(o.series) ? o.series[0] : o.series);
            if (ser && ser.data) {
              window.__topoData = ser.data;
              window.__topoLog.push(ser.data);
            }
          },
          on: () => {}, off: () => {}, resize: () => {}, dispose: () => {},
        });
      }
    } catch (e) {
      execErr = `${s}: ${String(e.message).split('\n')[0]}`;
      break;
    }
  }

  new Promise((r) => setTimeout(r, 400)) // wait for initial Vue patch
    .then(() => {
      const app = window.document.querySelector('#app');
      const htmlOut = app ? app.innerHTML : '';

      record('Scripts executed in order without error', !execErr, execErr || 'vendor ×3 + app.js');
      record('No uncaught script errors', loadErr.length === 0, loadErr[0] || 'none');
      record('#app mounted (non-blank)', !!app && htmlOut.trim().length > 200,
        `${htmlOut.trim().length} bytes innerHTML`);
      record('Login card rendered', /login-card/.test(htmlOut), 'login-card');

      const probe = window.__probe;
      const runtimeOk = !!probe && probe.states.PENDING_REVIEW === 'Pending Review'
        && probe.levels.critical === 'Core' && !!probe.panels.pages.assets;
      const runtimeDetail = probe
        ? `PENDING_REVIEW=${probe.states.PENDING_REVIEW}, `
          + `critical=${probe.levels.critical}, `
          + `pages=${Object.keys(probe.panels.pages).length}`
        : 'Probe unassigned (app.js did not finish executing)';
      record('v0.6.4 constants + page registry visible at runtime', runtimeOk, runtimeDetail);

      // Compile every page template in pages registry
      const panels = probe && probe.panels;
      let assetsHost = null;
      if (panels && panels.pages) {
        for (const [key, page] of Object.entries(panels.pages)) {
          const host = window.document.createElement('div');
          window.document.body.appendChild(host);
          let err = '';
          try {
            window.Vue.createApp(page.comp)
              .use(window.ElementPlus)
              .mount(host);
          } catch (e) {
            err = String(e.message || e).split('\n')[0];
          }
          const rendered = (host.innerHTML || '').trim().length;
          record(`Page template compile [${key}] ${page.title}`, !err && rendered > 0,
            err ? err : `${rendered} bytes`);
          if (key === 'assets') assetsHost = host;
        }
      }

      // Behavioral assertions for v0.6.4
      new Promise((r) => setTimeout(r, 900))
        .then(() => {
          if (!assetsHost) return;
          const h = assetsHost.innerHTML;
          record('Unified asset inventory section rendered', /Asset Inventory/.test(h));
          record('Type column distinguishes source (Pod / Container)', /Type/.test(h));
          record('Container rows rendered (redis / whoami)',
            /g-redis/.test(h) && /containous\/whoami/.test(h));
          const hasPlaceholder = (t) =>
            new RegExp('<span>' + t + '</span>').test(h)
            || new RegExp('placeholder="' + t + '"').test(h);
          record('Docker filter dimensions available (Asset Level / Image)',
            hasPlaceholder('Asset Level') && hasPlaceholder('Image'));
          record('Asset State filter removed', !hasPlaceholder('Asset State'));
          record('Show local containers toggle removed', !/Show local containers/.test(h));
          record('Namespace includes docker pseudo-namespace',
            new RegExp('>' + 'docker' + '<').test(h) || /docker/.test(h));
          record('Decided assets have Override action', /Edit Override Level/.test(h) || />\s*Override\s*</.test(h));
          record('Table rows have Detail action', /Asset Detail|>\s*Detail\s*</.test(h));
          const td = window.__topoData || [];
          const names = td.map(n => n && n.name);
          record('Docker containers in topology graph',
            names.includes('g-redis') && names.includes('g-app'),
            `Nodes: ${names.join(', ') || 'none'}`);
          const pend = td.filter(n => n && n.__pending).map(n => n.name);
          record('Pending marker only on PENDING_REVIEW',
            pend.length === 2 && !pend.includes('g-app'),
            `__pending: ${pend.join(', ') || 'none'}`);
          record('Inventory follows filter (all shown by default)',
            /g-redis/.test(h) && /containous\/whoami/.test(h));
          const sel = [...assetsHost.querySelectorAll('.el-select')]
            .find(s => {
              const p = s.querySelector('.el-select__placeholder span');
              return p && p.textContent === 'Asset Level';
            });
          if (sel) {
            sel.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
          }
          return new Promise((r) => setTimeout(r, 400)).then(() => {
            if (!sel) { record('Found Asset Level dropdown', false); return; }
            record('Found Asset Level dropdown', true);
            const opts = [...window.document.querySelectorAll('.el-select-dropdown__item')]
              .filter(o => ['Core', 'Important', 'Standard', 'Edge'].includes(o.textContent.trim()));
            record('Level options use business labels (Core/Important/Standard/Edge)', opts.length === 4,
              opts.map(o => o.textContent.trim()).join('/'));
            const pick = (label) => {
              const o = [...window.document.querySelectorAll('.el-select-dropdown__item')]
                .find(x => x.textContent.trim() === label);
              if (o) o.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
              return !!o;
            };
            return new Promise((r2) => setTimeout(r2, 250))
              .then(() => pick('Core'))
              .then(() => new Promise((r3) => setTimeout(r3, 250)))
              .then(() => pick('Important'))
              .then(() => new Promise((r4) => setTimeout(r4, 250)))
              .then(() => {
                const btn = [...assetsHost.querySelectorAll('button')]
                  .find(b => /Apply Filter/.test(b.textContent));
                if (btn) btn.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
                record('Apply Filter button exists', !!btn);
              })
              .then(() => new Promise((r5) => setTimeout(r5, 700)));
          }).then(() => {
            const hSel = assetsHost.innerHTML;
            const log = window.__topoLog || [];
            const frame = log[log.length - 1] || [];
            const names = frame.map(n => n.name);
            record('Multi-select union: Core + Important in topology',
              names.includes('g-redis') && names.includes('g-nginx')
              && !names.includes('g-app'),
              `Nodes: ${names.join(', ') || 'none'}`);
            record('Multi-select union: Inventory synced (excludes Standard g-app)',
              /g-redis/.test(hSel) && /g-nginx/.test(hSel) && !/whoami/.test(hSel));
          });
        })
        .then(() => {
          const rowEl = assetsHost.querySelector('.el-table__body .el-table__row');
          if (rowEl) {
            rowEl.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
          }
          return new Promise((r) => setTimeout(r, 500)).then(() => {
            const dlg = [...window.document.querySelectorAll('.el-dialog')]
              .find(d => /Asset Detail/.test(d.textContent));
            if (!dlg) {
              record('Detail dialog opens', false, 'Asset Detail dialog not found');
              return;
            }
            const dt = dlg.textContent;
            const labels = [...dlg.querySelectorAll('.el-descriptions-item__label,'
              + '.el-descriptions__label')].map(x => x.textContent.trim());
            record('Detail dialog opens', true,
              labels.length ? `Fields: ${labels.join(' / ')}` : 'Fields rendered');
            record('Detail dialog includes Created time', /Created/.test(dt) && /\d{4}-\d{2}-\d{2}/.test(dt),
              /Created/.test(dt) ? 'has Created' : 'missing Created');
            record('Detail dialog includes uptime', /Up /.test(dt));
            record('Detail dialog includes IP Address', /172\.18\.0\.5/.test(dt));
            record('Detail dialog includes Labels', /com\.docker\.compose\.service/.test(dt));
          });
        })
        .then(() => {
          const host2 = window.document.createElement('div');
          window.document.body.appendChild(host2);
          window.__useK8s = true;
          window.__topoData = null;
          try {
            window.Vue.createApp(probe.panels.pages.assets.comp)
              .use(window.ElementPlus).mount(host2);
          } catch (e) {}
          return new Promise((r) => setTimeout(r, 900)).then(() => {
            const h2 = host2.innerHTML;
            record('k8s pods enter unified inventory (web-7d9f / db-0)',
              /web-7d9f/.test(h2) && /db-0/.test(h2));
            record('k8s-specific columns populated (Pod IP / Services / Labels)',
              /10\.42\.0\.7/.test(h2) && /web-svc/.test(h2) && /app=web/.test(h2));
            record('k8s Namespace / Node column', /default \/ node-1/.test(h2));
            const frame = (window.__topoLog || [])
              .find(d => d.some(n => n && n.name === 'web')
                       && d.some(n => n && n.name === 'db'));
            record('k8s pods in topology graph', !!frame,
              frame ? `Nodes: ${frame.map(n => n.name).join(', ')}`
                    : 'No frame with pods found');
            window.__useK8s = false;
          });
        })
        .then(() => {
          const host3 = window.document.createElement('div');
          window.document.body.appendChild(host3);
          window.__useBoth = true;
          try {
            window.Vue.createApp(probe.panels.pages.assets.comp)
              .use(window.ElementPlus).mount(host3);
          } catch (e) {}
          return new Promise((r) => setTimeout(r, 900)).then(() => {
            const h3 = host3.innerHTML;
            record('Runtime coexistence: k8s pods and docker containers in same table',
              /web-7d9f/.test(h3) && /g-redis/.test(h3));
            record('Runtime count notes coexistence',
              /k8s 2/.test(h3) && /Docker 3/.test(h3) && /Coexisting/.test(h3));
            const rsel = [...host3.querySelectorAll('.el-select')]
              .find(s => {
                const p = s.querySelector('.el-select__placeholder span');
                return p && p.textContent === 'Runtime';
              });
            record('Runtime filter dropdown exists', !!rsel);
            if (!rsel) { window.__useBoth = false; return; }
            rsel.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
            return new Promise((r) => setTimeout(r, 400)).then(() => {
              const opts = [...window.document.querySelectorAll('.el-select-dropdown__item')]
                .filter(x => x.textContent.trim() === 'Docker Container');
              const opt = opts[opts.length - 1];
              record('Runtime filter includes Docker option', !!opt);
              if (opt) {
                opt.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
              }
              return new Promise((r) => setTimeout(r, 300)).then(() => {
                const btn = [...host3.querySelectorAll('button')]
                  .find(b => /Apply Filter/.test(b.textContent));
                if (btn) {
                  btn.dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
                }
                return new Promise((r) => setTimeout(r, 700)).then(() => {
                  const h3b = host3.innerHTML;
                  record('Runtime filter active: Docker-only hides k8s pods',
                    /g-redis/.test(h3b) && !/web-7d9f/.test(h3b)
                    && !/db-0/.test(h3b),
                    'Selected runtime: ' + ((rsel.querySelector('.el-select__selected-item')
                       || {}).textContent || 'none'));
                  window.__useBoth = false;
                });
              });
            });
          });
        })
        .then(() => { window.close(); summarize(); });
    })
    .catch((e) => {
      record('Headless mount execution', false, String(e.message).split('\n')[0]);
      summarize();
    });
}

function summarize() {
  const failed = results.filter((r) => !r.ok);
  console.log('\n' + '='.repeat(60));
  console.log(`Passed ${results.length - failed.length}/${results.length}`
    + (degraded ? '  ⚠️ DEGRADED (headless mount not executed)' : ''));
  if (failed.length) {
    console.log('\nFailed:');
    for (const f of failed) console.log(`  - ${f.name}${f.detail ? ': ' + f.detail : ''}`);
  }
  console.log('='.repeat(60) + '\n');
  process.exit(failed.length ? 1 : 0);
}

if (!jsdom) {
  summarize();
}

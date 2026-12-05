/* eBPF Container Guard — Security Panel SPA (v0.5.6)
 * Vue3 + Element Plus CDN, zero-build, hash routing.
 * Pages: overview / alerts / review_queue / behavior_log / rules / ai_rules / settings / members
 */
const { createApp, ref, reactive, computed, onMounted, onUnmounted } = Vue;
const ElMessage = ElementPlus.ElMessage;
const ElMessageBox = ElementPlus.ElMessageBox;
const ElNotification = ElementPlus.ElNotification;

/* ================================================================
 * API Wrapper
 * ================================================================ */
async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...opts,
  });
  if (res.status === 401) {
    location.hash = '#/login';
    throw new Error('Not logged in');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
  return data;
}
const get = (p) => api(p);
const post = (p, body) => api(p, { method: 'POST', body: JSON.stringify(body) });
const put = (p, body) => api(p, { method: 'PUT', body: JSON.stringify(body) });

/* ================================================================
 * Utilities
 * ================================================================ */
const fmtTime = (t) => t ? String(t).replace('T', ' ').slice(0, 19) : '—';
// Human-readable asset uptime: easy to distinguish newly started containers from long-running assets.
//   Both Docker and k8s provide UTC timestamps; append 'Z' when timezone suffix is missing to parse as UTC (matches backend)
const assetAge = (created) => {
  if (!created) return '';
  const s0 = String(created).replace(' ', 'T');
  const t = Date.parse(/[Zz]$|[+-]\d{2}:\d{2}$/.test(s0) ? s0 : s0 + 'Z');
  if (!t || Number.isNaN(t)) return '';
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 60) return s + 's';
  const m = Math.floor(s / 60); if (m < 60) return m + 'm';
  const h = Math.floor(m / 60); if (h < 24) return h + 'h';
  const d = Math.floor(h / 24);
  return d + 'd' + (h % 24 ? ' ' + (h % 24) + 'h' : '');
};
// Unix epoch seconds → local time (toISOString is UTC)
const fmtTs = (ts) => {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} `
       + `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};
const sevClass = (s) => `sev-${(s || 'low').toLowerCase()}`;
const sevTag = (s) => {
  const m = { CRITICAL: 'danger', HIGH: 'warning', MEDIUM: 'primary', LOW: 'info' };
  return m[(s || '').toUpperCase()] || 'info';
};
// Role → display label + color (admin yellow / operator purple / analyst blue)
const ROLE_LABELS = { admin: 'Admin', operator: 'Operator', analyst: 'Analyst' };
const ROLE_COLORS = { admin: '', operator: '#722ed1', analyst: '' };
const ROLE_TYPES = { admin: 'warning', operator: 'danger', analyst: 'primary' };
// Role rank (matches backend ROLE_RANK, used for grantee filtering)
const ROLE_RANK = { admin: 3, operator: 2, analyst: 1 };

function usePolling(fn, ms) {
  onMounted(() => { fn(); state.timer = setInterval(fn, ms); });
  onUnmounted(() => clearInterval(state.timer));
}
const state = { timer: null };

/* ================================================================
 * Asset State Machine Constants (v0.6.4, ADR-050) — aligned with backend src/core/assets.py
 * asset_state: PENDING_REVIEW / CONFIRMED / OVERRIDDEN
 * level: critical / high / medium / low, level_source: auto / override
 * ================================================================ */
const ASSET_STATES = { PENDING_REVIEW: 'Pending Review', CONFIRMED: 'Confirmed', OVERRIDDEN: 'Overridden' };
const ASSET_STATE_TYPES = { PENDING_REVIEW: 'warning', CONFIRMED: 'success', OVERRIDDEN: 'primary' };
const LEVEL_TYPES = { critical: 'danger', high: 'warning', medium: 'primary', low: 'info' };
// Asset classification = business criticality, NOT vulnerability severity (CVSS Critical/High/Medium/Low).
// Semantics differ: an "Edge" asset can still run a service with a critical vulnerability.
// Data values remain critical/high/medium/low (compatible with config/assets.yaml + existing logs/assets.yaml);
// only display labels are customized here.
const LEVEL_LABELS = { critical: 'Core', high: 'Important', medium: 'Standard', low: 'Edge' };
const ASSET_LEVEL_OPTIONS = ['critical', 'high', 'medium', 'low'];
// Multi-select filter predicate: empty selection = no restriction; otherwise match any (OR semantics).
// Defined at top level so both buildTopo() and matchAsset() (list) share the exact same logic,
// preventing topology and inventory list filter results from diverging.
const inSet = (sel, val) => !sel || !sel.length || sel.indexOf(val) !== -1;
// Pseudo-namespace for docker containers: they have no k8s namespace, but need a filterable grouping dimension.
// Shown unified in the namespace dropdown rather than a separate "Show local containers" toggle —
// docker containers can only come from the monitored host itself.
const DOCKER_NS = 'docker';
// v0.6.4: group name for docker-mode containers in topology (no node/namespace dimension)
const DOCKER_GROUP = 'Local Docker';

/* ================================================================
 * Login Page
 * ================================================================ */
const LoginPage = {
  props: ['onLoggedIn'],
  template: `
  <div class="login-wrap">
    <div class="login-card">
      <h1>🛡️ eBPF Container Guard</h1>
      <p class="sub">Container Escape Detection & Defense · Security Operations Panel</p>
      <el-form :model="f" @submit.prevent="doLogin" label-position="top">
        <el-form-item label="Username"><el-input v-model="f.username" placeholder="admin" /></el-form-item>
        <el-form-item label="Password"><el-input v-model="f.password" type="password" show-password
          placeholder="••••••••" @keyup.enter="doLogin" /></el-form-item>
        <el-button type="primary" style="width:100%" :loading="loading" @click="doLogin">Sign In</el-button>
      </el-form>
      <p v-if="hint" style="margin-top:12px;font-size:12px;color:var(--warn)">{{ hint }}</p>
    </div>
  </div>`,
  setup(props) {
    const f = reactive({ username: 'admin', password: '' });
    const loading = ref(false);
    const hint = ref('');
    async function doLogin() {
      loading.value = true;
      try {
        await post('/api/auth/login', f);
        props.onLoggedIn && props.onLoggedIn();
        // Forced password change is intercepted by App via must_change_password
        location.hash = '#/overview';
      } catch (e) { ElMessage.error(e.message); }
      loading.value = false;
    }
    return { f, loading, hint, doLogin };
  },
};

/* ================================================================
 * Overview
 * ================================================================ */
const OverviewPage = {
  template: `
  <div>
    <div class="page-title">Overview <span class="sub">Real-time Detection Metrics</span></div>
    <div class="kpi-row">
      <div class="kpi-card clickable" @click="goAlerts('all')"><div class="label">Total Alerts</div><div class="value accent">{{ s.total_alerts }}</div></div>
      <div class="kpi-card clickable" @click="goPage('review')"><div class="label">Pending Review</div><div class="value warn">{{ s.pending_review }}</div></div>
      <div class="kpi-card clickable" @click="goAlerts('netblocked')"><div class="label">Network Blocked</div><div class="value warn">{{ s.netblocked }}</div></div>
      <div class="kpi-card clickable" @click="goAlerts('aifp')"><div class="label">AI False Positives</div><div class="value ok">{{ s.ai_false_positives }}</div></div>
      <div class="kpi-card clickable" @click="goAlerts('all')"><div class="label">Frozen Containers</div><div class="value danger">{{ s.frozen }}</div></div>
    </div>
    <div class="panel">
      <h3>AI Analysis Config
        <el-tag v-if="s.ai_config && s.ai_config.api_key_masked" size="small" type="success" style="margin-left:10px">
          {{ s.ai_config.model }} · {{ s.ai_config.api_key_masked }}
        </el-tag>
        <el-tag v-else size="small" type="info" style="margin-left:10px">Not Configured</el-tag>
      </h3>
    </div>
    <div class="panel">
      <h3>Recent Events</h3>
      <el-table :data="s.recent_events" size="small" stripe @row-click="openEventDetail">
        <el-table-column label="Time" width="170"><template #default="{row}">{{ fmtTime(row.timestamp) }}</template></el-table-column>
        <el-table-column label="Container" width="200"><template #default="{row}"><span class="mono">{{ row.container_id }}</span></template></el-table-column>
        <el-table-column label="Rule" min-width="180"><template #default="{row}">
          <span class="ev-rule">{{ row.rule }}</span></template></el-table-column>
        <el-table-column label="Severity" width="100"><template #default="{row}">
          <el-tag :type="sevTag(row.severity)" size="small">{{ row.severity }}</el-tag></template></el-table-column>
        <el-table-column label="Action" width="140"><template #default="{row}">
          <span v-if="row.action_status === 'executed'" class="mono" style="color:var(--ok)">{{ row.action }}</span>
          <span v-else class="mono" style="color:var(--muted)">{{ row.action }} ({{ row.action_status }})</span>
        </template></el-table-column>
      </el-table>
    </div>
  </div>`,
  setup() {
    const s = reactive({ total_alerts: 0, pending_review: 0, frozen: 0, netblocked: 0,
      ai_false_positives: 0, ai_config: null, recent_events: [] });
    async function load() {
      try { Object.assign(s, await get('/api/overview/stats')); } catch (e) {}
    }
    function goAlerts(f) {
      // OverviewPage scope has no route — just update hash; App's onHash handles page switching
      location.hash = '#/alerts?filter=' + f;
    }
    function goPage(key) { location.hash = '#' + key; }    usePolling(load, 3000);
    return { s, fmtTime, sevTag, goAlerts, goPage, openEventDetail };
  },
};

/* ================================================================
 * Alerts
 * ================================================================ */
const AlertsPage = {
  template: `
  <div>
    <div class="page-title">Alert Stream <span class="sub">Latest {{ events.length }} events
      <el-tag v-if="curFilter !== 'all'" size="small" closable @close="clearFilter"
              style="margin-left:8px">{{ filterLabel }}</el-tag>
    </span></div>
    <div class="panel" style="display:flex;gap:12px;align-items:center;padding:12px 18px;flex-wrap:wrap">
      <el-input v-model="q.container" placeholder="Search container (fuzzy)" style="width:220px"
                clearable size="small" @input="load" />
      <el-select v-model="q.rule" placeholder="Rule" clearable size="small" style="width:200px"
                 @change="load">
        <el-option v-for="r in ruleOptions" :key="r" :label="r" :value="r" />
      </el-select>
      <el-select v-model="q.severity" placeholder="Severity" clearable size="small" style="width:120px"
                 @change="load">
        <el-option v-for="s in ['CRITICAL','HIGH','MEDIUM','LOW']" :key="s" :label="s" :value="s" />
      </el-select>
      <el-button v-if="q.container || q.rule || q.severity" size="small" @click="resetFilter">Clear Filters</el-button>
    </div>
    <div class="panel">
      <el-table :data="events" size="small" stripe max-height="70vh"
                @row-click="openEventDetail">
        <el-table-column label="Time" width="170"><template #default="{row}">{{ fmtTime(row.timestamp) }}</template></el-table-column>
        <el-table-column label="Container" width="200"><template #default="{row}"><span class="mono">{{ row.container_id }}</span></template></el-table-column>
        <el-table-column label="Rule" min-width="180"><template #default="{row}">
          <span class="ev-rule">{{ row.rule }}</span></template></el-table-column>
        <el-table-column label="Severity" width="100"><template #default="{row}">
          <el-tag :type="sevTag(row.severity)" size="small">{{ row.severity }}</el-tag></template></el-table-column>
        <el-table-column label="Process" width="150"><template #default="{row}">
          <span class="mono">{{ row.event?.comm || '—' }} ({{ row.event?.pid || '?' }})</span></template></el-table-column>
        <el-table-column label="Action" width="150"><template #default="{row}">
          <span class="mono" :style="{color: row.action_status === 'executed' ? 'var(--ok)' : 'var(--muted)'}">
            {{ row.action }} {{ row.action_status === 'executed' ? '' : '/' + row.action_status }}</span></template></el-table-column>
        <el-table-column label="Decision" width="110"><template #default="{row}">
          <el-tag v-if="row.human_decision" :type="row.human_decision === 'confirmed' ? 'danger' : 'success'" size="small">
            {{ row.human_decision }}</el-tag>
          <span v-else style="color:var(--muted)">—</span></template></el-table-column>
      </el-table>
    </div>
  </div>`,
  setup() {
    const events = ref([]);
    const curFilter = ref('all');
    const filterLabel = computed(() =>
      ({ netblocked: 'Netblocked Only', aifp: 'AI False Positives Only' }[curFilter.value] || ''));
    const q = reactive({ container: '', rule: '', severity: '' });
    const ruleOptions = ref([]);
    async function load() {
      try {
        const p = new URLSearchParams();
        if (curFilter.value !== 'all') p.set('filter', curFilter.value);
        if (q.container) p.set('container', q.container);
        if (q.rule) p.set('rule', q.rule);
        if (q.severity) p.set('severity', q.severity);
        events.value = (await get('/api/alerts?' + p)).events;
        // Rule dropdown options (deduplicated from all events)
        if (ruleOptions.value.length === 0) {
          const all = (await get('/api/alerts?limit=200')).events;
          ruleOptions.value = [...new Set(all.map(e => e.rule))].sort();
        }
      } catch (e) {}
    }
    function readHash() {
      const m = location.hash.match(/filter=(\w+)/);
      curFilter.value = m ? m[1] : 'all';
      load();
    }
    function clearFilter() {
      location.hash = '#/alerts';
      curFilter.value = 'all';
      load();
    }
    function resetFilter() {
      q.container = ''; q.rule = ''; q.severity = '';
      load();
    }
    onMounted(() => {
      readHash();
      window.addEventListener('hashchange', readHash);  // v0.6.4 M1: removed on component unmount
      state.timer = setInterval(load, 3000);
    });
    onUnmounted(() => {
      window.removeEventListener('hashchange', readHash);
      clearInterval(state.timer);
    });
    return { events, curFilter, filterLabel, clearFilter, resetFilter, q, ruleOptions,
             openEventDetail, fmtTime, sevTag };
  },
};

/* ================================================================
 * Review queue
 * ================================================================ */
const ReviewPage = {
  template: `
  <div>
    <!-- v0.6.4 Batch Toolbar -->
    <div class="panel" style="display:flex;align-items:center;gap:12px;padding:10px 18px;margin-bottom:14px">
      <el-checkbox :model-value="allSelected" @change="toggleSelectAll">Select All</el-checkbox>
      <span style="font-size:13px;color:var(--muted)">Selected <b style="color:var(--accent)">{{ selectedIds.length }}</b> groups</span>
      <div style="margin-left:auto;display:flex;gap:8px">
        <el-button type="danger" size="small" :disabled="!selectedIds.length" @click="batchDecide('confirmed')">Batch Confirm Attack</el-button>
        <el-button type="warning" size="small" :disabled="!selectedIds.length" @click="openBatchIgnore">Batch Ignore</el-button>
      </div>
    </div>

    <div v-if="groups.length === 0" class="panel" style="color:var(--muted)">No events pending review 🎉</div>
    <el-collapse v-model="openNames" style="margin-bottom:18px" @change="onExpand">
      <el-collapse-item v-for="g in groups" :key="g.container_id" :name="g.container_id">
        <template #title>
          <div style="display:flex;align-items:center;gap:12px;flex:1;min-width:0">
            <el-checkbox :model-value="isSelected(g.container_id)" @click.stop="toggleSelect(g, $event)" />
            <span class="mono" style="font-weight:600">{{ g.container_id }}</span>
            <el-tag size="small" :type="g.event_count > 10 ? 'danger' : 'warning'">{{ g.event_count }} events</el-tag>
            <el-tag v-if="g.profile" size="small" type="info" style="max-width:300px;overflow:hidden;text-overflow:ellipsis">
              {{ g.profile.image }} · {{ g.profile.status }}
              <template v-if="g.profile.privileged"> · Privileged</template>
            </el-tag>
            <span style="font-size:12px;color:var(--muted)">Click to expand details</span>
          </div>
          <div style="display:flex;align-items:center;gap:8px;margin-right:12px">
            <el-button type="danger" size="small" @click.stop="openConfirm(g)">Confirm Attack</el-button>
            <el-button type="warning" size="small" @click.stop="openIgnore(g)">Ignore</el-button>
          </div>
        </template>
        <div style="padding:0 4px">
          <el-descriptions v-if="g.profile" :column="3" size="small" border style="margin-bottom:10px">
            <el-descriptions-item label="Image">{{ g.profile.image }}
              <el-tag size="small" :type="g.profile.runtime === 'k8s' ? 'primary' : 'success'"
                      style="margin-left:6px">{{ g.profile.runtime === 'k8s' ? 'k8s' : 'docker' }}</el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="Status">{{ g.profile.status }}</el-descriptions-item>
            <el-descriptions-item label="Privileged">
            <el-tag size="small" :type="g.profile.privileged ? 'danger' : 'primary'">{{ g.profile.privileged ? 'Yes' : 'No' }}</el-tag></el-descriptions-item>
            <el-descriptions-item label="Ports/IP">{{ g.profile.ports }}</el-descriptions-item>
            <el-descriptions-item label="Created">{{ g.profile.created }}</el-descriptions-item>
            <el-descriptions-item label="PID">{{ g.profile.pid }}</el-descriptions-item>
          </el-descriptions>
          <p v-else style="font-size:12px;color:var(--muted);margin-bottom:10px">Loading profile…</p>
          <!-- v0.6.7: Row click opens event detail — queue only shows time/rule/process,
               missing "why it triggered" (target_path / fstype / request / T2 confidence).
               Detail modal reads events.log tail without depending on slow profile API. -->
          <el-table :data="g.events" size="small" @row-click="openEventDetail">
            <el-table-column label="Time" width="160"><template #default="{row}">{{ fmtTime(row.timestamp) }}</template></el-table-column>
            <el-table-column label="Rule" min-width="170"><template #default="{row}"><span class="ev-rule">{{ row.rule }}</span></template></el-table-column>
            <el-table-column label="Process" width="140"><template #default="{row}">
              <span class="mono">{{ row.event?.comm || '—' }}</span></template></el-table-column>
            <el-table-column label="AI Analysis" min-width="200"><template #default="{row}">
              <template v-if="row.ai">
                <el-tag :type="row.ai.ai_verdict === 'true_positive' ? 'danger' : 'success'" size="small">
                  {{ row.ai.ai_verdict === 'true_positive' ? 'True Positive' : 'False Positive' }} {{ row.ai.ai_confidence }}%</el-tag>
                <div style="font-size:12px;color:var(--muted);margin-top:4px">{{ row.ai.ai_report }}</div>
              </template>
              <el-button v-else size="small" text type="primary"
                         :loading="aiBusy[row.timestamp]"
                         @click.stop="requestAI(row)">🤖 Request Analysis</el-button>
            </template></el-table-column>
          </el-table>
        </div>
      </el-collapse-item>
    </el-collapse>

    <!-- Confirm attack modal -->
    <el-dialog v-model="confirmDlg.show" :title="confirmDlg.title" width="520px">
      <div v-if="confirmDlg.g" style="line-height:1.9">
        <p style="margin-bottom:10px">This container matched <b>{{ confirmDlg.g.event_count }}</b> attack events. Confirming will</p>
        <p style="margin-bottom:8px">
          <el-tag type="danger" size="small" style="margin-right:6px" v-for="(r,c) in confirmDlg.rules" :key="c">{{ r }}</el-tag>
        </p>
        <p style="color:var(--muted);font-size:13px">Confirm attack → trigger response (freeze/network block). This action is irreversible (can be reverted later).</p>
      </div>
      <template #footer>
        <el-button size="small" @click="confirmDlg.show=false">Cancel</el-button>
        <el-button type="danger" size="small" @click="doConfirm">Confirm Attack & Trigger Response</el-button>
      </template>
    </el-dialog>

    <!-- Ignore modal -->
    <el-dialog v-model="ignoreDlg.show" :title="ignoreDlg.title" width="600px">
      <div v-if="ignoreDlg.ids.length">
        <p style="margin-bottom:12px;color:var(--muted)">Selected <b style="color:var(--accent)">{{ ignoreDlg.ids.length }}</b> groups ({{ ignoreDlg.events }} events)</p>

        <!-- Reason category -->
        <el-form label-width="120px" label-position="right">
          <el-form-item label="Reason Type">
            <el-radio-group v-model="ignoreDlg.decision">
              <el-radio label="dismissed">False Positive / Dismiss</el-radio>
              <el-radio label="ignored">Allow / Other Reason (testing, business need)</el-radio>
            </el-radio-group>
          </el-form-item>
          <el-form-item :label="ignoreDlg.decision === 'dismissed' ? 'Why False Positive' : 'Allow Reason'">
            <el-input v-model="ignoreDlg.reason" type="textarea" :rows="2"
                      placeholder="Required — recorded for AI baseline learning and audit" />
          </el-form-item>
          <el-form-item label="Add to Whitelist">
            <el-switch v-model="ignoreDlg.whitelist" />
            <span style="font-size:12px;color:var(--muted);margin-left:8px">
              {{ ignoreDlg.whitelist ? 'Suppress similar alerts while valid (manageable/renewable)' : 'Off: allow this time only' }}</span>
          </el-form-item>
          <template v-if="ignoreDlg.whitelist">
            <el-form-item label="Scope">
              <el-radio-group v-model="ignoreDlg.wlKind">
                <el-radio label="comm">By process comm</el-radio>
                <el-radio label="container">By container</el-radio>
              </el-radio-group>
            </el-form-item>
            <el-form-item label="Match Value">
              <el-input v-model="ignoreDlg.wlMatch" placeholder="e.g. coredns / container ID" style="width:260px" />
            </el-form-item>
            <el-form-item label="Duration">
              <el-radio-group v-model="ignoreDlg.wlDuration">
                <el-radio label="1h">1 hour</el-radio>
                <el-radio label="24h">24 hours</el-radio>
                <el-radio label="7d">7 days</el-radio>
                <el-radio label="permanent">Permanent</el-radio>
                <el-radio label="custom">Custom</el-radio>
              </el-radio-group>
              <el-date-picker v-if="ignoreDlg.wlDuration === 'custom'" v-model="ignoreDlg.wlUntil"
                type="datetime" placeholder="Select expiration time" value-format="YYYY-MM-DDTHH:mm:ss"
                style="margin-top:8px" />
            </el-form-item>
          </template>
        </el-form>
      </div>
      <template #footer>
        <el-button size="small" @click="ignoreDlg.show=false">Cancel</el-button>
        <el-button type="warning" size="small" :disabled="!ignoreDlg.reason" @click="doIgnore">Confirm Ignore</el-button>
      </template>
    </el-dialog>
  </div>`,
  setup() {
    const groups = ref([]);
    const openNames = ref([]);  // Collapsed by default, click to expand
    const selectedIds = ref([]);  // v0.6.4 batch multi-select
    const confirmDlg = reactive({ show: false, g: null, title: '', rules: [] });
    const ignoreDlg = reactive({
      show: false, ids: [], events: 0, decision: 'dismissed',
      reason: '', whitelist: false, wlKind: 'comm', wlMatch: '',
      wlDuration: '24h', wlUntil: '',
    });

    async function load() {
      try {
        const raw = (await get('/api/review/queue')).groups || [];
        // v0.6.0: Preserve expanded profiles (not overwritten by polling)
        const oldMap = {};
        for (const g of groups.value) if (g.profile) oldMap[g.container_id] = g.profile;
        for (const g of raw) if (oldMap[g.container_id]) g.profile = oldMap[g.container_id];
        groups.value = raw;
      } catch (e) {}
    }
    // v0.5.6: Load profile only on expand (k8s API is slow, zero calls when collapsed)
    async function onExpand(names) {
      for (const g of groups.value) {
        if (names.includes(g.container_id) && !g.profile) {
          try {
            const r = await get('/api/review/profile?container_id=' + encodeURIComponent(g.container_id));
            g.profile = r.profile;
          } catch (e) {}
        }
      }
    }

    // v0.6.7: Pending items can also request on-demand AI review — items in queue are mostly
    // escalated for human review (kill/block), whose T2 confidence often falls outside the auto gate.
    const aiBusy = ref({});
    async function requestAI(row) {
      const ts = row && row.timestamp;
      if (!ts || aiBusy.value[ts]) return;
      aiBusy.value = { ...aiBusy.value, [ts]: true };
      try {
        const r = await post('/api/alerts/analyze', { ts });
        if (r && r.status === 'cached' && r.ai) {
          ElMessage.success('Analysis already exists for this event');
          await load();
          return;
        }
        ElMessage.info('Submitted for AI review (~10–20s)');
        let tries = 0;
        const timer = setInterval(async () => {
          tries += 1;
          try {
            const d = await get('/api/alerts/detail?ts=' + encodeURIComponent(ts));
            if (d && d.ai) {
              clearInterval(timer);
              aiBusy.value = { ...aiBusy.value, [ts]: false };
              ElMessage.success('AI review completed');
              await load();
              return;
            }
          } catch (e) { /* Ignore polling jitter */ }
          if (tries >= 15) {
            clearInterval(timer);
            aiBusy.value = { ...aiBusy.value, [ts]: false };
            ElMessage.warning('AI review timed out; refresh queue later to check');
          }
        }, 3000);
      } catch (e) {
        ElMessage.error(e.message);
        aiBusy.value = { ...aiBusy.value, [ts]: false };
      }
    }

    // ---- Batch multi-select ----
    function isSelected(cid) { return selectedIds.value.includes(cid); }
    function toggleSelect(g, ev) {
      ev && ev.stopPropagation && ev.stopPropagation();
      const i = selectedIds.value.indexOf(g.container_id);
      if (i >= 0) selectedIds.value.splice(i, 1);
      else selectedIds.value.push(g.container_id);
    }
    const allSelected = computed(() =>
      groups.value.length > 0 &&
      selectedIds.value.length === groups.value.length);
    function toggleSelectAll(v) {
      selectedIds.value = v ? groups.value.map(g => g.container_id) : [];
    }

    // ---- Confirm attack modal ----
    function openConfirm(g) {
      const ruleCount = {};
      for (const ev of g.events || []) ruleCount[ev.rule] = (ruleCount[ev.rule] || 0) + 1;
      confirmDlg.rules = Object.entries(ruleCount).slice(0, 4)
        .map(([k, v]) => `${k} ×${v}`);
      confirmDlg.g = g;
      confirmDlg.title = `Confirm Attack · ${g.container_id}`;
      confirmDlg.show = true;
    }
    async function doConfirm() {
      const g = confirmDlg.g;
      try {
        await post('/api/review/decision', { container_id: g.container_id, decision: 'confirmed', event_count: g.event_count });
        ElMessage.success('Attack confirmed → executing freeze');
        dropSelected(g.container_id);
        confirmDlg.show = false;
        load();
      } catch (e) { ElMessage.error(e.message); }
    }

    // ---- Ignore modal ----
    function openIgnore(g) {
      ignoreDlg.ids = [g.container_id];
      ignoreDlg.events = g.event_count;
      ignoreDlg.decision = 'dismissed';
      ignoreDlg.reason = '';
      ignoreDlg.whitelist = false;
      ignoreDlg.wlKind = 'comm';
      ignoreDlg.wlMatch = (g.events || [])[0]?.event?.comm || '';
      ignoreDlg.wlDuration = '24h';
      ignoreDlg.wlUntil = '';
      ignoreDlg.title = `Ignore · ${g.container_id}`;
      ignoreDlg.show = true;
    }
    function openBatchIgnore() {
      const sel = groups.value.filter(g => selectedIds.value.includes(g.container_id));
      ignoreDlg.ids = sel.map(g => g.container_id);
      ignoreDlg.events = sel.reduce((n, g) => n + g.event_count, 0);
      ignoreDlg.decision = 'dismissed';
      ignoreDlg.reason = '';
      ignoreDlg.whitelist = false;
      ignoreDlg.wlKind = 'comm';
      ignoreDlg.wlMatch = '';
      ignoreDlg.wlDuration = '24h';
      ignoreDlg.wlUntil = '';
      ignoreDlg.title = `Ignore · Batch ${sel.length} groups`;
      ignoreDlg.show = true;
    }
    function _calcUntil(dur, custom) {
      if (dur === 'permanent') return null;              // No expiration → always active
      if (dur === 'custom') return custom || null;
      const mins = { '1h': 60, '24h': 1440, '7d': 10080 }[dur];
      const d = new Date(Date.now() + mins * 60000);
      const p = n => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    }
    async function doIgnore() {
      const reason = ignoreDlg.reason.trim();
      if (!reason) return;
      const decision = ignoreDlg.decision;
      try {
        for (const cid of ignoreDlg.ids) {
          await post('/api/review/decision', {
            container_id: cid, decision, event_count: 1,
            note: reason, mode: ignoreDlg.whitelist ? 'whitelist' : 'manual',
          });
        }
        // Write whitelist (optional expiration)
        if (ignoreDlg.whitelist && ignoreDlg.wlMatch) {
          const until = _calcUntil(ignoreDlg.wlDuration, ignoreDlg.wlUntil);
          await post('/api/whitelist', {
            kind: ignoreDlg.wlKind, match: ignoreDlg.wlMatch,
            valid_until: until || '', note: reason,
          });
          ElMessage.success(until ? `Added to whitelist (until ${until})` : 'Added to permanent whitelist');
        }
        const msg = decision === 'dismissed' ? 'Dismissed (false positive)' : 'Allowed (ignored)';
        ElMessage.success(msg + (ignoreDlg.whitelist ? ' · Whitelisted' : ''));
        dropSelected(ignoreDlg.ids);
        ignoreDlg.show = false;
        load();
      } catch (e) { ElMessage.error(e.message); }
    }
    function dropSelected(ids) {
      const arr = Array.isArray(ids) ? ids : [ids];
      selectedIds.value = selectedIds.value.filter(i => !arr.includes(i));
    }

    // ---- Batch uniform decision ----
    async function batchDecide(decision) {
      for (const cid of [...selectedIds.value]) {
        const g = groups.value.find(g => g.container_id === cid);
        if (!g) continue;
        try {
          await post('/api/review/decision', { container_id: cid, decision, event_count: g.event_count });
        } catch (e) {}
      }
      const label = decision === 'confirmed' ? 'Batch confirmed attacks' : 'Batch processed';
      ElMessage.success(label + ` (${selectedIds.value.length} groups)`);
      selectedIds.value = [];
      load();
    }

    usePolling(load, 3000);
    return {
      groups, decide: doConfirm, fmtTime, openNames, onExpand,
      aiBusy, requestAI, openEventDetail,
      selectedIds, allSelected, toggleSelect, toggleSelectAll, isSelected,
      confirmDlg, openConfirm, doConfirm,
      ignoreDlg, openIgnore, openBatchIgnore, doIgnore, batchDecide,
    };
  },
};

/* ================================================================
 * Behavior log
 * ================================================================ */
const BehaviorPage = {
  template: `
  <div>
    <div class="page-title">Behavior Log <span class="sub">Full Syscalls (behaviors.log)</span></div>
    <div class="panel" style="display:flex;gap:14px;align-items:center;padding:12px 18px">
      <el-input v-model="q.container" placeholder="Container filter (fuzzy)" style="width:220px" clearable @change="load" />
      <el-select v-model="q.syscall" placeholder="Syscall" clearable style="width:140px" @change="load">
        <el-option v-for="t in ['execve','openat','connect','mount','ptrace','capset']" :key="t" :label="t" :value="t" />
      </el-select>
      <el-checkbox v-model="q.hostOnly" @change="load">Host Only</el-checkbox>
      <span style="color:var(--muted);font-size:12px">{{ events.length }} events (latest 500)</span>
    </div>
    <div class="panel">
      <el-table :data="events" size="small" max-height="68vh" @row-click="openEventDetail">
        <el-table-column label="Time" width="165"><template #default="{row}">{{ fmtTime(row.timestamp) }}</template></el-table-column>
        <el-table-column label="Container" width="200"><template #default="{row}"><span class="mono">{{ row.container_id }}</span></template></el-table-column>
        <el-table-column label="Type" width="90"><template #default="{row}">
          <el-tag size="small" type="info">{{ row.event_type }}</el-tag></template></el-table-column>
        <el-table-column label="Process" width="150"><template #default="{row}">
          <span class="mono">{{ row.comm }} ({{ row.pid }})</span></template></el-table-column>
        <el-table-column label="Target" min-width="240"><template #default="{row}">
          <span class="mono">{{ row.target_path || row.daddr || '' }}</span></template></el-table-column>
      </el-table>
    </div>
  </div>`,
  setup() {
    const q = reactive({ container: '', syscall: '', hostOnly: false });
    const events = ref([]);
    async function load() {
      try {
        const p = new URLSearchParams({ limit: 500 });
        if (q.container) p.set('container', q.container);
        if (q.syscall) p.set('syscall', q.syscall);
        if (q.hostOnly) p.set('host_only', 'true');
        events.value = (await get('/api/behaviors?' + p)).events;
      } catch (e) {}
    }
    usePolling(load, 5000);
    return { q, events, load, fmtTime, openEventDetail };
  },
};

/* ================================================================
 * Assets (v0.5.7) — Asset Management: grouped by node + service links
 * ================================================================ */
const AssetsPage = {
  template: `
  <div>
    <div class="page-title">Asset Management <span class="sub">Monitored Assets · Grouped by Node / Host</span></div>
    <div class="panel" style="display:flex;align-items:center;gap:14px;padding:12px 18px">
      <el-tag size="small" type="primary">Runtime: {{ data.runtime || '—' }}</el-tag>
      <span style="color:var(--muted);font-size:13px">Assets {{ data.total || 0 }} · Nodes {{ (data.nodes||[]).length }} · Services {{ (data.services||[]).length }}</span>
      <el-tag v-if="data.error" size="small" type="danger" style="margin-left:auto">{{ data.error }}</el-tag>
    </div>

    <!-- v0.6.4: Pending asset banner — shown whenever asset_state=PENDING_REVIEW assets exist (ADR-050 confirmation loop) -->
    <div v-if="pendingList.length" class="panel" style="display:flex;align-items:center;gap:10px;padding:10px 18px;border-color:var(--warn);background:rgba(245,158,11,.07)">
      <el-tag type="warning" effect="dark" size="small">{{ pendingList.length }}</el-tag>
      <span style="font-weight:600">new assets pending confirmation</span>
      <span style="font-size:12px;color:var(--muted)">Pulsing amber dashed nodes in topology = pending assets · auto-clears with audit trail after confirmation</span>
      <div style="margin-left:auto;display:flex;gap:8px">
        <el-button size="small" type="warning" @click="openQueue">View Pending Queue</el-button>
        <el-button size="small" @click="trustAll">Trust All</el-button>
      </div>
    </div>

    <!-- Topology (v0.5.7): blue starfield background, nodes=pods, clustered by node, service links -->
    <div class="panel" style="display:flex;align-items:center;gap:12px;padding:10px 18px;flex-wrap:wrap;margin-bottom:0;border-bottom:none;border-radius:10px 10px 0 0">
      <span style="font-size:13px;color:var(--muted)">Topology Filter:</span>
      <!-- v0.6.4: Stage + Apply button. Under multi-select, redrawing on every checkbox click
           would make the graph jump repeatedly. Changes go to draftFilter and commit on "Apply". -->
      <el-select v-model="draftFilter.nss" placeholder="Namespace" multiple collapse-tags
                 collapse-tags-tooltip filterable clearable
                 size="small" style="width:200px">
        <el-option v-for="ns in nsOptions" :key="ns" :label="ns" :value="ns" />
      </el-select>
      <el-select v-model="draftFilter.nodes" placeholder="Node" multiple collapse-tags
                 collapse-tags-tooltip clearable
                 size="small" style="width:180px">
        <el-option v-for="nd in data.nodes" :key="nd.name" :label="nd.name" :value="nd.name" />
      </el-select>
      <el-checkbox v-model="draftFilter.showInfra" size="small">Shared Services</el-checkbox>
      <el-checkbox v-model="draftFilter.showPrivate" size="small">Private Services</el-checkbox>
      <el-select v-model="draftFilter.svc" placeholder="Private Service" clearable size="small"
                 style="width:180px" :disabled="!draftFilter.showPrivate">
        <el-option v-for="s in privateSvcOptions" :key="s" :label="s" :value="s" />
      </el-select>
      <!-- v0.6.4: Pending assets focus (only filter available for docker containers without ns/node) -->
      <el-checkbox v-model="draftFilter.pendingOnly" size="small">Pending Only</el-checkbox>
      <!-- v0.6.5.2: Runtime filter — k8s & docker can coexist, both shown by default -->
      <el-select v-model="draftFilter.runtimes" placeholder="Runtime" multiple collapse-tags
                 collapse-tags-tooltip clearable size="small" style="width:170px">
        <el-option label="k8s Pod" value="k8s" />
        <el-option label="Docker Container" value="docker" />
      </el-select>
      <!-- v0.6.4: Universal dimension filters — level/image apply to both k8s pods and docker containers -->
      <el-select v-model="draftFilter.levels" placeholder="Asset Level" multiple collapse-tags
                 collapse-tags-tooltip clearable size="small" style="width:170px">
        <el-option v-for="lv in ASSET_LEVEL_OPTIONS" :key="lv"
                   :label="(LEVEL_LABELS[lv] || lv)" :value="lv" />
      </el-select>
      <el-select v-model="draftFilter.images" placeholder="Image" multiple collapse-tags
                 collapse-tags-tooltip filterable clearable size="small" style="width:220px">
        <el-option v-for="img in imageOptions" :key="img" :label="img" :value="img" />
      </el-select>
      <div style="margin-left:auto;display:flex;gap:8px;align-items:center">
        <el-tag v-if="filterDirty" size="small" type="warning" effect="plain">Unapplied changes</el-tag>
        <el-button size="small" type="primary" @click="applyFilter">Apply Filter</el-button>
        <el-button size="small" @click="resetTopoFilter">Reset</el-button>
        <el-button size="small" :type="topoOpen ? 'default' : 'success'" @click="toggleTopo">
          {{ topoOpen ? 'Collapse Topology ▲' : 'Expand Topology ▼' }}</el-button>
      </div>
      </div>
    <div v-show="topoOpen" class="panel topo-stars" style="position:relative;padding:0;overflow:hidden;border-radius:0 0 10px 10px">
      <div ref="topoRef" style="width:100%;height:420px"></div>
      <div style="position:absolute;top:12px;left:16px;font-size:13px;color:#8ea6c8;pointer-events:none">
        <span style="font-weight:600;color:#cbd5e1">Asset Topology</span>
        <span style="margin-left:10px">● Node=Pod/Container · Clustered by Host · Pulsing Amber=Pending · Colored by Namespace</span>
      </div>
    </div>

    <!-- v0.6.4: Unified asset inventory — k8s pods and docker containers in one table -->
    <div class="panel">

      <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
        <h3 style="margin:0">📦 Asset Inventory</h3>
        <el-tag size="small" type="info">{{ unifiedAssets.length }} items</el-tag>
        <el-tag size="small" effect="plain" type="info">← Scroll horizontally at bottom for all columns →</el-tag>
        <span class="sub" style="font-size:12px;color:var(--muted)">
          k8s {{ assetCounts.k8s }} · Docker {{ assetCounts.docker }}
          <template v-if="assetCounts.both">(Coexisting on host, filterable by runtime)</template>
        </span>
      </div>
      <el-table :data="unifiedAssets" size="small" stripe :max-height="tableMaxH"
                class="assets-table" scrollbar-always-on
                @row-click="openAsset">
        <el-table-column label="Type" width="86" fixed="left"><template #default="{row}">
          <el-tag size="small" :type="row.kind === 'k8s' ? 'primary' : 'warning'" effect="plain">
            {{ row.kind === 'k8s' ? 'Pod' : 'Container' }}</el-tag></template></el-table-column>
        <el-table-column label="Name" min-width="200" fixed="left"><template #default="{row}">
          <span class="mono">{{ row.displayName }}</span>
          <div v-if="row.kind === 'docker' && row.id" style="font-size:11px;color:var(--muted)" class="mono">{{ row.id }}</div>
        </template></el-table-column>
        <el-table-column label="Namespace / Node" min-width="150"><template #default="{row}">
          <span v-if="row.namespace" class="mono" style="font-size:12px">{{ row.namespace }} / {{ row.node }}</span>
          <span v-else-if="row.nsKey" class="mono" style="font-size:12px">{{ row.nsKey }}</span>
          <span v-else style="color:var(--muted);font-size:12px">—</span>
        </template></el-table-column>
        <el-table-column label="Image" min-width="210"><template #default="{row}">
          <span class="mono" style="font-size:12px">{{ row.image || '—' }}</span>
          <div v-if="row.imageCount > 1" style="font-size:11px;color:var(--muted)">+{{ row.imageCount - 1 }} images</div>
        </template></el-table-column>
        <el-table-column label="Status" width="105"><template #default="{row}">
          <el-tag size="small" :type="row.status === 'Running' ? 'success' : row.status === 'running' ? 'success' : row.status === 'Succeeded' ? 'info' : row.status === 'Failed' ? 'danger' : row.status === 'Pending' ? 'warning' : 'info'">{{ row.status }}</el-tag></template></el-table-column>
        <el-table-column label="IP Address" width="120"><template #default="{row}">
          <span class="mono">{{ row.pod_ip || '—' }}</span></template></el-table-column>
        <el-table-column label="Services" min-width="130"><template #default="{row}">
          <el-tag v-for="s in (row.services || [])" :key="s" size="small" type="warning" style="margin-right:4px">{{ s }}</el-tag>
          <span v-if="!(row.services || []).length" style="color:var(--muted)">—</span></template></el-table-column>
        <el-table-column label="Labels" min-width="170"><template #default="{row}">
          <span style="font-size:12px;color:var(--muted)">{{ row.labelText || '—' }}</span></template></el-table-column>
        <el-table-column label="Privileged" width="88"><template #default="{row}">
          <el-tag v-if="row.privileged" size="small" type="danger">Yes</el-tag>
          <el-tag v-else size="small" type="primary">No</el-tag></template></el-table-column>
        <!-- v0.6.4: Asset level / state / actions (ADR-050 asset state machine) -->
        <el-table-column label="Level" width="155"><template #default="{row}">
          <el-tag v-if="row.level" size="small" :type="LEVEL_TYPES[row.level] || 'info'">
            {{ LEVEL_LABELS[row.level] || row.level }}<template v-if="row.level_source === 'override'"> ✋Override</template></el-tag>
          <span v-else style="color:var(--muted)">—</span></template></el-table-column>
        <el-table-column label="Asset State" width="115"><template #default="{row}">
          <el-tag v-if="row.asset_state" size="small" :type="ASSET_STATE_TYPES[row.asset_state] || 'info'">{{ ASSET_STATES[row.asset_state] || row.asset_state }}</el-tag>
          <span v-else style="color:var(--muted)">—</span></template></el-table-column>
        <el-table-column label="Actions" width="230" fixed="right"><template #default="{row}">
          <template v-if="row.assetId">
            <el-button size="small" text type="primary" @click.stop="openAsset(row)">Detail</el-button>
            <el-button v-if="row.asset_state === 'PENDING_REVIEW' && canWrite" size="small" type="warning" @click.stop="openConfirm(row)">Confirm</el-button>
            <el-button v-else-if="isAdmin" size="small" type="danger" @click.stop="openOverride(row)">Override</el-button>
            <el-button v-if="row.asset_state !== 'PENDING_REVIEW' && isAdmin" size="small" text type="warning" @click.stop="openRevert(row)">Revert</el-button>
            <el-button size="small" text type="primary" @click.stop="openAudit(row)">Audit({{ row.audit_count || 0 }})</el-button>
          </template></template></el-table-column>
      </el-table>
    </div>

    <div class="panel">
      <h3>Exposed Services</h3>
      <el-table :data="data.services" size="small" stripe>
        <el-table-column prop="name" label="Service" min-width="160" />
        <el-table-column prop="namespace" label="Namespace" width="140" />
        <el-table-column prop="type" label="Type" width="120" />
        <el-table-column prop="cluster_ip" label="Cluster IP" width="140" />
        <el-table-column label="Ports" min-width="140"><template #default="{row}">
          <span class="mono">{{ row.ports.join(', ') || '—' }}</span></template></el-table-column>
        <el-table-column label="Selector" min-width="180"><template #default="{row}">
          <span style="font-size:12px;color:var(--muted)">{{ Object.entries(row.selector).map(([k,v]) => k+'='+v).join(' ') || '—' }}</span></template></el-table-column>
      </el-table>
    </div>

    <!-- v0.6.4: Asset Detail Dialog — unified entry for k8s pods and docker containers -->
    <el-dialog v-model="assetDialog.show" :title="assetDialog.title" width="560px">
      <template v-if="assetDialog.row">
        <!-- k8s pod fields -->
        <el-descriptions v-if="assetDialog.kind === 'k8s'" :column="2" size="small" border>
          <el-descriptions-item label="Namespace">{{ assetDialog.row.namespace }}</el-descriptions-item>
          <el-descriptions-item label="Node">{{ assetDialog.row.node }}</el-descriptions-item>
          <el-descriptions-item label="Status">
            <el-tag size="small" :type="assetDialog.row.status === 'Running' ? 'success' : assetDialog.row.status === 'Succeeded' ? 'info' : assetDialog.row.status === 'Failed' ? 'danger' : assetDialog.row.status === 'Pending' ? 'warning' : 'info'">{{ assetDialog.row.status }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Pod IP"><span class="mono">{{ assetDialog.row.pod_ip || '—' }}</span></el-descriptions-item>
          <el-descriptions-item label="Privileged">
            <el-tag size="small" :type="assetDialog.row.privileged ? 'danger' : 'primary'">{{ assetDialog.row.privileged ? 'Yes' : 'No' }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Created">
            <span class="mono">{{ fmtTime(assetDialog.row.created) }}</span>
            <span v-if="assetAge(assetDialog.row.created)"
                  style="margin-left:8px;font-size:12px;color:var(--muted)">
              Up {{ assetAge(assetDialog.row.created) }}
            </span>
          </el-descriptions-item>
          <el-descriptions-item label="Images" :span="2">
            <span v-for="img in assetDialog.row.images" :key="img" class="mono" style="display:block;font-size:12px">{{ img }}</span></el-descriptions-item>
          <el-descriptions-item label="Services" :span="2">
            <el-tag v-for="s in assetDialog.row.services" :key="s" size="small" type="warning" style="margin-right:4px">{{ s }}</el-tag>
            <span v-if="!assetDialog.row.services.length" style="color:var(--muted)">—</span></el-descriptions-item>
          <el-descriptions-item label="Labels" :span="2">
            <div style="font-size:12px;color:var(--muted)">
              <div v-for="(v,k) in assetDialog.row.labels" :key="k" class="mono">{{ k }} = {{ v }}</div>
            </div></el-descriptions-item>
        </el-descriptions>
        <!-- docker container fields -->
        <el-descriptions v-else :column="2" size="small" border>
          <el-descriptions-item label="Container Name"><span class="mono">{{ assetDialog.row.name }}</span></el-descriptions-item>
          <el-descriptions-item label="Container ID"><span class="mono">{{ assetDialog.row.id }}</span></el-descriptions-item>
          <el-descriptions-item label="Image" :span="2">
            <span class="mono" style="font-size:12px">{{ assetDialog.row.image || '—' }}</span></el-descriptions-item>
          <el-descriptions-item label="State">
            <el-tag size="small" :type="assetDialog.row.status === 'running' ? 'success' : 'info'">{{ assetDialog.row.status }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Privileged">
            <el-tag size="small" :type="assetDialog.row.privileged ? 'danger' : 'primary'">{{ assetDialog.row.privileged ? 'Yes' : 'No' }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="IP Address" v-if="assetDialog.row.pod_ip">
            <span class="mono">{{ assetDialog.row.pod_ip }}</span></el-descriptions-item>
          <el-descriptions-item label="Labels" :span="2" v-if="assetDialog.row.labelsText">
            <div style="font-size:12px;color:var(--muted)">
              <div v-for="(v,k) in assetDialog.row.labels" :key="k" class="mono">{{ k }} = {{ v }}</div>
            </div></el-descriptions-item>
          <el-descriptions-item label="Created" :span="2">
            <span class="mono">{{ fmtTime(assetDialog.row.created) }}</span>
            <span v-if="assetAge(assetDialog.row.created)"
                  style="margin-left:8px;font-size:12px;color:var(--muted)">
              Up {{ assetAge(assetDialog.row.created) }}
            </span>
          </el-descriptions-item>
        </el-descriptions>
        <!-- v0.6.4: Asset state machine section (ADR-050) — shared by both runtimes -->
        <el-descriptions :column="1" size="small" border style="margin-top:10px">
          <el-descriptions-item v-if="assetDialog.row.asset_state" label="Asset State">
            <el-tag size="small" :type="ASSET_STATE_TYPES[assetDialog.row.asset_state] || 'info'">{{ ASSET_STATES[assetDialog.row.asset_state] || assetDialog.row.asset_state }}</el-tag>
            <el-tag v-if="assetDialog.row.level" size="small" :type="LEVEL_TYPES[assetDialog.row.level] || 'info'" style="margin-left:6px">
              {{ LEVEL_LABELS[assetDialog.row.level] || assetDialog.row.level }}<template v-if="assetDialog.row.level_source === 'override'"> ✋Manual Override</template></el-tag>
            <el-button v-if="assetDialog.row.audit_count" size="small" text type="primary" style="margin-left:8px" @click="openAudit(assetDialog.row)">Audit({{ assetDialog.row.audit_count }})</el-button>
          </el-descriptions-item>
          <el-descriptions-item v-if="assetDialog.row.asset_rule" label="Inference Rule">
            <span class="mono" style="font-size:12px;color:var(--warn)">{{ assetDialog.row.asset_rule }}</span></el-descriptions-item>
          <el-descriptions-item v-else-if="assetDialog.row.level" label="Inference Rule">
            <span class="mono" style="font-size:12px;color:var(--muted)">No classification rule matched · fallback medium</span></el-descriptions-item>
        </el-descriptions>
      </template>
      <template #footer>
        <div style="display:flex;align-items:center">
          <el-button v-if="assetDialog.row && assetDialog.row.asset_state === 'PENDING_REVIEW' && canWrite"
                     type="warning" @click="openConfirm(assetDialog.row)">Confirm & Trust Asset</el-button>
          <!-- v0.6.4: Decided assets can still be re-overridden (admin) -->
          <el-button v-if="assetDialog.row && assetDialog.row.asset_state !== 'PENDING_REVIEW' && isAdmin"
                     type="danger" @click="openOverride(assetDialog.row)">Edit Override Level</el-button>
          <!-- v0.6.4: Revert — undo accidental confirm/override back to pending -->
          <el-button v-if="assetDialog.row && assetDialog.row.asset_state !== 'PENDING_REVIEW' && isAdmin"
                     type="warning" plain @click="openRevert(assetDialog.row)">Revert</el-button>
          <div style="flex:1"></div>
          <el-button @click="assetDialog.show = false">Close</el-button>
        </div>
      </template>
    </el-dialog>

    <!-- v0.6.4: Asset Confirm Dialog — inference reason + input; admin can attach level override (ADR-050) -->
    <el-dialog v-model="confirmDialog.show" :title="confirmDialog.title" width="640px">
      <template v-if="confirmDialog.asset">
        <el-descriptions :column="2" size="small" border style="margin-bottom:12px">
          <el-descriptions-item label="Asset">
            <span class="mono">{{ confirmDialog.asset.name }}</span></el-descriptions-item>
          <el-descriptions-item label="Type">
            <el-tag size="small" :type="confirmDialog.asset.kind === 'k8s' ? 'primary' : 'success'">{{ confirmDialog.asset.kind === 'k8s' ? 'Pod' : 'Container' }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Image" :span="2">
            <span class="mono" style="font-size:12px">{{ confirmDialog.asset.image || '—' }}</span></el-descriptions-item>
          <el-descriptions-item label="Current State">
            <el-tag size="small" :type="ASSET_STATE_TYPES[confirmDialog.asset.state] || 'info'">{{ ASSET_STATES[confirmDialog.asset.state] || confirmDialog.asset.state }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Inferred Level">
            <el-tag size="small" :type="LEVEL_TYPES[confirmDialog.asset.level] || 'info'">{{ LEVEL_LABELS[confirmDialog.asset.level] || confirmDialog.asset.level }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="Matched Rule" :span="2">
            <span class="mono" style="font-size:12px;color:var(--warn)">{{ confirmDialog.asset.rule || '—' }}</span></el-descriptions-item>
        </el-descriptions>
        <div style="font-size:13px;color:var(--muted);margin-bottom:10px">
          <template v-if="confirmDialog.mode === 'override'">
            Overriding sets the level to the manual value, transitions state to "Overridden", and writes an audit trail (human decision + state transition + level source transition). Can be edited repeatedly; every change is audited.
          </template>
          <template v-else>
            Confirming transitions to "Confirmed" and writes a 3-stage audit trail (auto inference → human decision → state transition). Providing a reason is recommended for auditability.
          </template>
        </div>
        <el-input type="textarea" :rows="2" v-model="confirmDialog.reason"
                  :placeholder="confirmDialog.mode === 'override' ? 'Override reason (required for audit trail)' : 'Confirmation reason (optional, required when admin overrides level)'" />
        <template v-if="isAdmin">
          <div style="display:flex;align-items:center;gap:10px;margin-top:12px">
            <span style="font-size:13px;font-weight:600">Level Override (admin):</span>
            <el-select v-model="confirmDialog.overrideLevel" placeholder="Select override level" size="small" style="width:180px" clearable>
              <el-option v-for="lv in ASSET_LEVEL_OPTIONS" :key="lv" :label="(LEVEL_LABELS[lv] || lv) + ' (' + lv + ')'" :value="lv" />
            </el-select>
            <span style="font-size:12px;color:var(--muted)">Selecting calls /override and sets state to "Overridden"</span>
          </div>
        </template>
      </template>
      <template #footer>
        <el-button @click="confirmDialog.show = false">Cancel</el-button>
        <el-button v-if="confirmDialog.mode === 'confirm'" type="warning" @click="doConfirm">Confirm Trust</el-button>
        <el-button v-if="isAdmin" type="danger"
                   :disabled="!confirmDialog.overrideLevel || !confirmDialog.reason.trim()"
                   @click="doOverride">
          {{ confirmDialog.mode === 'override' ? 'Save Override' : 'Override Level & Confirm' }}
        </el-button>
      </template>
    </el-dialog>

    <!-- v0.6.4: Pending Queue — batch trust -->
    <el-dialog v-model="queueDialog.show" title="Pending Asset Review Queue" width="860px">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap">
        <el-tag type="warning" effect="dark">{{ queueDialog.selected.length }} / {{ pendingList.length }}</el-tag>
        <span style="font-size:13px">Selected pending</span>
        <el-input v-model="queueDialog.reason" placeholder="Batch confirmation reason (optional, shared in audit)" size="small" style="width:280px;flex:1" clearable />
        <el-button size="small" type="warning" :disabled="!queueDialog.selected.length" @click="batchTrust">Trust Selected ({{ queueDialog.selected.length }})</el-button>
      </div>
      <el-table :data="pendingList" size="small" stripe max-height="420" @selection-change="onQueueSelect">
        <el-table-column type="selection" width="42" />
        <el-table-column label="Asset" min-width="180"><template #default="{row}">
          <span class="mono">{{ row.name }}</span></template></el-table-column>
        <el-table-column label="Type" width="80"><template #default="{row}">
          <el-tag size="small" :type="row.kind === 'k8s' ? 'primary' : 'success'">{{ row.kind === 'k8s' ? 'Pod' : 'Container' }}</el-tag></template></el-table-column>
        <el-table-column label="Inferred Level" width="110"><template #default="{row}">
          <el-tag size="small" :type="LEVEL_TYPES[row.level] || 'info'">{{ LEVEL_LABELS[row.level] || row.level }}</el-tag></template></el-table-column>
        <el-table-column label="Inference Rule" min-width="220"><template #default="{row}">
          <span class="mono" style="font-size:12px;color:var(--warn)">{{ row.rule || '—' }}</span></template></el-table-column>
        <el-table-column label="Audit" width="90"><template #default="{row}">
          <el-button size="small" text type="primary" @click="openAudit(row)">{{ row.auditCount || 0 }} entries</el-button></template></el-table-column>
        <el-table-column label="Action" width="110" fixed="right"><template #default="{row}">
          <el-button size="small" type="warning" @click="openConfirm(row)">Confirm</el-button></template></el-table-column>
      </el-table>
    </el-dialog>

    <!-- v0.6.4: Asset Audit Dialog — 3-stage audit (auto_inference / human_decision / status_transition) -->
    <el-dialog v-model="auditDialog.show" :title="auditDialog.title" width="720px">
      <el-empty v-if="!auditGroups.length" description="No audit records yet" />
      <el-timeline v-else style="padding-left:6px">
        <el-timeline-item v-for="(g, gi) in auditGroups" :key="gi"
                          :timestamp="fmtTime(g.ts)" :type="auditTypeOf(g.main)">
          <div style="font-size:13px">
            <el-tag size="small" :type="auditTypeOf(g.main)" style="margin-right:8px">{{ auditLabel(g.main) }}</el-tag>
            <template v-if="g.main.detail && g.main.detail.by">
              <span class="mono" style="margin-right:8px">{{ g.main.detail.by }}</span>
            </template>
            <span class="mono" style="font-size:12px;color:var(--muted)">{{ auditText(g.main) }}</span>
          </div>
          <!-- Other facets of the same decision (state transition / level source transition) collapsed below -->
          <div v-if="g.subs.length" style="margin-top:6px;padding-left:10px;border-left:2px solid var(--border)">
            <div v-for="(s, si) in g.subs" :key="si"
                 style="font-size:12px;color:var(--muted);line-height:1.8">
              <el-tag size="small" effect="plain" style="margin-right:6px">{{ auditLabel(s) }}</el-tag>
              <span class="mono">{{ auditText(s) }}</span>
            </div>
            <div style="font-size:11px;color:var(--muted);margin-top:2px">
              Same decision ({{ g.subs.length + 1 }} audit entries)
            </div>
          </div>
        </el-timeline-item>
      </el-timeline>
    </el-dialog>
  </div>`,
  setup() {
    const data = reactive({ runtime: '', total: 0, nodes: [], services: [], containers: [], error: '' });
    // v0.6.4: Unified asset detail dialog (shared by k8s pods and docker containers; kind selects fields)
    const assetDialog = reactive({ show: false, row: null, title: '', kind: 'k8s' });
    const topoRef = ref(null);
    let chart = null;
    let lastTopoKey = '';  // Polling dedup: skip rebuild if data unchanged (keeps layout stable)

    // v0.6.4: Asset confirmation loop (ADR-050) — RBAC: operator+ confirm, admin can also override, analyst read-only
    const _me = JSON.parse(localStorage.getItem('guard_me') || '{}');
    const canWrite = _me.role === 'admin' || _me.role === 'operator';
    const isAdmin = _me.role === 'admin';
    const pendingList = ref([]);   // Normalized pending assets (asset_state === PENDING_REVIEW)
    let _seenAssets = null;        // New asset polling alert: silent on first poll, notify on increments
    // v0.6.4: mode = 'confirm' (pending→confirmed) | 'override' (admin level override, repeatable)
    const confirmDialog = reactive({ show: false, title: '', asset: null, reason: '', overrideLevel: '', mode: 'confirm' });
    const queueDialog = reactive({ show: false, reason: '', selected: [] });
    const auditDialog = reactive({ show: false, title: '', rows: [] });

    // Normalize asset stream: k8s pods + docker containers → unified asset objects (consistent assetId)
    function collectAssets() {
      const out = [];
      data.nodes.forEach(nd => (nd.pods || []).forEach(p => {
        if (!p.asset_id) return;  // Pods not enrolled in asset store are excluded from confirmation loop
        out.push({
          assetId: p.asset_id, kind: 'k8s', name: p.namespace + '/' + p.name,
          node: nd.name, image: (p.images && p.images[0]) || '',
          level: p.level, levelSource: p.level_source, state: p.asset_state,
          rule: p.asset_rule, auditCount: p.audit_count || 0,
        });
      }));
      (data.containers || []).forEach(c => {
        if (!c.id) return;
        out.push({
          assetId: c.id, kind: 'docker', name: c.name, node: '',
          image: c.image || '',
          level: c.level, levelSource: c.level_source, state: c.asset_state,
          rule: c.asset_rule, auditCount: c.audit_count || 0,
        });
      });
      return out;
    }

    // Poll-sync pending queue + incremental toast (clicking notification opens queue)
    function syncPending() {
      const fresh = collectAssets().filter(a => a.state === 'PENDING_REVIEW');
      if (_seenAssets) {
        const have = new Set(_seenAssets);
        const added = fresh.filter(a => !have.has(a.assetId));
        if (added.length) {
          ElNotification({
            type: 'warning', duration: 5000,
            title: 'Found ' + added.length + ' new assets pending review',
            message: added[0].name + (added.length > 1 ? ' and ' + added.length + ' total' : '') + ' — pulsing amber dashed node in topology, please confirm',
            onClick: () => { openQueue(); },
          });
        }
      }
      _seenAssets = fresh.map(a => a.assetId);
      pendingList.value = fresh;
    }

    // v0.5.7: Topology — ECharts relation graph
    // v0.6.4: ns/node/level/image are arrays (multi-select OR semantics). Empty array = no limit.
    const topoFilter = reactive({ nss: [], nodes: [], showInfra: false, showPrivate: false,
                                  svc: '', pendingOnly: false,
                                  levels: [], images: [],
                                  runtimes: [] });
    // Draft filter: dropdown edits go here; clicking "Apply Filter" commits to topoFilter.
    const draftFilter = reactive(JSON.parse(JSON.stringify(topoFilter)));
    // Whether draft differs from applied filter → controls "Unapplied changes" badge
    const filterDirty = computed(() =>
      JSON.stringify(Object.keys(topoFilter).sort().map(k => [k, topoFilter[k]]))
      !== JSON.stringify(Object.keys(draftFilter).sort().map(k => [k, draftFilter[k]])));
    function applyFilter() {
      Object.assign(topoFilter, JSON.parse(JSON.stringify(draftFilter)));
      buildTopoDebounced();
    }
    const nsOptions = ref([]);
    const imageOptions = ref([]);
    const privateSvcOptions = ref([]);
    const INFRA_SVCS = ['kube-dns', 'metrics-server'];
    const NS_COLORS = {
      'default': '#3b82f6', 'kube-system': '#22c55e',
      'kube-public': '#f59e0b', 'kube-node-lease': '#a855f7',
    };

    function buildTopo() {
      if (!topoRef.value || typeof echarts === 'undefined') return;
      if (!chart) chart = echarts.init(topoRef.value);
      const nodes = [];
      const nodeIdx = {};
      const svcIdx = {};
      // Filter: pods & containers (v0.6.4: docker containers also included in graph)
      const nodeGroups = [];
      // v0.6.4: Universal dimension predicate — shared by k8s pods and docker containers.
      const assetImage = (it) => it.image || (it.images && it.images[0]) || '';
      const matchFilter = (it, nsKey, nodeName, runtime) =>
        inSet(topoFilter.runtimes, runtime)
        && inSet(topoFilter.nss, nsKey)
        && (!nodeName || inSet(topoFilter.nodes, nodeName))
        && (!topoFilter.pendingOnly || it.asset_state === 'PENDING_REVIEW')
        && inSet(topoFilter.levels, it.level)
        && inSet(topoFilter.images, assetImage(it));
      const filteredNodes = data.nodes
        .filter(nd => inSet(topoFilter.nodes, nd.name))
        .map(nd => {
          const pods = nd.pods.filter(p => matchFilter(p, p.namespace, nd.name, 'k8s'));
          if (pods.length) nodeGroups.push(nd.name);
          return { name: nd.name, pods };
        })
        .filter(nd => nd.pods.length > 0);
      filteredNodes.forEach(nd => {
        nd.pods.forEach(p => {
          const key = p.namespace + '/' + p.name;
          nodeIdx[key] = nodes.length;
          nodes.push({
            id: key, name: p.name.split('-')[0],
            symbolSize: p.privileged ? 34 : 24,
            category: nodeGroups.indexOf(nd.name),
            // v0.6.4: Pending asset → amber dashed border (ADR-050), pulsing driven by blink timer
            itemStyle: p.asset_state === 'PENDING_REVIEW'
              ? { color: NS_COLORS[p.namespace] || '#64748b',
                  borderColor: '#f59e0b', borderWidth: 2, borderType: 'dashed',
                  shadowColor: '#f59e0b', shadowBlur: 0 }
              : { color: NS_COLORS[p.namespace] || '#64748b' },
            __pending: p.asset_state === 'PENDING_REVIEW',
            __pod: p,
          });
        });
      });
      // docker mode: containers in graph (no namespace/node → grouped under "Local Docker")
      const containers = (data.containers || [])
        .filter(c => c.id && matchFilter(c, DOCKER_NS, null, 'docker'));
      if (containers.length) {
        const gname = DOCKER_GROUP;
        if (!nodeGroups.includes(gname)) nodeGroups.push(gname);
        const gi = nodeGroups.indexOf(gname);
        containers.forEach(c => {
          const key = 'docker/' + c.id;
          nodeIdx[key] = nodes.length;
          nodes.push({
            id: key, name: c.name,
            symbolSize: c.privileged ? 34 : 24,
            category: gi,
            itemStyle: c.asset_state === 'PENDING_REVIEW'
              ? { color: NS_COLORS[''] || '#3b82f6',
                  borderColor: '#f59e0b', borderWidth: 2, borderType: 'dashed',
                  shadowColor: '#f59e0b', shadowBlur: 0 }
              : { color: NS_COLORS[''] || '#3b82f6' },
            __pending: c.asset_state === 'PENDING_REVIEW',
            __container: c,
          });
        });
      }
      data.services.forEach(s => {
        if (!inSet(topoFilter.nss, s.namespace)) return;
        const sk = s.namespace + '/' + s.name;
        svcIdx[sk] = nodes.length;
        nodes.push({
          id: sk, name: s.name, symbol: 'diamond', symbolSize: 18,
          category: -1,
          itemStyle: { color: '#f59e0b' },
        });
      });
      // Manual layout (layout:'none'): circular arrangement per node group — zero layout computation
      // Note: layout:'none' x/y are pixels relative to container top-left, NOT percentages!
      const topoW = topoRef.value.clientWidth || 800;
      const topoH = topoRef.value.clientHeight || 420;
      const groups = nodeGroups.slice();   // v0.6.4: includes docker group (last)
      // Service-linked pod glow (follows node, distinct color per service)
      // v0.5.7: separate shared/private toggles + private service filter (highlighting selected svc)
      const svcColors = ['#f59e0b', '#22c55e', '#a855f7', '#06b6d4', '#f43f5e'];
      const svcColorIdx = {};
      const privateSvcs = new Set();
      filteredNodes.forEach(nd => nd.pods.forEach(p => {
        if (!p.services.length) return;
        const sk = p.namespace + '/' + p.services[0];
        if (!(sk in svcColorIdx)) svcColorIdx[sk] = Object.keys(svcColorIdx).length;
        if (!INFRA_SVCS.includes(p.services[0])) privateSvcs.add(p.services[0]);
        const idx = nodeIdx[p.namespace + '/' + p.name];
        if (idx !== undefined) {
          const isInfra = INFRA_SVCS.includes(p.services[0]);
          // v0.5.7: Private service filter works independently (highlights when selected)
          const svcSelected = topoFilter.svc === p.services[0];
          const show = isInfra ? topoFilter.showInfra
                      : (svcSelected || topoFilter.showPrivate);
          if (show) {
            nodes[idx].itemStyle.shadowColor =
              svcColors[svcColorIdx[sk] % svcColors.length];
            nodes[idx].itemStyle.shadowBlur = 25;
          }
        }
      }));
      // Private service dropdown options
      privateSvcOptions.value = [...privateSvcs].sort();
      // Service legend (bottom-left, shown when active)
      const legendItems = Object.entries(svcColorIdx).map(([sk, i]) => {
        const svcName = sk.split('/')[1];
        const isInfra = INFRA_SVCS.includes(svcName);
        const active = isInfra ? topoFilter.showInfra
                      : (topoFilter.showPrivate || topoFilter.svc === svcName);
        return active ? {
          text: (isInfra ? 'Shared ' : 'Private ') + svcName,
          color: svcColors[i % svcColors.length],
        } : null;
      }).filter(Boolean);
      const legendGraphics = legendItems.map((it, i) => ({
        type: 'group',
        id: 'svc-legend-' + i,   // Stable id: ECharts merges graphics by id; empty array clears old legend
        left: 12 + i * 150, bottom: 8,
        children: [
          { type: 'circle', shape: { r: 4 },
            style: { fill: it.color }, left: 0, top: 2 },
          { type: 'text', left: 10, top: 0,
            style: { text: it.text, fill: '#8ea6c8', fontSize: 11 } },
        ],
      }));
      groups.forEach((g, gi) => {
        // v0.6.4: Last docker group uses container list; others use k8s node pods
        const isDocker = g === DOCKER_GROUP;
        const items = isDocker ? containers
                               : ((filteredNodes[gi] && filteredNodes[gi].pods) || []);
        if (!items.length) return;
        const angle = (2 * Math.PI * gi) / Math.max(groups.length, 1) - Math.PI / 2;
        const cx = topoW * 0.5 + topoW * 0.28 * Math.cos(angle);
        const cy = topoH * 0.5 + topoH * 0.3 * Math.sin(angle);
        const n = items.length;
        items.forEach((p, pi) => {
          const key = isDocker ? 'docker/' + p.id : p.namespace + '/' + p.name;
          const idx = nodeIdx[key];
          if (idx === undefined) return;
          const pa = (2 * Math.PI * pi) / Math.max(n, 1);
          nodes[idx].x = cx + 70 * Math.cos(pa);
          nodes[idx].y = cy + 50 * Math.sin(pa);
        });
      });
      // Center service nodes (pixel coordinates)
      Object.entries(svcIdx).forEach(([sk, idx]) => {
        nodes[idx].x = topoW * 0.5;
        nodes[idx].y = topoH * 0.5;
      });
      const key = JSON.stringify({ nodes: nodes.map(n => n.id + n.symbolSize + (n.category||'') + (n.itemStyle?.shadowColor||'') + (n.__pending ? '~P' : '')),
                                    legend: legendGraphics.map(g => JSON.stringify(g.children)),
                                    svc: topoFilter.svc });
      if (key === lastTopoKey) return;
      lastTopoKey = key;
      // Full config on first render, incremental data updates thereafter
      if (!chart.__topoInit) {
        chart.setOption({
          backgroundColor: 'transparent',
          tooltip: { trigger: 'item',
            formatter: (p) => {
              if (p.data?.__pod) {
                const d = p.data.__pod;
                return `${d.namespace}/${d.name}\nStatus: ${d.status}\n`
                  + `Level: ${LEVEL_LABELS[d.level] || d.level || '—'}\n`
                  + `Asset State: ${ASSET_STATES[d.asset_state] || d.asset_state || '—'}\n`
                  + `Services: ${d.services.join(',') || 'None'}`;
              }
              if (p.data?.__container) {
                const d = p.data.__container;
                return `${d.name}\nImage: ${d.image || '—'}\nStatus: ${d.status}\n`
                  + `Level: ${LEVEL_LABELS[d.level] || d.level || '—'}`
                  + `${d.level_source === 'override' ? ' (Manual Override)' : ''}\n`
                  + `Asset State: ${ASSET_STATES[d.asset_state] || d.asset_state || '—'}\n`
                  + `Rule: ${d.asset_rule || 'fallback medium'}`;
              }
              return p.data.id || p.name;
            } },
          graphic: legendGraphics,
          series: [{
            type: "graph", layout: "none", roam: true, draggable: false,
            label: { show: true, fontSize: 10, color: "#cbd5e1" },
            animation: false,
            emphasis: { focus: 'adjacency' },
          }],
        }, { replaceMerge: ['graphic'] });
        chart.__topoInit = true;
        // v0.6.4: Clicking a node (pod or docker container) opens the unified asset detail dialog
        chart.off('click');
        chart.on('click', (params) => {
          if (params.data && params.data.__pod) {
            openAssetDetail(params.data.__pod);
          } else if (params.data && params.data.__container) {
            openAssetDetail(params.data.__container);
          }
        });
      }
      chart.setOption({
        legend: { data: groups, textStyle: { color: '#8ea6c8' },
                  bottom: 4, itemWidth: 12, itemHeight: 12 },
        graphic: legendGraphics,
        series: [{
          type: "graph", layout: "none", roam: true, draggable: false,
          label: { show: true, fontSize: 10, color: "#cbd5e1" },
          animation: false,
          categories: groups.map(n => ({ name: n })),
          data: nodes,
          links: [],
        }],
      }, { replaceMerge: ['graphic'] });  // Clear old graphics (legend disappears when toggled off)
      // v0.6.4: Start pulsing blink if any pending nodes exist; stop otherwise
      chart.__topoNodes = nodes;
      if (nodes.some(n => n.__pending)) startBlink(); else stopBlink();
    }

    // v0.6.4: Pulsing blink for pending nodes — incrementally updates shadowBlur without rebuilding graph
    let _blinkTimer = null;
    let _blinkOn = false;
    function stopBlink() {
      if (_blinkTimer) { clearInterval(_blinkTimer); _blinkTimer = null; }
    }
    function startBlink() {
      if (_blinkTimer || !chart) return;
      _blinkTimer = setInterval(() => {
        if (!chart || !chart.__topoNodes) return;
        _blinkOn = !_blinkOn;
        const data = chart.__topoNodes.map(n => n.__pending
          ? { ...n, itemStyle: { ...n.itemStyle, shadowBlur: _blinkOn ? 16 : 0 } }
          : n);
        chart.setOption({ series: [{ type: 'graph', layout: 'none', data }] });
      }, 800);
    }

    // v0.5.7: Clear filter and rebuild graph when private services toggle is turned off
    function onPrivateToggle() {
      if (!topoFilter.showPrivate) topoFilter.svc = '';
      buildTopoDebounced();
    }

    // v0.6.4: Reset topology filters
    function resetTopoFilter() {
      // Clear both applied filter and draft filter
      Object.assign(topoFilter, {
        nss: [], nodes: [], showInfra: false, showPrivate: false,
        svc: '', pendingOnly: false, levels: [], images: [],
      });
      Object.assign(draftFilter, JSON.parse(JSON.stringify(topoFilter)));
      buildTopoDebounced();
    }

    // v0.5.7: Filter debounce — coalesce rapid filter changes into a single redraw
    let topoDebounce = null;
    function buildTopoDebounced() {
      clearTimeout(topoDebounce);
      topoDebounce = setTimeout(() => buildTopo(), 150);
    }

    async function load() {
      try {
        Object.assign(data, await get('/api/assets'));
        // Namespace options
        const nss = new Set();
        const imgs = new Set();
        data.nodes.forEach(nd => nd.pods.forEach(p => {
          nss.add(p.namespace);
          p.images.forEach(i => i && imgs.add(i));
        }));
        // v0.6.4: Include docker container images in image options
        (data.containers || []).forEach(c => c.image && imgs.add(c.image));
        // Group docker containers under pseudo-namespace 'docker' alongside k8s namespaces
        if ((data.containers || []).length) nss.add(DOCKER_NS);
        nsOptions.value = [...nss].sort();
        imageOptions.value = [...imgs].sort();
        syncPending();   // v0.6.4: Pending queue + new asset incremental toast
        buildTopo();
      } catch (e) {}
    }
    const refresh = load;
    function showPod(row) { openAssetDetail(row); }   // Legacy caller compatibility

    // ---- v0.6.4: Asset confirmation loop methods (ADR-050) ----
    // Extract unified asset fields from row (raw pod/container or normalized asset)
    function pickAsset(row) {
      const assetId = row.asset_id || row.assetId || row.id;
      return {
        assetId: assetId,
        kind: row.kind || (row.namespace ? 'k8s' : 'docker'),
        name: row.namespace && row.name ? row.namespace + '/' + row.name : (row.name || assetId),
        image: row.image || (row.images && row.images[0]) || '',
        level: row.level, state: row.asset_state || row.state,
        rule: row.asset_rule || row.rule,
        auditCount: row.audit_count || row.auditCount || 0,
      };
    }
    // v0.6.4: Unified asset click entry — always opens detail dialog
    function openAsset(row) {
      const r = row.__pod || row.__container || row;
      openAssetDetail(r);
    }
    function openAssetDetail(row) {
      assetDialog.row = row;
      assetDialog.kind = row.namespace ? 'k8s' : 'docker';
      assetDialog.title = 'Asset Detail — '
        + (row.namespace ? row.namespace + '/' + row.name : (row.name || row.id));
      assetDialog.show = true;
    }
    // v0.6.4: Revert confirm/override → asset returns to PENDING_REVIEW (admin only)
    function openRevert(row) {
      if (!isAdmin) { ElMessage.warning('Only admin can revert'); return; }
      if ((row.asset_state || row.state) === 'PENDING_REVIEW') {
        ElMessage.warning('Asset is already in Pending Review state'); return;
      }
      ElMessageBox.prompt(
        'Reverting returns the asset to the pending queue with pulsing indicator and requires re-confirmation.'
        + ' (Manual level is preserved, not rolled back.)',
        'Revert Confirmation — ' + (row.name || row.id),
        { confirmButtonText: 'Confirm Revert', cancelButtonText: 'Cancel',
          inputPlaceholder: 'Revert reason (for audit trail)', inputType: 'textarea' }
      ).then(async ({ value }) => {
        const reason = (value || '').trim();
        if (!reason) { ElMessage.warning('Revert reason is required'); return; }
        try {
          await post('/api/assets/' + encodeURIComponent(
            row.asset_id || row.assetId || row.id) + '/revert', { reason });
          ElMessage.success('Reverted: asset returned to Pending Review');
          refresh();
        } catch (e) { ElMessage.error('Revert failed: ' + e.message); }
      }).catch(() => {});
    }
    // Confirm: only for PENDING_REVIEW → CONFIRMED, operator+
    function openConfirm(row) {
      if (!canWrite) { ElMessage.warning('Read-only role (analyst) cannot confirm'); return; }
      if ((row.asset_state || row.state) !== 'PENDING_REVIEW') {
        ElMessage.warning('Asset already decided; click Override to modify'); return;
      }
      openDecision(row, 'confirm');
    }
    // v0.6.4: Override — admin can re-override level on any asset
    function openOverride(row) {
      if (!isAdmin) { ElMessage.warning('Only admin can override level'); return; }
      openDecision(row, 'override');
    }
    function openDecision(row, mode) {
      const a = pickAsset(row);
      confirmDialog.asset = a;
      confirmDialog.mode = mode;
      confirmDialog.title = (mode === 'override' ? 'Edit Override Level — ' : 'Confirm Asset — ') + a.name;
      confirmDialog.reason = '';
      // In override mode, pre-fill current level
      confirmDialog.overrideLevel = mode === 'override' ? (a.level || '') : '';
      confirmDialog.show = true;
    }
    async function doConfirm() {
      const a = confirmDialog.asset;
      if (!a) return;
      try {
        const res = await post('/api/assets/' + encodeURIComponent(a.assetId) + '/confirm',
          { reason: confirmDialog.reason.trim() });
        ElMessage.success('Confirmed ' + a.name + ' → ' + (ASSET_STATES[res.state] || res.state));
        confirmDialog.show = false;
        refresh();
      } catch (e) { ElMessage.error('Confirm failed: ' + e.message); }
    }
    async function doOverride() {
      const a = confirmDialog.asset;
      if (!a || !confirmDialog.overrideLevel) return;
      if (!confirmDialog.reason.trim()) { ElMessage.warning('Override reason is required'); return; }
      try {
        const res = await post('/api/assets/' + encodeURIComponent(a.assetId) + '/override',
          { level: confirmDialog.overrideLevel, reason: confirmDialog.reason.trim() });
        ElMessage.success('Overridden ' + a.name + ' → ' + (LEVEL_LABELS[res.level] || res.level)
          + ' (State: ' + (ASSET_STATES[res.state] || res.state) + ')');
        confirmDialog.show = false;
        refresh();
      } catch (e) { ElMessage.error('Override failed: ' + e.message); }
    }
    // v0.6.4: Filters also apply to the inventory table below
    function matchAsset(it) {
      const img = it.image || (it.images && it.images[0]) || '';
      const nsKey = it.nsKey || it.namespace || DOCKER_NS;
      return inSet(topoFilter.runtimes, it.kind)
        && inSet(topoFilter.nss, nsKey)
        && (!it.node || inSet(topoFilter.nodes, it.node))
        && (!topoFilter.pendingOnly || it.asset_state === 'PENDING_REVIEW')
        && inSet(topoFilter.levels, it.level)
        && inSet(topoFilter.images, img);
    }
    // v0.6.4: Unified asset rows — normalize k8s pods and docker containers into uniform objects
    const unifiedAssets = computed(() => {
      const out = [];
      // k8s pods (grouped by node)
      data.nodes.forEach(nd => (nd.pods || []).forEach(p => {
        if (!inSet(topoFilter.nodes, nd.name)) return;
        const images = p.images || [];
        const row = {
          kind: 'k8s',
          id: p.asset_id || p.name,
          name: p.name,
          displayName: p.namespace ? `${p.namespace}/${p.name}` : p.name,
          namespace: p.namespace || '',
          nsKey: p.namespace || '',
          node: nd.name || '',
          image: images[0] || '',
          imageCount: images.length,
          status: p.status,
          pod_ip: p.pod_ip || '',
          services: p.services || [],
          labelText: Object.entries(p.labels || {}).slice(0, 3)
            .map(([k, v]) => `${k}=${v}`).join(' ') || '',
          privileged: !!p.privileged,
          created: p.created,
          labels: p.labels || {},
          labelsText: Object.entries(p.labels || {}).slice(0, 3)
            .map(([k, v]) => `${k}=${v}`).join(' ') || '',
          level: p.level, level_source: p.level_source,
          asset_state: p.asset_state, asset_rule: p.asset_rule,
          audit_count: p.audit_count,
        };
        row.assetId = p.asset_id || pickAsset(p).assetId;
        if (matchAsset(row)) out.push(row);
      }));
      // docker containers
      (data.containers || []).forEach(c => {
        const row = {
          kind: 'docker',
          id: c.id,
          name: c.name,
          displayName: c.name,
          namespace: '', nsKey: DOCKER_NS, node: '',
          image: c.image || '',
          imageCount: c.image ? 1 : 0,
          status: c.status,
          // docker also has IP and labels (compose metadata)
          pod_ip: c.ip || '',
          services: c.labels && c.labels['com.docker.compose.service']
            ? [c.labels['com.docker.compose.service']] : [],
          labelText: Object.entries(c.labels || {}).slice(0, 3)
            .map(([k, v]) => `${k}=${v}`).join('') || '',
          privileged: !!c.privileged,
          created: c.created,
          labels: c.labels || {},
          labelsText: Object.entries(c.labels || {}).slice(0, 3)
            .map(([k, v]) => `${k}=${v}`).join(' ') || '',
          level: c.level, level_source: c.level_source,
          asset_state: c.asset_state, asset_rule: c.asset_rule,
          audit_count: c.audit_count,
        };
        row.assetId = c.asset_id || c.id;
        if (matchAsset(row)) out.push(row);
      });
      return out;
    });

    // v0.6.5.2: Runtime counts (from raw data, unaffected by filters)
    const assetCounts = computed(() => {
      const k8s = (data.nodes || [])
        .reduce((n, nd) => n + ((nd.pods || []).length), 0);
      const docker = (data.containers || []).length;
      return { k8s, docker, both: (data.runtimes || []).length > 1 };
    });

    // v0.6.4: Group audit records by decision event (event_id first, fallback ts+type)
    const auditGroups = computed(() => {
      const rows = auditDialog.rows || [];
      const order = [];      // preserve appearance order
      const byKey = new Map();
      rows.forEach(r => {
        const key = (r.detail && r.detail.event_id) || r.event_id
                 || (r.ts + '|' + r.type);   // fallback: merge same type within same ms
        if (!byKey.has(key)) {
          byKey.set(key, []);
          order.push(key);
        }
        byKey.get(key).push(r);
      });
      // Within group: human_decision as primary, others as sub-items; sort newest → oldest
      return order.map(k => {
        const g = byKey.get(k);
        const main = g.find(x => x.type === 'human_decision') || g[0];
        const subs = g.filter(x => x !== main);
        return { ts: main.ts, main, subs };
      }).reverse();
    });

    async function openAudit(row) {
      const assetId = row.asset_id || row.assetId || row.id;
      if (!assetId) return;
      try {
        const res = await get('/api/assets/' + encodeURIComponent(assetId) + '/audit');
        auditDialog.rows = (res.audit || []).slice();   // oldest → newest (reversed after grouping)
        auditDialog.title = 'Asset Audit — ' + (row.name || (row.namespace + '/' + row.name));
        auditDialog.show = true;
      } catch (e) { ElMessage.error('Failed to load audit: ' + e.message); }
    }
    function auditTypeOf(r) {
      return r.type === 'human_decision' ? 'primary'
           : r.type === 'status_transition' ? 'success' : 'warning';
    }
    function auditLabel(r) {
      return { auto_inference: 'Auto Inference', human_decision: 'Human Decision', status_transition: 'State Transition' }[r.type] || r.type || 'Audit';
    }
    function auditText(r) {
      const d = r.detail || {};
      if (r.type === 'auto_inference') {
        return [d.rule && ('Rule: ' + d.rule), d.level && ('Level: ' + d.level), d.note && ('Note: ' + d.note)].filter(Boolean).join(' · ');
      }
      if (r.type === 'human_decision') {
        return [d.action && ('Action: ' + d.action), d.level && ('Level: ' + d.level), d.reason && ('Reason: ' + d.reason)].filter(Boolean).join(' · ');
      }
      if (r.type === 'status_transition') {
        // Level source transition (second entry on override) has separate wording from state transition
        if (d.field === 'level') {
          return 'Level Source: ' + (d.from || '—') + ' → ' + (d.to || '—')
            + (d.old_level ? ' · Previous Level: ' + (LEVEL_LABELS[d.old_level] || d.old_level) : '');
        }
        return 'State: ' + (d.from || '—') + ' → ' + (d.to || '—') + (d.level ? ' · Level: ' + d.level : '');
      }
      return JSON.stringify(d);
    }
    function onQueueSelect(sel) { queueDialog.selected = sel; }
    function openQueue() { queueDialog.show = true; }
    // Loop confirm per selected asset (audit recorded per asset, failures summarized)
    async function batchTrust() {
      const sel = queueDialog.selected;
      if (!sel.length) { ElMessage.warning('Please select pending assets first'); return; }
      const reason = queueDialog.reason.trim();
      const ok = [];
      const fail = [];
      for (const a of sel) {
        try {
          await post('/api/assets/' + encodeURIComponent(a.assetId) + '/confirm', { reason });
          ok.push(a.name);
        } catch (e) { fail.push(a.name + ' (' + e.message + ')'); }
      }
      if (ok.length) ElMessage.success('Batch trust complete: ' + ok.length + ' confirmed' + (fail.length ? ', ' + fail.length + ' failed' : ''));
      if (fail.length) ElMessage.warning('Failed ' + fail.length + ': ' + fail.slice(0, 3).join('; ') + (fail.length > 3 ? ' …' : ''));
      queueDialog.reason = '';
      queueDialog.show = false;
      refresh();
    }
    async function trustAll() {
      const all = pendingList.value;
      if (!all.length) { ElMessage.info('No pending assets'); return; }
      try {
        await ElMessageBox.confirm('Confirm and trust all ' + all.length + ' pending assets (confirmed and audited individually)?',
          'Trust All', { type: 'warning', confirmButtonText: 'Trust All', cancelButtonText: 'Cancel' });
      } catch (e) { return; }  // user cancelled
      queueDialog.selected = all;
      await batchTrust();
    }
    // v2: Inventory table scroll height — keeps horizontal scrollbar in viewport
    const tableMaxH = ref(420);
    function calcTableH() {
      const used = topoOpen.value ? 440 : 230;
      tableMaxH.value = Math.max(420, window.innerHeight - used);
    }
    // Topology collapsible (hides graph, gives remaining height to table)
    const topoOpen = ref(localStorage.getItem('assets_topo_open') !== '0');
    function toggleTopo() {
      topoOpen.value = !topoOpen.value;
      localStorage.setItem('assets_topo_open', topoOpen.value ? '1' : '0');
      calcTableH();
      if (topoOpen.value) {
        setTimeout(() => { if (chart) chart.resize(); }, 60);
      }
    }
    function onWinResize() {
      calcTableH();
      if (chart) chart.resize();
    }
    onMounted(() => {
      load();
      calcTableH();
      state.timer = setInterval(load, 5000);
      window.addEventListener('resize', onWinResize);
    });
    onUnmounted(() => {
      clearInterval(state.timer);
      window.removeEventListener('resize', onWinResize);
      stopBlink();
      if (chart) { chart.dispose(); chart = null; }
    });
    return { data, assetDialog, openAssetDetail, showPod, topoRef, topoFilter, nsOptions,
             imageOptions,
             privateSvcOptions, buildTopoDebounced, onPrivateToggle, resetTopoFilter,
             draftFilter, filterDirty, applyFilter,
             tableMaxH, topoOpen, toggleTopo, openAsset, openOverride, openRevert,
             // v0.6.4: Asset confirmation loop (ADR-050)
             pendingList, canWrite, isAdmin, openQueue, trustAll,
             confirmDialog, openConfirm, doConfirm, doOverride,
             queueDialog, batchTrust, onQueueSelect,
             auditDialog, auditGroups, openAudit, auditTypeOf, auditLabel, auditText,
             unifiedAssets, assetCounts,
             ASSET_STATES, ASSET_STATE_TYPES, LEVEL_TYPES, LEVEL_LABELS,
             ASSET_LEVEL_OPTIONS, fmtTime, assetAge };
  },
};

/* ================================================================
 * Attack Chain (v0.5.8) — Attack Chain Flowchart (ECharts)
 * ================================================================ */
const AttackChainPage = {
  template: `
  <div v-loading="loading" element-loading-text="Analyzing attack chain..." style="min-height:300px">
    <div class="page-title">Attack Chain Analysis <span class="sub">Behavior Time Window → Phased Attack Reconstruction</span></div>
    <div v-if="err" class="panel" style="color:var(--warn)">{{ err }}</div>
    <div v-else-if="steps.length === 0" class="panel" style="color:var(--muted)">No attack chain data in this time window</div>
    <template v-else>
      <!-- v0.5.8: Target profile -->
      <div class="panel" style="margin-bottom:14px">
        <h3 style="margin-bottom:10px">🎯 Target <span class="sub" style="font-size:12px;color:var(--muted)">Container / Service Profile</span></h3>
        <el-descriptions v-if="target" :column="4" size="small" border>
          <el-descriptions-item label="Container"><span class="mono">{{ target.name }}</span></el-descriptions-item>
          <el-descriptions-item label="Image">{{ target.image }}</el-descriptions-item>
          <el-descriptions-item label="Status">
            <el-tag size="small" :type="target.status === 'Running' ? 'success' : target.status === 'Succeeded' ? 'info' : target.status === 'Failed' ? 'danger' : target.status === 'Pending' ? 'warning' : 'info'">{{ target.status }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="Privileged">
            <el-tag size="small" :type="target.privileged ? 'danger' : 'primary'">{{ target.privileged ? 'Yes' : 'No' }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="IP/Ports"><span class="mono">{{ target.ports }}</span></el-descriptions-item>
          <el-descriptions-item label="Runtime">
            <el-tag size="small" :type="target.runtime === 'k8s' ? 'primary' : 'success'">{{ target.runtime }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="Created">{{ target.created }}</el-descriptions-item>
          <el-descriptions-item label="Alert Time"><span class="mono">{{ alert.ts }}</span></el-descriptions-item>
        </el-descriptions>
        <p v-else style="font-size:12px;color:var(--muted)">Target container profile unavailable (removed or inaccessible)</p>
      </div>
      <div class="panel">
        <h3 style="margin-bottom:10px">
          🕸️ Attack Chain
          <el-tag size="small" type="danger" style="margin-left:8px">{{ steps.length }} phases</el-tag>
          <el-tag v-for="(a, ai) in alerts" :key="ai" size="small" type="warning"
                  style="margin-left:6px">{{ a.rule }} @ {{ a.ts.slice(5,19).replace('T',' ') }}</el-tag>
          <span style="margin-left:10px;font-size:12px;color:var(--muted)">Showing latest 10 minutes of behaviors</span>
        </h3>
        <div ref="chainRef" style="width:100%;height:300px"></div>
        <div style="margin-top:10px;font-size:12px;color:var(--muted)">
          <el-tag v-for="(c, i) in phaseColors" :key="i" size="small" style="margin-right:8px;color:#fff"
                  :color="c.color" effect="dark">{{ c.name }}</el-tag>
        </div>
      </div>
      <div class="panel">
        <h3 style="margin-bottom:10px">Phase Details</h3>
        <el-table :data="steps" size="small" stripe>
          <el-table-column label="Phase" width="150"><template #default="{row}">
            <el-tag size="small" :color="row.color" effect="dark" style="border:none;color:#fff">{{ row.phase }}</el-tag>
          </template></el-table-column>
          <el-table-column label="Relative Time" width="110"><template #default="{row}">
            <span class="mono">{{ row.rel === row.end_rel ? row.rel + 's' : row.rel + 's ~ ' + row.end_rel + 's' }}</span></template></el-table-column>
          <el-table-column label="Key Events" min-width="300"><template #default="{row}">
            <div v-for="(e, ei) in row.events.slice(0,5)" :key="ei" style="font-size:12px" class="mono">
              {{ e.event_type }} {{ e.comm }} {{ e.target || '' }}<span v-if="e.count > 1" style="color:var(--warn)"> ×{{ e.count }}</span></div>
            <span v-if="row.events.length > 5" style="font-size:11px;color:var(--muted)">+{{ row.events.length - 5 }} more</span>
          </template></el-table-column>
          <el-table-column label="Events" width="80"><template #default="{row}">
            <span class="mono">{{ row.events.length }}</span></template></el-table-column>
        </el-table>
      </div>
    </template>
  </div>`,
  setup() {
    const steps = ref([]);
    const alert = ref({});
    const alerts = ref([]);   // All alerts for container (v0.5.8)
    const err = ref('');
    const target = ref(null);   // Target profile (v0.5.8)
    const chainRef = ref(null);
    const loading = ref(false);   // Attack chain loading
    const phaseColors = [
      { name: 'Reconnaissance', color: '#3b82f6' }, { name: 'Privilege Escalation', color: '#ef4444' },
      { name: 'Execution', color: '#f59e0b' }, { name: 'C2 Outbound', color: '#a855f7' },
      { name: 'Exfiltration', color: '#06b6d4' },
    ];
    let chart = null;

    async function load() {
      // Compatible with #/chain?container= and #chain?container=
      const m = location.hash.match(/\/?chain\?container=([^&]+)/);
      if (!m) { err.value = 'Missing attack chain parameter'; return; }
      const container = decodeURIComponent(m[1]);
      loading.value = true;
      try {
        // v0.5.8: Full container lifecycle — omit ts so backend anchors on latest alert
        const d = await get('/api/attack-chain?container=' +
                            encodeURIComponent(container));
        if (d.error) { err.value = d.error; loading.value = false; return; }
        steps.value = d.steps || [];
        alerts.value = d.alerts || [];
        alert.value = { container, ts: alerts.value.length
                        ? alerts.value[alerts.value.length - 1].ts : '' };
        // v0.5.8: Target profile
        try {
          const prof = await get('/api/review/profile?container_id=' +
                                 encodeURIComponent(container));
          target.value = prof.profile;
        } catch (e) { target.value = null; }
        // Render chart on nextTick once v-else branch mounts chainRef
        Vue.nextTick(() => renderChart());
      } catch (e) { err.value = e.message; }
      loading.value = false;
    }

    // Box-and-arrow flowchart: horizontal rectangles connected by arrows, colored by phase
    function renderChart() {
      if (!chainRef.value || typeof echarts === 'undefined') return;
      if (!chart) chart = echarts.init(chainRef.value);
      const nodes = steps.value.map((s, i) => {
        // Key command: first non-empty comm+target in this phase
        const first = s.events[0] || {};
        const cmd = `${first.comm || ''} ${(first.target || '').slice(0, 20)}`.trim();
        const timeTxt = s.rel === s.end_rel ? `${s.rel}s` : `${s.rel}s~${s.end_rel}s`;
        const labelLines = [s.phase, timeTxt];
        if (cmd) labelLines.push(cmd);
        return {
          id: 's' + i, name: s.phase,
          symbol: 'rect',
          // v0.5.8: Shrink boxes & spacing when many phases to avoid horizontal overflow
          symbolSize: [steps.value.length > 5 ? 90 : 150, 54],
          x: 10 + i * (steps.value.length > 5 ? 100 : 170), y: 40,
          itemStyle: { color: s.color, borderRadius: 4 },
          label: { show: true, color: '#fff', fontSize: steps.value.length > 5 ? 10 : 11,
                   formatter: labelLines.join('\n'),
                   lineHeight: 15 },
          __idx: i,
        };
      });
      const edges = steps.value.slice(1).map((_, i) => ({
        source: 's' + i, target: 's' + (i + 1),
      }));
      chart.setOption({
        tooltip: { trigger: 'item',
          formatter: (p) => {
            if (p.dataType === 'edge') return '';
            const s = steps.value[p.data.__idx];
            const relTxt = s.rel === s.end_rel ? `${s.rel}s` : `${s.rel}s~${s.end_rel}s`;
            return `<b>${s.phase}</b> (${relTxt})<br>` +
              s.events.slice(0, 5).map(e =>
                `${e.event_type} ${e.comm} ${e.target || ''}${e.count > 1 ? ' ×' + e.count : ''}`).join('<br>') +
              (s.events.length > 5 ? '<br>+' + (s.events.length - 5) + ' more' : '');
          } },
        series: [{
          type: 'graph', layout: 'none', roam: 'move', draggable: false,
          label: { show: true },
          edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 10,
          lineStyle: { color: '#8ea6c8', width: 2 },
          data: nodes, links: edges,
        }],
      });
      chart.off('click');
      chart.on('click', (p) => {
        if (p.data && p.data.__idx !== undefined) {
          const s = steps.value[p.data.__idx];
          ElMessageBox.alert(
            s.events.map(e =>
              `<div class="mono" style="font-size:12px;margin:4px 0">${e.rel}s ${e.event_type} ${e.comm} ${e.target || ''}${e.count > 1 ? ' ×' + e.count : ''}</div>`
            ).join(''),
            `${s.phase} Event Details (${s.events.length} events)`,
            { dangerouslyUseHTMLString: true, confirmButtonText: 'Close' });
        }
      });
    }

    onMounted(() => { load(); window.addEventListener('hashchange', load); });
    onUnmounted(() => {
      window.removeEventListener('hashchange', load);
      if (chart) { chart.dispose(); chart = null; }
    });
    return { steps, alert, alerts, err, target, chainRef, phaseColors, loading };
  },
};

/* ================================================================
 * Rules
 * ================================================================ */
const RulesPage = {
  template: `
  <div>
    <div class="page-title">Detection Rules <span class="sub">rules.yaml · guard 3s hot-reload · CRUD</span></div>
    <div class="panel" style="display:flex;justify-content:space-between;align-items:center">
      <span style="color:var(--muted)">{{ rules.length }} rules</span>
      <el-button type="primary" size="small" @click="openAddRule">Add Rule</el-button>
    </div>
    <div class="panel">
      <el-table :data="rules" size="small" stripe>
        <el-table-column label="Name" min-width="180"><template #default="{row}">
          <span class="ev-rule">{{ row.name }}</span></template></el-table-column>
        <el-table-column label="Severity" width="100"><template #default="{row}">
          <el-tag :type="sevTag(row.severity)" size="small">{{ row.severity }}</el-tag></template></el-table-column>
        <el-table-column label="Event Type" width="100"><template #default="{row}">
          <span class="mono">{{ row.event_type }}</span></template></el-table-column>
        <el-table-column label="Attack Vector" width="140"><template #default="{row}">
          <span class="mono">{{ row.attack_vector }}</span></template></el-table-column>
        <el-table-column label="Description" min-width="200"><template #default="{row}">{{ row.description }}</template></el-table-column>
        <el-table-column label="Source" width="130"><template #default="{row}">
          <el-tag v-if="row.added_source === 'ai_suggestion'" size="small" type="primary">AI Suggested</el-tag>
          <el-tag v-else-if="row.added_source === 'manual'" size="small" type="warning">Manual</el-tag>
          <span v-else style="color:var(--muted)">—</span>
        </template></el-table-column>
        <el-table-column label="Author" width="110"><template #default="{row}">
          <span class="mono">{{ row.added_by }}</span></template></el-table-column>
        <el-table-column label="Added At" width="160"><template #default="{row}">
          <span style="color:var(--muted)">{{ row.added_at }}</span></template></el-table-column>
        <!-- v0.6.4: Rule edit/delete -->
        <el-table-column label="Actions" width="150" fixed="right"><template #default="{row}">
          <el-button size="small" link type="primary" @click="openEditRule(row)">Edit</el-button>
          <el-button size="small" link type="danger" @click="removeRule(row)">Delete</el-button>
        </template></el-table-column>
      </el-table>
    </div>

    <!-- Rule Add/Edit Dialog -->
    <el-dialog v-model="ruleDlg.show" :title="ruleDlg.title" width="640px">
      <el-form label-width="110px" size="small">
        <el-form-item label="Name"><el-input v-model="ruleDlg.name" placeholder="suspicious_xxx" /></el-form-item>
        <el-form-item label="Severity">
          <el-select v-model="ruleDlg.severity" style="width:160px">
            <el-option v-for="s in ['CRITICAL','HIGH','MEDIUM','LOW']" :key="s" :label="s" :value="s" /></el-select>
        </el-form-item>
        <el-form-item label="Event Type">
          <el-select v-model="ruleDlg.event_type" style="width:160px">
            <el-option v-for="t in ['execve','openat','connect','mount','ptrace','capset']" :key="t" :label="t" :value="t" /></el-select>
        </el-form-item>
        <el-form-item label="Attack Vector"><el-input v-model="ruleDlg.attack_vector" placeholder="custom_vector" /></el-form-item>
        <el-form-item label="Description"><el-input v-model="ruleDlg.description" /></el-form-item>
        <el-form-item label="Conditions (AND)">
          <div v-for="(row, ci) in ruleDlg.condRows" :key="ci" style="display:flex;gap:8px;margin-bottom:8px;width:100%">
            <el-input v-model="row.field" placeholder="Field (comm/target_path/uid...)" style="width:200px" />
            <el-select v-model="row.op" style="width:110px">
              <el-option v-for="op in ['==','neq','startswith','endswith','contains','glob']" :key="op" :label="op" :value="op" /></el-select>
            <el-input v-model="row.value" placeholder="Value (comma=OR)" style="flex:1" />
            <el-button circle size="small" @click="ruleDlg.condRows.splice(ci,1)">✕</el-button>
          </div>
          <el-button size="small" @click="ruleDlg.condRows.push({field:'',op:'==',value:''})">+ Condition Row</el-button>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="ruleDlg.show=false">Cancel</el-button>
        <el-button type="primary" size="small" :loading="saving" @click="submitRule">Save (hot-reloads in 3s)</el-button>
      </template>
    </el-dialog>

    <!-- v0.6.4: Temporary Whitelist (whitelist.yaml, with valid_until TTL) -->
    <div style="margin-top:18px">
      <div class="page-title" style="margin-bottom:6px">🕊️ Temporary Whitelist <span class="sub">Suppresses alerts while valid · auto-expires · audited with rules</span></div>
      <div class="panel" style="display:flex;justify-content:space-between;align-items:center">
        <span style="color:var(--muted)">{{ wl.length }} entries (including expired)</span>
        <el-button type="warning" size="small" @click="openAddWhitelist">+ Add Whitelist</el-button>
      </div>
      <div class="panel">
        <el-table :data="wl" size="small" stripe>
          <el-table-column label="Scope" width="100"><template #default="{row}">
            <el-tag size="small" :type="row.kind === 'comm' ? 'primary' : 'success'">{{ row.kind === 'comm' ? 'comm' : 'Container' }}</el-tag></template></el-table-column>
          <el-table-column label="Match Value" min-width="140"><template #default="{row}"><span class="mono">{{ row.match }}</span></template></el-table-column>
          <el-table-column label="Valid Until" min-width="160"><template #default="{row}">
            <span v-if="row.valid_until">{{ row.valid_until }}</span>
            <el-tag v-else size="small" type="warning">Permanent</el-tag></template></el-table-column>
          <el-table-column label="Status" width="90"><template #default="{row}">
            <el-tag v-if="row.active" size="small" type="success">Active</el-tag>
            <el-tag v-else size="small" type="info">Expired</el-tag></template></el-table-column>
          <el-table-column label="Reason" min-width="200"><template #default="{row}">
            <span style="font-size:12px;color:var(--muted)">{{ row.note }}</span></template></el-table-column>
          <el-table-column label="Actions" width="140"><template #default="{row}">
            <el-button size="small" link type="warning" @click="extendWhitelist(row)">Renew</el-button>
            <el-button size="small" link type="danger" @click="removeWhitelist(row)">Delete</el-button>
          </template></el-table-column>
        </el-table>
      </div>
    </div>

    <!-- Whitelist Add/Renew Dialog -->
    <el-dialog v-model="wlDlg.show" :title="wlDlg.title" width="560px">
      <el-form label-width="100px" size="small">
        <el-form-item label="Scope">
          <el-radio-group v-model="wlDlg.kind">
            <el-radio label="comm">By process comm</el-radio>
            <el-radio label="container">By container</el-radio>
          </el-radio-group>
        </el-form-item>
        <el-form-item label="Match Value"><el-input v-model="wlDlg.match" placeholder="e.g. coredns / container ID" /></el-form-item>
        <el-form-item label="Duration">
          <el-radio-group v-model="wlDlg.duration">
            <el-radio label="1h">1 hour</el-radio>
            <el-radio label="24h">24 hours</el-radio>
            <el-radio label="7d">7 days</el-radio>
            <el-radio label="permanent">Permanent</el-radio>
            <el-radio label="custom">Custom</el-radio>
          </el-radio-group>
          <el-date-picker v-if="wlDlg.duration === 'custom'" v-model="wlDlg.until"
            type="datetime" placeholder="Select expiration time" value-format="YYYY-MM-DDTHH:mm:ss"
            style="margin-top:8px" />
        </el-form-item>
        <el-form-item label="Reason"><el-input v-model="wlDlg.note" type="textarea" :rows="2" placeholder="Required — audit / baseline learning" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="wlDlg.show=false">Cancel</el-button>
        <el-button type="warning" size="small" :disabled="!wlDlg.note" @click="submitWhitelist">Save</el-button>
      </template>
    </el-dialog>
  </div>`,
  setup() {
    const rules = ref([]);
    const wl = ref([]);  // v0.6.4 whitelist
    const saving = ref(false);
    const ruleDlg = reactive({ show: false, title: '', mode: 'add', origName: '', name: '',
      severity: 'HIGH', event_type: 'execve', attack_vector: '', description: '',
      condRows: [{ field: '', op: '==', value: '' }] });
    const wlDlg = reactive({ show: false, title: '', editId: null, kind: 'comm', match: '',
      duration: '24h', until: '', note: '' });

    async function loadRules() {
      try { rules.value = (await get('/api/rules')).rules; } catch (e) {}
    }
    async function loadWhitelist() {
      try { wl.value = (await get('/api/whitelist')).whitelist || []; } catch (e) {}
    }
    function load() { loadRules(); loadWhitelist(); }

    // ---- Rule Edit/Add ----
    function openAddRule() {
      ruleDlg.mode = 'add'; ruleDlg.origName = ''; ruleDlg.title = 'Add Rule (Condition Form)';
      ruleDlg.name = ''; ruleDlg.severity = 'HIGH'; ruleDlg.event_type = 'execve';
      ruleDlg.attack_vector = ''; ruleDlg.description = '';
      ruleDlg.condRows = [{ field: '', op: '==', value: '' }];
      ruleDlg.show = true;
    }
    function openEditRule(r) {
      ruleDlg.mode = 'edit'; ruleDlg.origName = r.name; ruleDlg.title = 'Edit Rule · ' + r.name;
      ruleDlg.name = r.name; ruleDlg.severity = r.severity || 'HIGH';
      ruleDlg.event_type = r.event_type || 'execve';
      ruleDlg.attack_vector = r.attack_vector || '';
      ruleDlg.description = r.description || '';
      // Simple condition → condition rows (flattens top-level AND only)
      const cond = r.condition || {};
      let rows = [];
      if (Array.isArray(cond.all)) {
        rows = cond.all.map(n => {
          if (n && typeof n === 'object') {
            const [k, v] = Object.entries(n)[0] || [];
            if (v && typeof v === 'object') { const [op, vv] = Object.entries(v)[0] || []; return { field: k, op: op || '==', value: Array.isArray(vv) ? vv.join(',') : String(vv) }; }
            return { field: k, op: '==', value: Array.isArray(v) ? v.join(',') : String(v || '') };
          }
          return { field: '', op: '==', value: '' };
        }).filter(x => x.field);
      }
      ruleDlg.condRows = rows.length ? rows : [{ field: '', op: '==', value: '' }];
      ruleDlg.show = true;
    }
    async function submitRule() {
      if (!ruleDlg.name || !ruleDlg.event_type) { ElMessage.warning('Name and event type are required'); return; }
      const condition = { all: [] };
      ruleDlg.condRows.forEach(r => {
        if (!r.field || !r.value) return;
        const v = r.value.includes(',') ? r.value.split(',').map(s => s.trim()) : r.value.trim();
        condition.all.push(r.op === '==' ? { [r.field]: v } : { [r.field]: { [r.op]: v } });
      });
      if (condition.all.length === 0) { ElMessage.warning('At least one condition row is required'); return; }
      const payload = { rule: { name: ruleDlg.name, severity: ruleDlg.severity,
        event_type: ruleDlg.event_type, attack_vector: ruleDlg.attack_vector,
        description: ruleDlg.description, condition }, source: 'manual' };
      saving.value = true;
      try {
        if (ruleDlg.mode === 'edit') {
          await fetch('/api/rules/' + encodeURIComponent(ruleDlg.origName),
            { method: 'PUT', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(payload), credentials: 'same-origin' })
            .then(r => { if (!r.ok) throw new Error('Failed to update rule'); });
          ElMessage.success('Rule updated (hot-reloads within 3s)');
        } else {
          await post('/api/rules', payload);
          ElMessage.success('Rule added (hot-reloads within 3s)');
        }
        ruleDlg.show = false; loadRules();
      } catch (e) { ElMessage.error(e.message || 'Operation failed'); }
      saving.value = false;
    }
    async function removeRule(r) {
      try {
        await ElMessageBox.confirm(`Delete rule "${r.name}"?`, 'Delete Rule', { type: 'warning' });
      } catch (e) { return; }
      try {
        await fetch('/api/rules/' + encodeURIComponent(r.name),
          { method: 'DELETE', credentials: 'same-origin' })
          .then(rr => { if (!rr.ok) throw new Error('Failed to delete rule'); });
        ElMessage.success('Rule deleted (hot-reloads within 3s)');
        loadRules();
      } catch (e) { ElMessage.error(e.message || 'Delete failed'); }
    }

    // ---- Whitelist ----
    function openAddWhitelist() {
      wlDlg.editId = null; wlDlg.title = 'Add Temporary Whitelist';
      wlDlg.kind = 'comm'; wlDlg.match = ''; wlDlg.duration = '24h';
      wlDlg.until = ''; wlDlg.note = '';
      wlDlg.show = true;
    }
    function extendWhitelist(r) {
      wlDlg.editId = r.id; wlDlg.title = 'Renew Whitelist · ' + r.match;
      wlDlg.kind = r.kind; wlDlg.match = r.match; wlDlg.duration = '24h';
      wlDlg.until = ''; wlDlg.note = (r.note || '') + ' (renewed)';
      wlDlg.show = true;
    }
    function _calcUntil(dur, custom) {
      if (dur === 'permanent') return '';
      if (dur === 'custom') return custom || '';
      const mins = { '1h': 60, '24h': 1440, '7d': 10080 }[dur] || 1440;
      const d = new Date(Date.now() + mins * 60000);
      const p = n => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    }
    async function submitWhitelist() {
      if (!wlDlg.match || !wlDlg.note) { ElMessage.warning('Match value and reason are required'); return; }
      const valid_until = _calcUntil(wlDlg.duration, wlDlg.until);
      try {
        if (wlDlg.editId) {
          // Renew = delete old + create new (keeps audit trail clean)
          await fetch('/api/whitelist/' + wlDlg.editId, { method: 'DELETE', credentials: 'same-origin' });
        }
        await post('/api/whitelist', { kind: wlDlg.kind, match: wlDlg.match,
          valid_until, note: wlDlg.note });
        ElMessage.success(valid_until ? `Added to whitelist (until ${valid_until})` : 'Added to permanent whitelist');
        wlDlg.show = false; loadWhitelist();
      } catch (e) { ElMessage.error(e.message || 'Failed to save whitelist'); }
    }
    async function removeWhitelist(r) {
      try { await ElMessageBox.confirm(`Delete whitelist "${r.kind} = ${r.match}"? Alerts will resume immediately.`, 'Delete Whitelist', { type: 'warning' }); }
      catch (e) { return; }
      try {
        await fetch('/api/whitelist/' + r.id, { method: 'DELETE', credentials: 'same-origin' });
        ElMessage.success('Whitelist deleted; alerts resumed'); loadWhitelist();
      } catch (e) { ElMessage.error(e.message || 'Delete failed'); }
    }

    usePolling(load, 3000);
    return { rules, wl, saving, ruleDlg, wlDlg, sevTag,
      openAddRule, openEditRule, submitRule, removeRule,
      openAddWhitelist, extendWhitelist, submitWhitelist, removeWhitelist };
  },
};

/* ================================================================
 * AI suggested rules
 * ================================================================ */
const AiRulesPage = {
  template: `
  <div>
    <div class="page-title">AI Suggested Rules <span class="sub">Unknown attack patterns discovered by AI in ai_results.log</span></div>
    <div v-if="items.length === 0" class="panel" style="color:var(--muted)">No AI suggestions</div>
    <div v-for="it in items" :key="it.event_ts" class="panel">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <div>
          <span class="ev-rule">{{ it.suggested_rule?.name || 'Unnamed Rule' }}</span>
          <el-tag size="small" style="margin-left:10px" type="info">{{ it.suggested_rule?.severity }}</el-tag>
          <span style="color:var(--muted);font-size:12px;margin-left:10px">{{ fmtTime(it.event_ts) }}</span>
        </div>
        <div>
          <el-button type="primary" size="small" @click="decide(it, 'confirmed')">Approve & Add</el-button>
          <el-button size="small" @click="decide(it, 'dismissed')">Dismiss</el-button>
        </div>
      </div>
      <el-descriptions :column="2" size="small" border>
        <el-descriptions-item label="Description">{{ it.suggested_rule?.description }}</el-descriptions-item>
        <el-descriptions-item label="Event Type">{{ it.suggested_rule?.event_type }}</el-descriptions-item>
        <el-descriptions-item label="Source Container">{{ it.container_id }}</el-descriptions-item>
        <el-descriptions-item label="AI Report">{{ it.ai_report }}</el-descriptions-item>
      </el-descriptions>
    </div>
  </div>`,
  setup() {
    const items = ref([]);
    async function load() {
      try { items.value = (await get('/api/ai-rules')).suggestions; } catch (e) {}
    }
    async function decide(it, decision) {
      try {
        await post('/api/ai-rules/decision', { event_ts: it.event_ts, decision, rule: it.suggested_rule });
        ElMessage.success(decision === 'confirmed' ? 'Rule added (hot-reloads in 3s)' : 'Dismissed');
        load();
      } catch (e) { ElMessage.error(e.message); }
    }
    usePolling(load, 5000);
    return { items, decide, fmtTime };
  },
};

/* ================================================================
 * Settings
 * ================================================================ */
const SettingsPage = {
  template: `
  <div>
    <div class="page-title">Settings</div>

    <div class="panel"><h3>Change Password</h3>
      <el-form :model="pw" label-width="140px" size="small" style="max-width:460px">
        <el-form-item label="Current Password"><el-input v-model="pw.old" type="password" show-password /></el-form-item>
        <el-form-item label="New Password"><el-input v-model="pw.new1" type="password" show-password /></el-form-item>
        <el-form-item label="Confirm Password"><el-input v-model="pw.new2" type="password" show-password /></el-form-item>
        <el-button type="primary" size="small" @click="changePw">Update</el-button>
      </el-form>
    </div>

    <div class="panel"><h3>AI Analysis Config <span class="sub">Multi-profile · Fetch models · Activate (guard 3s hot-reload)</span></h3>
      <el-form label-width="150px" size="small" style="max-width:660px">
        <el-form-item label="Profile Name"><el-input v-model="ai.name" placeholder="e.g. deepseek / qwen / gpt" /></el-form-item>
        <el-form-item label="Base URL"><el-input v-model="ai.base_url" placeholder="https://api.deepseek.com/v1" /></el-form-item>
        <el-form-item label="API Key"><el-input v-model="ai.api_key" type="password" show-password
          :placeholder="masked || 'Leave blank to keep existing'" /></el-form-item>
        <el-form-item label="Model">
          <div style="display:flex;gap:8px;width:100%">
            <el-input v-model="ai.model" placeholder="deepseek-chat" style="flex:1" />
            <el-button size="small" :loading="loadingModels" @click="fetchModels">Fetch Models</el-button>
          </div>
          <el-select v-if="modelOptions.length" v-model="ai.model" placeholder="Select model" size="small"
                     style="width:100%;margin-top:6px" @change="ai.model = $event">
            <el-option v-for="m in modelOptions" :key="m" :label="m" :value="m" />
          </el-select>
        </el-form-item>
        <el-form-item label="Auto-Response Threshold"><el-input-number v-model="ai.auto_response_threshold" :min="0" :max="100" /></el-form-item>
        <el-form-item label="Pending Review Threshold"><el-input-number v-model="ai.pending_review_threshold" :min="0" :max="100" /></el-form-item>
        <el-button type="primary" size="small" @click="saveAiProfile">Save Profile</el-button>
        <span style="margin-left:10px;font-size:12px;color:var(--muted)">Activate from the list below after saving</span>
      </el-form>

      <div style="margin-top:16px;border-top:1px solid var(--border);padding-top:12px">
        <h4 style="margin-bottom:10px">Saved Profiles</h4>
        <el-table :data="profiles" size="small" stripe>
          <el-table-column label="Name" min-width="120"><template #default="{row}">
            <span class="mono" style="font-weight:600">{{ row.name }}</span>
            <el-tag v-if="row.active" size="small" type="success" style="margin-left:8px">Active</el-tag></template></el-table-column>
          <el-table-column prop="base_url" label="Base URL" min-width="200" />
          <el-table-column prop="model" label="Model" width="150" />
          <el-table-column prop="api_key_masked" label="Key" width="100" />
          <el-table-column label="Actions" width="160"><template #default="{row}">
            <el-button v-if="!row.active" size="small" type="primary" @click="activateProfile(row)">Activate</el-button>
            <el-button size="small" type="danger" @click="deleteProfile(row)">Delete</el-button></template></el-table-column>
        </el-table>
      </div>
    </div>

    <div v-if="isAdmin" class="panel"><h3>Member Management</h3>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <span style="color:var(--muted)">{{ users.length }} accounts</span>
        <el-button type="primary" size="small" @click="showAdd = true">Add Member</el-button>
      </div>
      <el-table :data="users" size="small" stripe>
        <el-table-column prop="username" label="Username" min-width="160" />
        <el-table-column label="Role" width="120"><template #default="{row}">
          <el-tag size="small" :type="ROLE_TYPES[row.role] || 'info'"
                  :color="ROLE_COLORS[row.role] || ''"
                  :style="ROLE_COLORS[row.role] ? 'color:#fff;border:none' : ''">
            {{ ROLE_LABELS[row.role] || row.role }}</el-tag></template></el-table-column>
        <el-table-column prop="created" label="Created" width="200" />
      </el-table>
    </div>

    <div v-if="isAdmin" class="panel"><h3>Temporary Auth Tokens</h3>
      <div style="display:flex;gap:10px;align-items:center;margin-bottom:12px;flex-wrap:wrap">
        <el-select v-model="tokenPurpose" style="width:150px" size="small">
          <el-option label="add_member" value="add_member" />
          <el-option label="add_rule" value="add_rule" />
        </el-select>
        <el-select v-model="tokenFor" placeholder="Grant to" clearable size="small" style="width:150px">
          <el-option v-for="u in eligibleUsers" :key="u.username" :label="u.username" :value="u.username" />
        </el-select>
        <el-input-number v-model="tokenTtl" :min="60" :max="300" :step="30" size="small" />
        <el-input v-model="tokenNote" placeholder="Note (purpose)" size="small" style="width:220px" clearable />
        <el-button type="primary" size="small" @click="issueToken">Issue</el-button>
        <el-input v-model="issuedToken" readonly size="small" style="width:240px" placeholder="Shown after issue" />
      </div>
      <el-table :data="tokens" size="small">
        <el-table-column prop="token" label="Token (prefix)" width="130" />
        <el-table-column prop="purpose" label="Purpose" width="110" />
        <el-table-column prop="grantor" label="Grantor" width="100" />
        <el-table-column label="Note" min-width="160">
          <template #default="{row}">
            <span v-if="row.for_user" class="mono" style="margin-right:4px">→{{ row.for_user }}</span>
            <span v-if="row.note" style="color:var(--muted)">{{ row.note }}</span>
            <span v-if="!row.for_user && !row.note" style="color:var(--muted)">—</span>
          </template>
        </el-table-column>
        <el-table-column label="Expires" width="200"><template #default="{row}">{{ fmtTs(row.expires) }}</template></el-table-column>
      </el-table>
    </div>

    <el-dialog v-model="showAdd" title="Add Member" width="400px">
      <el-form label-width="90px" size="small">
        <el-form-item label="Username"><el-input v-model="f.username" /></el-form-item>
        <el-form-item label="Password"><el-input v-model="f.password" type="password" show-password placeholder="At least 6 chars" /></el-form-item>
        <el-form-item label="Role">
          <el-select v-model="f.role" style="width:160px">
            <el-option label="Admin" value="admin" />
            <el-option label="Operator" value="operator" />
            <el-option label="Analyst" value="analyst" /></el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="showAdd = false">Cancel</el-button>
        <el-button type="primary" size="small" @click="addUser">Create (change pw on 1st login)</el-button>
      </template>
    </el-dialog>
  </div>`,
  setup() {
    const me = JSON.parse(localStorage.getItem('guard_me') || '{}');
    const isAdmin = computed(() => me.role === 'admin');
    const pw = reactive({ old: '', new1: '', new2: '' });
    const ai = reactive({ name: '', model: '', base_url: '', api_key: '', auto_response_threshold: 85, pending_review_threshold: 60 });
    const masked = ref('');
    const profiles = ref([]);
    const modelOptions = ref([]);
    const loadingModels = ref(false);
    const tokenPurpose = ref('add_member');
    const tokenTtl = ref(180);
    const tokenFor = ref('');   // Grantee (member dropdown)
    const tokenNote = ref('');
    const issuedToken = ref('');
    const tokens = ref([]);
    // Member management (v0.5.7: merged into Settings)
    const users = ref([]);
    // v0.5.7: Eligible grantees = exclude self + equal/higher roles (backend also enforces)
    const eligibleUsers = computed(() => {
      const myRole = me.role;
      return users.value.filter(u =>
        u.username !== me.username &&
        ROLE_RANK[u.role] < ROLE_RANK[myRole]);
    });
    const showAdd = ref(false);
    const f = reactive({ username: '', password: '', role: 'analyst' });

    async function load() {
      try {
        // v0.5.7: Load from profiles (source); ai_config is just active snapshot
        const prof = await get('/api/ai/profiles');
        profiles.value = prof.profiles || [];
        const active = prof.profiles?.find(p => p.active) || prof.profiles?.[0];
        if (active) {
          ai.name = active.name;
          ai.model = active.model || '';
          ai.base_url = active.base_url || '';
          masked.value = active.api_key_masked || '';
          if (active.auto_response_threshold) ai.auto_response_threshold = active.auto_response_threshold;
          if (active.pending_review_threshold) ai.pending_review_threshold = active.pending_review_threshold;
        }
      } catch (e) {}
      if (isAdmin.value) {
        try { tokens.value = (await get('/api/tokens/list')).tokens; } catch (e) {}
        try { users.value = (await get('/api/members')).users; } catch (e) {}
      }
    }
    // v0.5.7: Fetch model list
    async function fetchModels() {
      if (!ai.base_url) { ElMessage.warning('Please enter Base URL first'); return; }
      loadingModels.value = true;
      try {
        const r = await post('/api/ai/models', {
          base_url: ai.base_url, api_key: ai.api_key || '', profile: ai.name || ''
        });
        modelOptions.value = r.models || [];
        if (!modelOptions.value.length) {
          ElMessage.warning('No models returned');
        } else if (ai.model && !modelOptions.value.includes(ai.model)) {
          ElMessage.warning(
            `Fetched ${modelOptions.value.length} models, but "${ai.model}" is not in the list`);
        } else {
          ElMessage.success(`Fetched ${modelOptions.value.length} models, please select one`);
        }
      } catch (e) { ElMessage.error(e.message); modelOptions.value = []; }
      loadingModels.value = false;
    }
    // v0.5.7: Save profile
    async function saveAiProfile() {
      if (!ai.name || !ai.base_url) { ElMessage.warning('Profile name and Base URL are required'); return; }
      try {
        await post('/api/ai/profiles', {
          name: ai.name, base_url: ai.base_url, api_key: ai.api_key,
          model: ai.model, auto_response_threshold: ai.auto_response_threshold,
          pending_review_threshold: ai.pending_review_threshold,
        });
        ElMessage.success('Profile saved');
        ai.api_key = '';
        load();
        // v0.6.0: Sync bottom-left AI quick config
        if (window.loadAiQuick) window.loadAiQuick();
      } catch (e) { ElMessage.error(e.message); }
    }
    // v0.5.7: Activate profile
    async function activateProfile(row) {
      try {
        await post('/api/ai/activate', { name: row.name });
        ElMessage.success(`Switched to ${row.name} (guard 3s hot-reload)`);
        load();
        if (window.loadAiQuick) window.loadAiQuick();
      } catch (e) { ElMessage.error(e.message); }
    }
    async function deleteProfile(row) {
      try {
        await fetch('/api/ai/profiles/' + encodeURIComponent(row.name), { method: 'DELETE', credentials: 'same-origin' });
        ElMessage.success('Profile deleted');
        load();
        if (window.loadAiQuick) window.loadAiQuick();
      } catch (e) { ElMessage.error(e.message); }
    }
    async function addUser() {
      try {
        await post('/api/members', { ...f });
        ElMessage.success('Member created (must change password on first login)');
        showAdd.value = false;
        f.username = f.password = '';
        load();
      } catch (e) { ElMessage.error(e.message); }
    }
    async function changePw() {
      if (pw.new1 !== pw.new2) { ElMessage.warning('New passwords do not match'); return; }
      try {
        await post('/api/auth/change-password', { old_password: pw.old, new_password: pw.new1 });
        ElMessage.success('Password updated');
        pw.old = pw.new1 = pw.new2 = '';
        localStorage.setItem('guard_me', JSON.stringify({ ...me, must_change_password: false }));
      } catch (e) { ElMessage.error(e.message); }
    }
    async function issueToken() {
      try {
        // v0.5.7: pass for_user separately to backend (permission check); note is description only
        const r = await post('/api/tokens/issue', {
          purpose: tokenPurpose.value, ttl: tokenTtl.value,
          for_user: tokenFor.value, note: tokenNote.value });
        issuedToken.value = r.token;
        ElMessage.success('Token issued (one-time, valid for 5 minutes)');
        tokenNote.value = '';
        tokenFor.value = '';
        load();
      } catch (e) { ElMessage.error(e.message); }
    }
    onMounted(() => {
      load();
      window.loadSettingsData = load;  // v0.6.0: expose to bottom-left AI quick switcher
    });
    return { me, isAdmin, pw, ai, masked, profiles, modelOptions, loadingModels,
      tokenPurpose, tokenTtl, tokenFor, tokenNote, issuedToken, tokens,
      changePw, fetchModels, saveAiProfile, activateProfile, deleteProfile,
      issueToken, fmtTime, fmtTs,
      users, showAdd, f, addUser, ROLE_LABELS, ROLE_COLORS, ROLE_TYPES,
      eligibleUsers };
  },
};

/* ================================================================
 * Members
 * ================================================================ */

/* ================================================================
 * Event Detail Dialog (v0.5.6) — Shared: Alerts / Overview / Behavior Log
 * ================================================================ */
const eventDetail = reactive({ show: false, event: null, ai: null, aiPending: false });
async function openEventDetail(row) {
  eventDetail.show = true;
  eventDetail.event = null;
  eventDetail.ai = null;
  eventDetail.aiPending = false;
  // Behavior log has raw syscall events (no rule/tier2), display directly
  if (!row.rule) {
    eventDetail.event = { ...row, event_type: row.event_type, event: row,
                          is_behavior: true };
    return;
  }
  try {
    const d = await get('/api/alerts/detail?ts=' + encodeURIComponent(row.timestamp));
    eventDetail.event = d.event;
    eventDetail.ai = d.ai;
    // v0.5.6: AI async analysis in progress
    if (!d.ai && d.event && d.event.state !== 'pending_review') {
      eventDetail.aiPending = true;
    }
  } catch (e) { ElMessage.error(e.message); }
}

const EventDetailDialog = {
  template: `
  <el-dialog v-model="eventDetail.show" title="Event Detail" width="640px">
    <template v-if="eventDetail.event">
      <el-descriptions :column="2" size="small" border>
        <el-descriptions-item label="Rule"><span class="ev-rule">{{ eventDetail.event.rule || eventDetail.event.event_type || '—' }}</span></el-descriptions-item>
        <el-descriptions-item label="Severity">
          <el-tag v-if="eventDetail.event.severity" :type="sevTag(eventDetail.event.severity)" size="small">{{ eventDetail.event.severity }}</el-tag>
          <span v-else style="color:var(--muted)">—</span></el-descriptions-item>
        <el-descriptions-item label="Container"><span class="mono">{{ eventDetail.event.container_id }}</span></el-descriptions-item>
        <el-descriptions-item label="Time">{{ fmtTime(eventDetail.event.timestamp) }}</el-descriptions-item>
        <el-descriptions-item label="Event Type"><span class="mono">{{ eventDetail.event.event_type }}</span></el-descriptions-item>
        <el-descriptions-item label="Attack Vector"><span class="mono">{{ eventDetail.event.tier2_vector || '—' }}</span></el-descriptions-item>
        <el-descriptions-item v-if="eventDetail.event.action" label="Action">{{ eventDetail.event.action }} ({{ eventDetail.event.action_status }})</el-descriptions-item>
        <el-descriptions-item v-if="eventDetail.event.state" label="State">{{ eventDetail.event.state }}</el-descriptions-item>
        <el-descriptions-item label="Process" :span="2">
          <span class="mono">{{ eventDetail.event.event?.comm || eventDetail.event.comm || '—' }}
            (PID {{ eventDetail.event.event?.pid || eventDetail.event.pid || '?' }})</span></el-descriptions-item>
        <el-descriptions-item v-if="eventDetail.event.event?.target_path || eventDetail.event.target_path" label="Target Path" :span="2">
          <span class="mono">{{ eventDetail.event.event?.target_path || eventDetail.event.target_path }}</span></el-descriptions-item>
        <el-descriptions-item v-if="eventDetail.event.event?.daddr || eventDetail.event.daddr" label="Target Address" :span="2">
          <span class="mono">{{ eventDetail.event.event?.daddr || eventDetail.event.daddr }}:{{ eventDetail.event.event?.dport || eventDetail.event.dport || '' }}</span></el-descriptions-item>
      </el-descriptions>
      <div v-if="eventDetail.event.tier2_confidence" style="margin-top:10px;font-size:13px">
        <el-tag size="small" type="warning" style="margin-right:8px">Behavior Matrix</el-tag>
        Confidence <b>{{ eventDetail.event.tier2_confidence }}%</b>
        <template v-if="eventDetail.event.tier2_combo">
          <el-tag size="small" type="danger" style="margin-left:8px">Combo Boost</el-tag>
        </template>
      </div>
      <div v-if="eventDetail.event.tier2_narrative" style="margin-top:6px;font-size:13px;color:var(--muted)">
        Behavior Matrix: {{ eventDetail.event.tier2_narrative }}</div>
    </template>

    <div v-if="eventDetail.aiPending" style="margin-top:16px;border-top:1px solid var(--border);padding-top:12px">
      <h4 style="margin-bottom:8px">🤖 AI Analysis <el-tag type="info" size="small" style="margin-left:8px">Analyzing…</el-tag></h4>
      <p style="font-size:13px;color:var(--muted)">Async AI analysis in progress (DeepSeek takes a few seconds); refresh later to see results.</p>
    </div>
    <div v-else-if="eventDetail.ai" style="margin-top:16px;border-top:1px solid var(--border);padding-top:12px">
      <h4 style="margin-bottom:8px">🤖 AI Analysis
        <el-tag :type="eventDetail.ai.ai_verdict === 'true_positive' ? 'danger' : 'success'" size="small" style="margin-left:8px">
          {{ eventDetail.ai.ai_verdict === 'true_positive' ? 'True Positive' : 'False Positive' }} {{ eventDetail.ai.ai_confidence }}%</el-tag>
      </h4>
      <p style="font-size:13px;line-height:1.7;margin-bottom:8px">{{ eventDetail.ai.ai_report }}</p>
      <p v-if="eventDetail.ai.ai_technique" style="font-size:12px;color:var(--muted)">Technique: {{ eventDetail.ai.ai_technique }}</p>
    </div>
    <div v-else-if="eventDetail.event && eventDetail.event.is_behavior"
         style="margin-top:16px;border-top:1px solid var(--border);padding-top:12px">
      <p style="font-size:13px;color:var(--muted)">Behavior log entries are raw syscall events and do not trigger AI analysis.</p>
    </div>
    <div v-else-if="eventDetail.event" style="margin-top:16px;border-top:1px solid var(--border);padding-top:12px">
      <p style="font-size:13px;color:var(--muted)">AI analysis was not triggered for this event (matrix confidence outside [60, 85] or AI not configured)</p>
    </div>
    <template #footer>
      <!-- v0.6.7: Event-level verdict — affects only this event, not other events in same container -->
      <el-button v-if="canJudge" type="danger" size="small" @click="judge('confirmed')">Confirm Attack</el-button>
      <el-button v-if="canJudge" type="warning" size="small" @click="judge('dismissed')">Mark False Positive</el-button>
      <!-- v0.6.7: On-demand AI review -->
      <el-button v-if="canRequestAI" :loading="aiBusy" @click="requestAI">
        🤖 Request AI Review</el-button>
      <el-button v-if="eventDetail.event && eventDetail.event.container_id"
                 type="primary" @click="viewChain">🔗 View Full Attack Chain</el-button>
    </template>
  </el-dialog>`,
  setup() {
    const aiBusy = ref(false);

    // Shown only when event exists without AI result (e.g. T2 confidence >85 or <60).
    // Raw syscall behavior logs have no rule semantics and are excluded.
    const canRequestAI = computed(() =>
      !!eventDetail.event && !eventDetail.ai && !eventDetail.event.is_behavior);

    // Event-level verdict entry: excluded for raw syscall behavior logs
    const canJudge = computed(() =>
      !!eventDetail.event && !eventDetail.event.is_behavior && !!eventDetail.event.rule);

    async function judge(decision) {
      const ev = eventDetail.event || {};
      const ts = ev.timestamp;
      const cid = ev.container_id;
      if (!ts || !cid) return;
      let note = '';
      try {
        if (decision === 'dismissed') {
          const r = await ElMessageBox.prompt(
            'Provide a reason for marking as false positive: recorded in audit trail and used as a benign sample for AI baseline learning.',
            'Mark False Positive',
            { inputPlaceholder: 'e.g. bash reading /etc/passwd on container startup is normal',
              inputValidator: v => (!!(v || '').trim() || 'Reason is required'),
              confirmButtonText: 'Submit', cancelButtonText: 'Cancel' });
          note = (r.value || '').trim();
        } else {
          await ElMessageBox.confirm(
            'Confirm this event as a true attack? DecisionExecutor will execute the response action on this container.',
            'Confirm Attack', { type: 'warning',
                          confirmButtonText: 'Confirm Attack', cancelButtonText: 'Cancel' });
        }
      } catch (e) {
        return;   // user cancelled
      }
      try {
        await post('/api/review/decision', {
          container_id: cid, ts, decision, event_count: 1, note,
        });
        ElMessage.success(decision === 'confirmed' ? 'Attack confirmed' : 'Marked as false positive');
        eventDetail.show = false;   // Queue 3s polling will auto-refresh
      } catch (e) {
        ElMessage.error(e.message);
      }
    }

    async function requestAI() {
      const ts = eventDetail.event && eventDetail.event.timestamp;
      if (!ts || aiBusy.value) return;
      aiBusy.value = true;
      try {
        const r = await post('/api/alerts/analyze', { ts });
        if (r && r.status === 'cached' && r.ai) {
          eventDetail.ai = r.ai;
          eventDetail.aiPending = false;
          ElMessage.success('AI analysis already exists for this event');
          return;
        }
        eventDetail.aiPending = true;
        ElMessage.info('Submitted for AI review (~10–20s)');
        let tries = 0;
        const timer = setInterval(async () => {
          tries += 1;
          try {
            const d = await get('/api/alerts/detail?ts=' + encodeURIComponent(ts));
            if (d && d.ai) {
              eventDetail.ai = d.ai;
              eventDetail.aiPending = false;
              clearInterval(timer);
              ElMessage.success('AI review completed');
              return;
            }
          } catch (e) { /* Ignore polling network jitter */ }
          if (tries >= 15) {
            clearInterval(timer);
            eventDetail.aiPending = false;
            ElMessage.warning('AI review timed out; reopen detail later to view results');
          }
        }, 3000);
      } catch (e) {
        ElMessage.error(e.message);
      } finally {
        aiBusy.value = false;
      }
    }

    // v0.5.8: Navigate to attack chain page
    function viewChain() {
      const cid = eventDetail.event.container_id;
      eventDetail.show = false;  // Auto-close dialog on navigation
      // v0.5.8: Full container lifecycle — pass container only; backend anchors on latest alert
      location.hash = '#/chain?container=' + encodeURIComponent(cid);
    }
    return { eventDetail, sevTag, fmtTime, viewChain, aiBusy, canRequestAI, requestAI,
             canJudge, judge };
  },
};

/* ================================================================
 * Layout + Hash Routing
 * ================================================================ */
const pages = {
  overview: { title: 'Overview', icon: '📊', comp: OverviewPage, roles: ['admin', 'operator', 'analyst'] },
  assets: { title: 'Assets', icon: '🗄️', comp: AssetsPage, roles: ['admin', 'operator', 'analyst'] },
  alerts: { title: 'Alerts', icon: '🚨', comp: AlertsPage, roles: ['admin', 'operator', 'analyst'] },
  review: { title: 'Review Queue', icon: '🧐', comp: ReviewPage, roles: ['admin', 'operator'] },
  behavior: { title: 'Behavior Log', icon: '📜', comp: BehaviorPage, roles: ['admin', 'operator', 'analyst'] },
  rules: { title: 'Rules', icon: '📋', comp: RulesPage, roles: ['admin', 'operator', 'analyst'] },
  ai_rules: { title: 'AI Rules', icon: '🤖', comp: AiRulesPage, roles: ['admin', 'operator', 'analyst'] },
  settings: { title: 'Settings', icon: '⚙️', comp: SettingsPage, roles: ['admin', 'operator', 'analyst'] },
  chain: { title: 'Attack Chain', icon: '🔗', comp: AttackChainPage, roles: ['admin', 'operator', 'analyst'], hidden: true },
};

/* ================================================================
 * Theme (v0.5.6): Dark / Light / System — CSS vars + EP dark css
 * ================================================================ */
const THEME_KEY = 'guard_theme';
function applyTheme(mode) {
  const dark = mode === 'dark' ||
    (mode === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.classList.toggle('dark', dark);   // EP dark css
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
}
const themeState = reactive({ mode: localStorage.getItem(THEME_KEY) || 'system' });
function setTheme(mode) {
  themeState.mode = mode;
  localStorage.setItem(THEME_KEY, mode);
  applyTheme(mode);
}
// Follow system: switch immediately when OS theme changes
const mq = window.matchMedia('(prefers-color-scheme: dark)');
mq.addEventListener('change', () => {
  if (themeState.mode === 'system') applyTheme('system');
});
applyTheme(themeState.mode);

const App = {
  template: `
  <div v-if="!authed" style="min-height:100vh"><login-page :on-logged-in="onLoggedIn" /></div>
  <div v-else class="layout">
    <header class="topbar">
      <div class="topbar-left">
        <button class="logout collapse-btn" @click="toggleSidebar" title="Collapse/Expand Sidebar">≪</button>
        <h2>🛡️ Container Guard</h2>
        <span class="topbar-sub">eBPF Container Escape Detection & Defense</span>
      </div>
      <div class="topbar-right">
        <el-select v-model="themeState.mode" size="small" style="width:110px"
                   @change="setTheme" title="Theme">
          <el-option label="🌙 Dark" value="dark" />
          <el-option label="☀️ Light" value="light" />
          <el-option label="🖥️ System" value="system" />
        </el-select>
        <span class="topbar-user">{{ me.username }}
          <el-tag size="small" :type="ROLE_TYPES[me.role] || 'info'"
                  :color="ROLE_COLORS[me.role] || ''"
                  :style="ROLE_COLORS[me.role] ? 'color:#fff;border:none' : ''"
                  style="margin-left:6px">{{ ROLE_LABELS[me.role] || me.role }}</el-tag>
        </span>
        <button class="logout" @click="logout">Logout</button>
      </div>
    </header>
    <aside class="sidebar" :class="{ collapsed: sidebarCollapsed }">
      <nav class="nav">
        <a v-for="(p, key) in allowedPages" :key="key"
           :class="{ active: route === key && !mustChangePw }" @click="go(key)"
           :title="p.title">
          <span class="nav-icon">{{ p.icon }}</span>
          <span v-if="!sidebarCollapsed" class="nav-label">{{ p.title }}</span>
        </a>
      </nav>
      <!-- v0.5.7: AI Quick Config (bottom-left) -->
      <div v-if="!sidebarCollapsed" class="ai-quick">
        <div class="ai-quick-title">🤖 AI Quick Config</div>
        <el-select v-model="aiQuick.name" placeholder="Select profile" size="small"
                   style="width:100%" @change="loadAiQuickThresholds">
          <el-option v-for="p in aiProfiles" :key="p.name"
                     :label="p.name + (p.active ? ' (active)' : '')" :value="p.name" />
        </el-select>
        <div class="ai-quick-row">
          <span>Auto Threshold</span>
          <el-input-number v-model="aiQuick.auto_response_threshold" :min="0" :max="100"
                           size="small" style="width:90px" />
        </div>
        <div class="ai-quick-row">
          <span>Review Threshold</span>
          <el-input-number v-model="aiQuick.pending_review_threshold" :min="0" :max="100"
                           size="small" style="width:90px" />
        </div>
        <el-button type="primary" size="small" style="width:100%;margin-top:8px"
                   :loading="aiQuickSaving" @click="aiQuickSave">Apply Switch</el-button>
        <a class="ai-quick-link" @click="go('settings')">→ Full Settings</a>
      </div>
    </aside>
    <main class="main">
      <div v-if="mustChangePw" class="panel" style="max-width:480px;margin:60px auto">
        <h3>🔒 Please Change Initial Password</h3>
        <p style="color:var(--muted);font-size:13px;margin:8px 0 16px">
          Account {{ me.username }} is using an initial password. Please change it to continue.</p>
        <el-form :model="pw" label-width="130px" size="small" @submit.prevent>
          <el-form-item label="Old Password"><el-input v-model="pw.old" type="password" show-password /></el-form-item>
          <el-form-item label="New Password"><el-input v-model="pw.new1" type="password" show-password /></el-form-item>
          <el-form-item label="Confirm Password"><el-input v-model="pw.new2" type="password" show-password /></el-form-item>
          <el-button type="primary" :loading="savingPw" @click="submitMustChange">Update & Continue</el-button>
        </el-form>
      </div>
      <component v-else :is="currentComp" />
    </main>
    <event-detail-dialog />
  </div>`,
  components: { 'login-page': LoginPage, 'event-detail-dialog': EventDetailDialog },
  setup() {
    const authed = ref(false);
    const me = reactive({ username: '', role: '', must_change_password: false });
    const route = ref('overview');
    const allowedPages = ref(Object.fromEntries(
      Object.entries(pages).filter(([, p]) => !p.hidden)));
    const sidebarCollapsed = ref(localStorage.getItem('guard_sidebar') === '1');
    // v0.5.7: AI quick config (bottom-left)
    const aiProfiles = ref([]);
    const aiQuick = reactive({ name: '', auto_response_threshold: 85, pending_review_threshold: 60 });
    const aiQuickSaving = ref(false);
    async function loadAiQuick() {
      try {
        const prof = await get('/api/ai/profiles');
        aiProfiles.value = prof.profiles || [];
        const active = prof.profiles?.find(p => p.active) || prof.profiles?.[0];
        if (active) {
          aiQuick.name = active.name;
          aiQuick.auto_response_threshold = active.auto_response_threshold ?? 85;
          aiQuick.pending_review_threshold = active.pending_review_threshold ?? 60;
        }
      } catch (e) {}
    }
    function loadAiQuickThresholds() {
      const p = aiProfiles.value.find(x => x.name === aiQuick.name);
      if (p) {
        aiQuick.auto_response_threshold = p.auto_response_threshold ?? 85;
        aiQuick.pending_review_threshold = p.pending_review_threshold ?? 60;
      }
    }
    async function aiQuickSave() {
      if (!aiQuick.name) { ElMessage.warning('Please select a profile first'); return; }
      aiQuickSaving.value = true;
      try {
        await post('/api/ai/activate', {
          name: aiQuick.name,
          thresholds: {
            auto_response_threshold: aiQuick.auto_response_threshold,
            pending_review_threshold: aiQuick.pending_review_threshold,
          },
        });
        ElMessage.success(`Switched to ${aiQuick.name} (thresholds saved)`);
        loadAiQuick();
        // v0.6.0: Sync Settings page AI profile list
        if (window.loadSettingsData) window.loadSettingsData();
      } catch (e) { ElMessage.error(e.message); }
      aiQuickSaving.value = false;
    }
    function toggleSidebar() {
      sidebarCollapsed.value = !sidebarCollapsed.value;
      localStorage.setItem('guard_sidebar', sidebarCollapsed.value ? '1' : '0');
    }
    // v0.5.8: Keep collapsed state when switching pages (icons + tooltips allow navigation)
    function go(key) {
      location.hash = '#' + key;
    }

    async function refreshMe() {
      try {
        const r = await get('/api/auth/me');
        if (r.authenticated) {
          authed.value = true;
          Object.assign(me, r);
          localStorage.setItem('guard_me', JSON.stringify(r));
          mustChangePw.value = !!r.must_change_password;
        } else {
          authed.value = false;
          location.hash = '#/login';
        }
      } catch (e) { authed.value = false; }
    }
    // Forced password change (v0.5.6): initial accounts must change password on first login
    const mustChangePw = ref(false);
    const pw = reactive({ old: '', new1: '', new2: '' });
    const savingPw = ref(false);
    async function submitMustChange() {
      if (pw.new1 !== pw.new2) { ElMessage.warning('New passwords do not match'); return; }
      savingPw.value = true;
      try {
        await post('/api/auth/change-password', { old_password: pw.old, new_password: pw.new1 });
        ElMessage.success('Password updated');
        mustChangePw.value = false;
        me.must_change_password = false;
        localStorage.setItem('guard_me', JSON.stringify({ ...me, must_change_password: false }));
        pw.old = pw.new1 = pw.new2 = '';
        location.hash = '#/overview';
      } catch (e) { ElMessage.error(e.message); }
      savingPw.value = false;
    }
    function onHash() {
      // Compatible with #/alerts and #alerts: strip # and leading slash, strip ?filter=
      const raw = location.hash.replace('#', '').replace(/^\//, '') || 'overview';
      const key = raw.split('?')[0];
      route.value = pages[key] ? key : 'overview';
    }
    async function logout() {
      try { await post('/api/auth/logout'); } catch (e) {}
      localStorage.removeItem('guard_me');
      authed.value = false;
      location.hash = '#/login';
    }
    // Refresh auth state and load AI profiles immediately after login (APIs 401 before authed)
    const onLoggedIn = () => { refreshMe(); loadAiQuick(); };

    const currentComp = computed(() => pages[route.value]?.comp || OverviewPage);

    onMounted(() => {
      onHash();
      window.addEventListener('hashchange', onHash);
      refreshMe();
      loadAiQuick();
      window.loadAiQuick = loadAiQuick;  // v0.6.0: expose to Settings page component
    });
    return { authed, me, route, allowedPages, currentComp, go, logout, onLoggedIn,
             themeState, setTheme, sidebarCollapsed, toggleSidebar,
             ROLE_LABELS, ROLE_COLORS, ROLE_TYPES,
             mustChangePw, pw, savingPw, submitMustChange,
             aiProfiles, aiQuick, aiQuickSaving, loadAiQuickThresholds, aiQuickSave };
  },
};

createApp(App).use(ElementPlus).mount('#app');

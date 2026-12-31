//! Self-contained, zero-CDN offline Desktop Reverse-Engineering IDE UI template for `tersafe-re gui`.

pub const WORKBENCH_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>tersafe-re v__VERSION__ — 逆向分析与 ObjVM 穿透工作台</title>
<style>
:root {
  --bg-app: #0b0d12;
  --bg-side: #10131a;
  --bg-surface: #151922;
  --bg-elev: #1b202c;
  --bg-hover: #222938;
  --bg-input: #0d1017;
  --border: #232a38;
  --border-strong: #313b4e;
  --txt-main: #e6eaf2;
  --txt-sec: #94a0b8;
  --txt-dim: #647087;
  --accent: #3b82f6;
  --accent-hover: #2563eb;
  --accent-soft: rgba(59, 130, 246, 0.14);
  --code-fg: #7dd3fc;
  --code-bg: rgba(15, 23, 38, 0.75);
  --ok: #10b981;
  --ok-soft: rgba(16, 185, 129, 0.14);
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.14);
  --err: #ef4444;
  --err-soft: rgba(239, 68, 68, 0.14);
  --purple: #a78bfa;
  --purple-soft: rgba(167, 139, 250, 0.14);
  --shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
  --mono: "Cascadia Code", "JetBrains Mono", "Consolas", "Courier New", monospace;
  --sans: "Segoe UI Variable", "Segoe UI", "PingFang SC", "Microsoft YaHei UI", "Microsoft YaHei", system-ui, sans-serif;
}

body.theme-light {
  --bg-app: #f3f5f9;
  --bg-side: #ffffff;
  --bg-surface: #ffffff;
  --bg-elev: #f8fafc;
  --bg-hover: #eef2f7;
  --bg-input: #ffffff;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --txt-main: #0f172a;
  --txt-sec: #475569;
  --txt-dim: #64748b;
  --accent: #2563eb;
  --accent-hover: #1d4ed8;
  --accent-soft: rgba(37, 99, 235, 0.1);
  --code-fg: #0369a1;
  --code-bg: #f1f5f9;
  --ok: #059669;
  --ok-soft: rgba(5, 150, 105, 0.1);
  --warn: #d97706;
  --warn-soft: rgba(217, 119, 6, 0.1);
  --err: #dc2626;
  --err-soft: rgba(220, 38, 38, 0.1);
  --purple: #7c3aed;
  --purple-soft: rgba(124, 58, 237, 0.1);
  --shadow: 0 12px 32px rgba(15, 23, 42, 0.12);
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  height: 100vh;
  overflow: hidden;
  background: var(--bg-app);
  color: var(--txt-main);
  font-family: var(--sans);
  font-size: 13px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}

::-webkit-scrollbar { width: 7px; height: 7px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: var(--txt-dim); }

/* ================= APP SHELL ================= */
.app-shell {
  display: grid;
  grid-template-columns: 268px 1fr;
  grid-template-rows: 1fr 26px;
  height: 100vh;
  width: 100vw;
}

/* ================= SIDEBAR ================= */
.sidebar {
  grid-row: 1 / 2;
  grid-column: 1 / 2;
  background: var(--bg-side);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  user-select: none;
}

.brand-bar {
  height: 50px;
  padding: 0 14px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
}
.brand-left { display: flex; align-items: center; gap: 9px; }
.brand-logo {
  width: 24px;
  height: 24px;
  border-radius: 6px;
  background: var(--accent);
  color: #fff;
  display: flex;
  align-items: center;
  justify-content: center;
  font-family: var(--mono);
  font-weight: 800;
  font-size: 12px;
  letter-spacing: -0.5px;
}
.brand-title { font-weight: 700; font-size: 14px; letter-spacing: 0.2px; }
.ver-pill {
  font-family: var(--mono);
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--bg-elev);
  color: var(--txt-sec);
  border: 1px solid var(--border);
}

.side-section-label {
  padding: 12px 14px 5px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: var(--txt-dim);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.nav-list { padding: 0 8px; flex-shrink: 0; }
.nav-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 9px;
  padding: 8px 10px;
  margin-bottom: 2px;
  border-radius: 6px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--txt-sec);
  font-family: var(--sans);
  font-size: 12.8px;
  font-weight: 500;
  cursor: pointer;
  text-align: left;
  transition: background 0.12s, color 0.12s;
}
.nav-item:hover { background: var(--bg-hover); color: var(--txt-main); }
.nav-item.active {
  background: var(--accent-soft);
  color: var(--accent);
  border-color: rgba(59, 130, 246, 0.28);
  font-weight: 600;
}
.nav-item-left { display: flex; align-items: center; gap: 9px; min-width: 0; }
.nav-icon { width: 15px; height: 15px; flex-shrink: 0; opacity: 0.88; }
.nav-count {
  font-family: var(--mono);
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 10px;
  background: var(--bg-elev);
  color: var(--txt-sec);
  border: 1px solid var(--border);
}
.nav-item.active .nav-count {
  background: var(--accent);
  color: #fff;
  border-color: var(--accent);
}

/* Workspace Sample Tree */
.sample-panel {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  border-top: 1px solid var(--border);
  margin-top: 8px;
}
.sample-toolbar {
  padding: 8px 10px 6px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.sample-tabs {
  display: grid;
  grid-template-columns: 1fr 1fr;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 2px;
}
.sample-tab {
  border: none;
  background: transparent;
  color: var(--txt-sec);
  font-size: 11.5px;
  font-weight: 600;
  padding: 4px 6px;
  border-radius: 4px;
  cursor: pointer;
}
.sample-tab.active { background: var(--bg-elev); color: var(--txt-main); }

.sample-tree {
  flex: 1;
  overflow-y: auto;
  padding: 2px 8px 10px;
}
.group-hdr {
  font-size: 11px;
  font-weight: 700;
  color: var(--txt-dim);
  padding: 7px 6px 3px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.sample-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 5px 8px;
  margin-bottom: 1px;
  border-radius: 5px;
  cursor: pointer;
  color: var(--txt-sec);
  font-size: 12px;
}
.sample-row:hover { background: var(--bg-hover); color: var(--txt-main); }
.sample-row.active {
  background: var(--accent-soft);
  color: var(--accent);
  font-weight: 600;
}
.sample-row-left {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
}
.sample-name {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.kind-tag {
  font-family: var(--mono);
  font-size: 9.5px;
  font-weight: 700;
  padding: 1px 4px;
  border-radius: 3px;
  text-transform: uppercase;
  flex-shrink: 0;
}
.kind-so { background: var(--accent-soft); color: var(--accent); }
.kind-apk, .kind-apk_dir, .kind-dir { background: var(--ok-soft); color: var(--ok); }
.kind-xml, .kind-il2cpp_meta, .kind-dat { background: var(--purple-soft); color: var(--purple); }
.sample-size {
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--txt-dim);
  flex-shrink: 0;
}

/* ================= WORKSPACE MAIN COLUMN ================= */
.workspace-col {
  grid-row: 1 / 2;
  grid-column: 2 / 3;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}

/* Unified Top Target Omnibar */
.omnibar {
  height: 50px;
  padding: 0 16px;
  background: var(--bg-side);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}
.omni-input-wrap {
  flex: 1;
  display: flex;
  align-items: center;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 6px;
  height: 33px;
  padding: 0 8px;
  gap: 8px;
  min-width: 220px;
  transition: border-color 0.12s;
}
.omni-input-wrap:focus-within { border-color: var(--accent); }
.omni-input {
  flex: 1;
  border: none;
  background: transparent;
  color: var(--txt-main);
  font-family: var(--mono);
  font-size: 12.2px;
  outline: none;
  min-width: 0;
}

/* Buttons & Inputs */
.btn {
  height: 32px;
  padding: 0 11px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--bg-elev);
  color: var(--txt-main);
  font-family: var(--sans);
  font-size: 12.2px;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  white-space: nowrap;
  transition: background 0.12s, border-color 0.12s;
}
.btn:hover { background: var(--bg-hover); border-color: var(--border-strong); }
.btn:disabled { opacity: 0.48; cursor: not-allowed; }
.btn-sm { height: 27px; padding: 0 9px; font-size: 11.5px; border-radius: 5px; }
.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
.btn-danger {
  background: var(--err-soft);
  border-color: rgba(239, 68, 68, 0.35);
  color: var(--err);
}
.btn-danger:hover { background: var(--err); color: #fff; }
.btn-ghost { background: transparent; border-color: transparent; color: var(--txt-sec); }
.btn-ghost:hover { background: var(--bg-hover); color: var(--txt-main); }

.input, .select {
  height: 31px;
  background: var(--bg-input);
  color: var(--txt-main);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 0 9px;
  font-size: 12.2px;
  outline: none;
}
.input { font-family: var(--mono); }
.select { font-family: var(--sans); }
.input:focus, .select:focus { border-color: var(--accent); }

/* View Container */
.view-host {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.view-pane {
  display: none;
  flex: 1;
  min-height: 0;
  flex-direction: column;
  padding: 14px 16px;
  gap: 12px;
  overflow-y: auto;
}
.view-pane.active { display: flex; }
.view-pane.fixed-pane { overflow: hidden; }

/* Cards & Bars */
.panel {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px;
}
.panel-fill {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
}
.panel-toolbar {
  padding: 9px 12px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  background: var(--bg-elev);
  flex-shrink: 0;
}
.panel-scroll {
  flex: 1;
  min-height: 0;
  overflow: auto;
}

/* Metric Strip */
.metrics-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
  flex-shrink: 0;
}
.metric-card {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 10px 12px;
}
.metric-k { font-size: 11.5px; color: var(--txt-sec); margin-bottom: 3px; }
.metric-v { font-family: var(--mono); font-size: 18px; font-weight: 700; color: var(--txt-main); }
.metric-sub { font-size: 11px; color: var(--txt-dim); margin-left: 4px; font-weight: 400; }

/* Segmented Tabs */
.seg-bar {
  display: inline-flex;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 2px;
  gap: 2px;
  flex-wrap: wrap;
}
.seg-btn {
  border: none;
  background: transparent;
  color: var(--txt-sec);
  padding: 5px 11px;
  border-radius: 4px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.seg-btn:hover { color: var(--txt-main); }
.seg-btn.active { background: var(--bg-surface); color: var(--accent); box-shadow: 0 1px 2px rgba(0,0,0,0.18); }

/* Filter Chips */
.chip-row { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
.chip {
  padding: 4px 10px;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: var(--bg-surface);
  color: var(--txt-sec);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.chip:hover { border-color: var(--border-strong); color: var(--txt-main); }
.chip.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }

/* Badges */
.tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 4px;
  white-space: nowrap;
  background: var(--bg-elev);
  color: var(--txt-sec);
  border: 1px solid var(--border);
}
.tag-blue { background: var(--accent-soft); color: var(--accent); border-color: rgba(59,130,246,0.3); }
.tag-ok { background: var(--ok-soft); color: var(--ok); border-color: rgba(16,185,129,0.3); }
.tag-warn { background: var(--warn-soft); color: var(--warn); border-color: rgba(245,158,11,0.3); }
.tag-err { background: var(--err-soft); color: var(--err); border-color: rgba(239,68,68,0.3); }
.tag-purple { background: var(--purple-soft); color: var(--purple); border-color: rgba(167,139,250,0.3); }

/* Data Tables */
table.data-tbl {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.2px;
}
table.data-tbl th, table.data-tbl td {
  padding: 7px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
table.data-tbl th {
  position: sticky;
  top: 0;
  z-index: 2;
  background: var(--bg-elev);
  color: var(--txt-sec);
  font-weight: 600;
  font-size: 11.5px;
  white-space: nowrap;
}
table.data-tbl tr:hover td { background: var(--bg-hover); }
.nowrap { white-space: nowrap; }
.decoy-tr td { opacity: 0.52; }

code, .mono {
  font-family: var(--mono);
  font-size: 11.8px;
}
.code-pill {
  font-family: var(--mono);
  font-size: 11.6px;
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 1.5px 6px;
  border-radius: 4px;
  border: 1px solid var(--border);
  display: inline-block;
  max-width: 100%;
  overflow-wrap: anywhere;
}
.code-pill.nowrap { white-space: nowrap; overflow-wrap: normal; }
.copyable { cursor: pointer; transition: border-color 0.1s; }
.copyable:hover { border-color: var(--accent); }

pre.code-box {
  margin: 0;
  padding: 12px 14px;
  background: var(--bg-input);
  color: var(--txt-main);
  font-family: var(--mono);
  font-size: 12px;
  line-height: 1.55;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  flex: 1;
}

/* Action Cards Grid (Overview) */
.action-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(275px, 1fr));
  gap: 12px;
}
.action-card {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
  transition: border-color 0.14s, transform 0.14s;
}
.action-card:hover { border-color: var(--accent); }
.action-card.recommended { border-color: rgba(59, 130, 246, 0.55); background: linear-gradient(180deg, var(--accent-soft) 0%, var(--bg-surface) 60%); }
.action-card h4 { margin: 0 0 4px; font-size: 13.5px; display: flex; align-items: center; justify-content: space-between; }
.action-card p { margin: 0; font-size: 12px; color: var(--txt-sec); line-height: 1.45; }

/* Master-Detail Split */
.split-lr {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 270px 1fr;
  gap: 12px;
}
.split-runner {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 380px 1fr;
  gap: 12px;
}

.vendor-row {
  padding: 8px 11px;
  border-bottom: 1px solid var(--border);
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.vendor-row:hover { background: var(--bg-hover); }
.vendor-row.active { background: var(--accent-soft); border-left: 3px solid var(--accent); }

.entropy-track {
  display: inline-block;
  width: 84px;
  height: 7px;
  background: var(--bg-input);
  border-radius: 4px;
  overflow: hidden;
  vertical-align: middle;
  margin-right: 7px;
  border: 1px solid var(--border);
}
.entropy-fill { height: 100%; background: var(--accent); }

/* Empty State */
.empty-box {
  padding: 40px 20px;
  text-align: center;
  color: var(--txt-sec);
}
.empty-box h3 { margin: 0 0 6px; font-size: 15px; color: var(--txt-main); }
.empty-box p { margin: 0 0 14px; font-size: 12.5px; color: var(--txt-dim); }

/* Status Footer */
.footer-bar {
  grid-row: 2 / 3;
  grid-column: 1 / 3;
  background: var(--bg-side);
  border-top: 1px solid var(--border);
  padding: 0 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11.5px;
  color: var(--txt-sec);
}
.dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ok);
  margin-right: 5px;
}
.dot.warn { background: var(--warn); }
.dot.busy { background: var(--accent); animation: pulse 1s infinite alternate; }
@keyframes pulse { from { opacity: 0.35; } to { opacity: 1; } }

/* Toast Notification */
.toast-stack {
  position: fixed;
  right: 18px;
  bottom: 38px;
  z-index: 9999;
  display: flex;
  flex-direction: column;
  gap: 8px;
  pointer-events: none;
}
.toast {
  pointer-events: auto;
  min-width: 240px;
  max-width: 440px;
  padding: 9px 13px;
  border-radius: 7px;
  background: var(--bg-elev);
  border: 1px solid var(--border-strong);
  color: var(--txt-main);
  box-shadow: var(--shadow);
  font-size: 12.3px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.toast.err { border-left: 3px solid var(--err); }
.toast.ok { border-left: 3px solid var(--ok); }
.toast.info { border-left: 3px solid var(--accent); }

/* Built-in Zero-Latency File Browser Modal */
.modal-mask {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.58);
  z-index: 5000;
  display: none;
  align-items: center;
  justify-content: center;
}
.modal-mask.open { display: flex; }
.modal-win {
  width: 780px;
  max-width: 94vw;
  height: 540px;
  max-height: 88vh;
  background: var(--bg-surface);
  border: 1px solid var(--border-strong);
  border-radius: 10px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.modal-hdr {
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elev);
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-weight: 700;
}
.modal-body {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 195px 1fr;
}
.fb-places {
  border-right: 1px solid var(--border);
  padding: 8px;
  overflow-y: auto;
  background: var(--bg-side);
}
.fb-list {
  flex: 1;
  overflow-y: auto;
  padding: 6px;
}
.fb-row {
  padding: 6px 9px;
  border-radius: 5px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.2px;
}
.fb-row:hover { background: var(--bg-hover); }
.modal-ftr {
  padding: 9px 14px;
  border-top: 1px solid var(--border);
  background: var(--bg-elev);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
</style>
</head>
<body>

<div class="app-shell">
  <!-- ================= LEFT SIDEBAR ================= -->
  <aside class="sidebar">
    <div class="brand-bar">
      <div class="brand-left">
        <div class="brand-logo">TR</div>
        <span class="brand-title">tersafe-re</span>
        <span class="ver-pill">v__VERSION__</span>
      </div>
      <button class="btn btn-sm btn-ghost" onclick="toggleTheme()" title="切换深色 / 浅色界面主题">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>
      </button>
    </div>

    <div class="side-section-label">分析工作台视图</div>
    <nav class="nav-list">
      <button class="nav-item active" data-view="view-overview" onclick="switchView('view-overview')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
          <span>概览与智能诊断</span>
        </span>
        <span class="nav-count" id="badge-overview">就绪</span>
      </button>

      <button class="nav-item" data-view="view-elf" onclick="switchView('view-elf')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg>
          <span>ELF 结构与字符串</span>
        </span>
        <span class="nav-count" id="badge-elf">—</span>
      </button>

      <button class="nav-item" data-view="view-detect" onclick="switchView('view-detect')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
          <span>安全检测函数扫描</span>
        </span>
        <span class="nav-count" id="badge-detect">—</span>
      </button>

      <button class="nav-item" data-view="view-objvm" onclick="switchView('view-objvm')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
          <span>ObjVM 深度穿透</span>
        </span>
        <span class="nav-count" id="badge-objvm">—</span>
      </button>

      <button class="nav-item" data-view="view-cloud" onclick="switchView('view-cloud')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>
          <span>云手机规则伪 C</span>
        </span>
        <span class="nav-count" id="badge-cloud">—</span>
      </button>

      <button class="nav-item" data-view="view-runner" onclick="switchView('view-runner')">
        <span class="nav-item-left">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
          <span>批处理与动态仿真</span>
        </span>
        <span class="nav-count" id="badge-runner">空闲</span>
      </button>
    </nav>

    <!-- Workspace Sample Explorer -->
    <div class="sample-panel">
      <div class="sample-toolbar">
        <div class="sample-tabs">
          <button class="sample-tab active" id="stab-ws" onclick="switchSampleTab('ws')">工作区样本</button>
          <button class="sample-tab" id="stab-recent" onclick="switchSampleTab('recent')">最近打开</button>
        </div>
        <input type="text" class="input" id="sample-filter" placeholder="筛选游戏或 SO 名称..." oninput="renderSidebarSamples()" style="height:28px;font-size:11.8px;"/>
      </div>
      <div class="sample-tree" id="sample-tree"></div>
    </div>
  </aside>

  <!-- ================= RIGHT MAIN WORKSPACE ================= -->
  <div class="workspace-col">
    <!-- Unified Global Target Omnibar -->
    <header class="omnibar">
      <div class="omni-input-wrap">
        <span class="tag tag-blue" id="omni-kind-tag">未选择目标</span>
        <input type="text" class="omni-input" id="global-target" placeholder="输入或粘贴 .so / .apk / 游戏解包目录 / cloud_feature.xml 路径，按回车立即分析..." onkeydown="if(event.key==='Enter')loadTarget(this.value)"/>
      </div>
      <button class="btn btn-primary" onclick="loadTarget(document.getElementById('global-target').value)" title="载入并智能识别当前目标">载入</button>
      <button class="btn" onclick="openFileBrowser('target')" title="零延迟内置磁盘浏览器 (Ctrl+O)">浏览磁盘</button>
      <button class="btn" onclick="pickNativeFile()" title="打开 Windows 原生文件对话框 (UTF-16 无乱码)">系统选框</button>
      <button class="btn btn-ghost" onclick="revealInExplorer(gTargetPath)" title="在资源管理器中定位当前目标">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
      </button>
      <div style="width:1px;height:20px;background:var(--border);margin:0 2px"></div>
      <button class="btn btn-sm" onclick="openFileBrowser('outdir')" title="点击更改成果默认输出根目录">
        <span style="color:var(--txt-sec)">输出根目录:</span>
        <span class="mono" id="out-root-label" style="max-width:155px;overflow:hidden;text-overflow:ellipsis;">自动</span>
      </button>
    </header>

    <div class="view-host">
      <!-- ================= VIEW 1: OVERVIEW & SMART RADAR ================= -->
      <section id="view-overview" class="view-pane active">
        <div id="ovw-empty" class="panel empty-box">
          <h3>选择一个二进制样本或游戏目录开始分析</h3>
          <p>单击左侧「工作区样本」中的任意条目，或点击上方「浏览磁盘」（快捷键 Ctrl+O）直接载入 .so / .apk / 解包目录 / .xml</p>
          <div style="display:flex;gap:8px;justify-content:center;">
            <button class="btn btn-primary" onclick="openFileBrowser('target')">打开内置磁盘浏览器 (Ctrl+O)</button>
            <button class="btn" onclick="pickNativeFile()">Windows 系统文件框</button>
          </div>
        </div>

        <div id="ovw-content" style="display:none;flex-direction:column;gap:12px;">
          <div class="panel" id="ovw-header-card"></div>
          <div class="metrics-row" id="ovw-metrics"></div>
          <div>
            <div style="font-size:12px;font-weight:700;color:var(--txt-sec);margin-bottom:8px;">针对当前目标的一键分析动作</div>
            <div class="action-grid" id="ovw-actions"></div>
          </div>
          <div class="panel" id="ovw-sublibs-panel" style="display:none;"></div>
        </div>
      </section>

      <!-- ================= VIEW 2: ELF64 & STRING POOLS ================= -->
      <section id="view-elf" class="view-pane fixed-pane">
        <div class="metrics-row" id="elf-metrics"></div>
        <div class="panel-fill">
          <div class="panel-toolbar">
            <div class="seg-bar">
              <button class="seg-btn active" data-esub="strs" onclick="switchElfTab('strs', this)">自动解密字符串池</button>
              <button class="seg-btn" data-esub="syms" onclick="switchElfTab('syms', this)">导出与导入符号</button>
              <button class="seg-btn" data-esub="secs" onclick="switchElfTab('secs', this)">ELF 节表与熵值</button>
              <button class="seg-btn" data-esub="svcs" onclick="switchElfTab('svcs', this)">直调 SVC #0 &amp; .init_array</button>
            </div>
            <div style="display:flex;gap:6px;align-items:center;">
              <input type="text" class="input" id="elf-q" placeholder="搜索字符串 / 符号 / 地址 (Ctrl+K)..." oninput="renderElfActiveTab()" style="width:260px;height:28px;"/>
              <button class="btn btn-sm" onclick="exportElfCurrentJson()">导出 JSON</button>
              <button class="btn btn-sm" onclick="loadElfInspect(true)">刷新</button>
            </div>
          </div>
          <div class="panel-scroll" id="elf-table-host">
            <div class="empty-box">载入任意 ARM64 .so 后自动展示节熵、符号与四引擎解密字符串</div>
          </div>
        </div>
      </section>

      <!-- ================= VIEW 3: SECURITY DETECTION SCANNER ================= -->
      <section id="view-detect" class="view-pane fixed-pane">
        <div class="metrics-row" id="det-metrics"></div>
        <div class="panel-fill">
          <div class="panel-toolbar">
            <div class="chip-row" id="det-cat-chips"></div>
            <div style="display:flex;gap:6px;align-items:center;">
              <input type="text" class="input" id="det-q" placeholder="搜索检测函数 / 特征串 / Syscall..." oninput="renderDetectTable()" style="width:240px;height:28px;"/>
              <button class="btn btn-sm" onclick="copyDetectScript('ida')">复制 IDA 9 脚本</button>
              <button class="btn btn-sm" onclick="copyDetectScript('ghidra')">复制 Ghidra 脚本</button>
              <button class="btn btn-sm" onclick="loadDetectScan(true)">重新扫描</button>
            </div>
          </div>
          <div class="panel-scroll" id="det-table-host">
            <div class="empty-box">载入任意 ARM64 .so 后自动扫描 8 大类反作弊 / Frida / Root / 云手机检测函数</div>
          </div>
        </div>
      </section>

      <!-- ================= VIEW 4: OBJVM END-TO-END DEEP AUDIT ================= -->
      <section id="view-objvm" class="view-pane fixed-pane">
        <div class="panel" style="padding:10px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;flex-shrink:0;">
          <div style="display:flex;align-items:center;gap:10px;min-width:0;flex:1;">
            <span style="font-weight:700;">ObjVM × __ff_&lt;id&gt; × 内层异或串池 × 云规则深度穿透</span>
            <span class="tag" id="ov-out-tag" title="自动分配的重建 ELF 与报告输出目录">未运行</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center;">
            <button class="btn btn-sm" id="btn-ov-open" onclick="if(gOvOutDir)revealInExplorer(gOvOutDir)" disabled>打开产物目录</button>
            <button class="btn btn-sm btn-primary" id="btn-ov-run" onclick="runObjvmAuditNow()">一键执行 ObjVM 深度穿透</button>
          </div>
        </div>

        <div class="metrics-row" id="ov-metrics" style="display:none;"></div>

        <div class="panel-fill">
          <div class="panel-toolbar">
            <div class="seg-bar">
              <button class="seg-btn active" onclick="switchOvTab('scanners', this)">内置 Scanner / 策略总线 / 杀链</button>
              <button class="seg-btn" onclick="switchOvTab('inner', this)">内层滚动异或串池 (0x88/+4)</button>
              <button class="seg-btn" onclick="switchOvTab('ff', this)">宿主 __ff_&lt;id&gt; 语义原型表</button>
              <button class="seg-btn" onclick="switchOvTab('ida', this)">IDA Pro 9.x 一键标注脚本</button>
            </div>
            <div style="display:flex;gap:6px;align-items:center;" id="ov-filter-bar">
              <select class="select" id="ov-mod-sel" onchange="renderOvActiveTab()" style="height:28px;display:none;"></select>
              <input type="text" class="input" id="ov-q" placeholder="过滤当前表格内容..." oninput="renderOvActiveTab()" style="width:240px;height:28px;"/>
            </div>
          </div>
          <div class="panel-scroll" id="ov-body-host">
            <div class="empty-box">
              <h3>ObjVM 静态重建与跨层穿透引擎</h3>
              <p>选择包含 ObjVM 虚拟机的宿主库（如 libtersafe.so 或 libtprt.so），点击右上角「一键执行 ObjVM 深度穿透」即可静态重编译全部子 .so、解密二层异或串池并恢复 __ff_ 宿主原型。</p>
            </div>
          </div>
        </div>
      </section>

      <!-- ================= VIEW 5: CLOUD_FEATURE.XML PSEUDO-C AUDITOR ================= -->
      <section id="view-cloud" class="view-pane fixed-pane">
        <div class="panel" style="padding:9px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;flex-shrink:0;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="font-weight:700;">规则包:</span>
            <select class="select" id="cf-bundle-sel" onchange="selectCloudBundle(this.value)" style="height:28px;min-width:260px;"></select>
            <select class="select" id="cf-type-sel" onchange="renderCloudDetail()" style="height:28px;">
              <option value="all">全部原语 (type 1..10)</option>
              <option value="1">type=1 设备指纹字段</option>
              <option value="2">type=2 系统属性 getprop</option>
              <option value="3">type=3 文件路径存在</option>
              <option value="4">type=4 已安装应用包名</option>
              <option value="6">type=6 Binder 服务探测</option>
              <option value="7">type=7 FindClass 类探测</option>
              <option value="8">type=8 文件内容行扫描</option>
              <option value="9">type=9 容器密度 / mnt ns 阈值</option>
              <option value="10">type=10 内核 KVM 模块</option>
            </select>
            <label style="display:inline-flex;align-items:center;gap:4px;cursor:pointer;font-size:12px;color:var(--txt-sec);">
              <input type="checkbox" id="cf-hide-b" onchange="renderCloudDetail()"/> 隐藏 key="B" 诱饵
            </label>
          </div>
          <div style="display:flex;gap:6px;align-items:center;">
            <div class="seg-bar">
              <button class="seg-btn active" id="cf-mode-tbl" onclick="setCloudViewMode('table')">结构化规则表</button>
              <button class="seg-btn" id="cf-mode-code" onclick="setCloudViewMode('code')">完整伪 C 函数视图</button>
            </div>
            <input type="text" class="input" id="cf-q" placeholder="搜索路径 / 属性 / 伪 C..." oninput="renderCloudDetail()" style="width:195px;height:28px;"/>
          </div>
        </div>

        <div class="split-lr">
          <div class="panel-fill">
            <div class="panel-toolbar" style="padding:7px 9px;">
              <input type="text" class="input" id="cf-vendor-q" placeholder="筛选云手机厂商 (<dev>)..." oninput="renderCloudVendors()" style="width:100%;height:27px;"/>
            </div>
            <div class="panel-scroll" id="cf-vendor-host">
              <div class="empty-box" style="padding:24px 10px;">载入 libtersafe.so 或 cloud_feature.xml 自动解码</div>
            </div>
          </div>

          <div class="panel-fill">
            <div class="panel-toolbar" id="cf-detail-hdr">
              <span style="color:var(--txt-sec)">选择左侧云手机厂商查看命中阈值公式与宿主等价伪 C</span>
            </div>
            <div class="panel-scroll" id="cf-detail-host"></div>
          </div>
        </div>
      </section>

      <!-- ================= VIEW 6: BATCH PIPELINE & UNICORN RUNNER ================= -->
      <section id="view-runner" class="view-pane fixed-pane">
        <div class="split-runner">
          <!-- Visual Command Builder -->
          <div class="panel-fill">
            <div class="panel-toolbar">
              <span style="font-weight:700;">任务参数配置（免手写命令行）</span>
            </div>
            <div class="panel-scroll" style="padding:12px;display:flex;flex-direction:column;gap:11px;">
              <div>
                <div style="font-size:11.5px;color:var(--txt-sec);margin-bottom:4px;font-weight:600;">选择执行引擎 / 子命令</div>
                <select class="select" id="job-cmd" onchange="onJobCmdChanged()" style="width:100%;height:33px;">
                  <option value="auto-recover">auto-recover — 整包/目录 4 阶段全自动恢复流水线</option>
                  <option value="objvm-audit">objvm-audit — ObjVM 重建 + 内层异或池 + __ff_ 穿透归档</option>
                  <option value="tp-unpack">tp-unpack — TP 寄生壳 ELF 与 UE4 Pak 静态原子脱壳</option>
                  <option value="il2cpp-metadata">il2cpp-metadata — Unity global-metadata.dat 跨变体静态解密与审计</option>
                  <option value="qjbc-decompile">qjbc-decompile — QuickJS (QJBC) 字节码多核反编译</option>
                  <option value="apk-audit">apk-audit — APK Manifest / 签名证书 / DEX↔JNI 绑定审计</option>
                  <option value="detect-scan">detect-scan — 导出 8 维检测报告 + IDA9 &amp; Ghidra 脚本</option>
                  <option value="binobf-recover">binobf-recover — BINOBF/JPT 间跳求解与跳板修补 SO</option>
                  <option value="deflat-patch">deflat-patch — 72 向量 MBA 折叠与 CFF 反平坦化修补</option>
                  <option value="secsdk-unpack">secsdk-unpack — NetEase mUTiVmP .dat 脱壳与伪 C 反编译</option>
                  <option value="export-named">export-named — 导出完整命名符号、保护画像与指针表</option>
                  <option value="emu">emu — Unicorn ARM64 动态执行 .init_array / JNI_OnLoad</option>
                </select>
              </div>

              <div>
                <div style="font-size:11.5px;color:var(--txt-sec);margin-bottom:4px;font-weight:600;">输入目标（默认同步顶栏当前目标，可单独修改）</div>
                <div style="display:flex;gap:6px;">
                  <input type="text" class="input" id="job-target" style="flex:1;" oninput="updateCmdPreview()"/>
                  <button class="btn btn-sm" onclick="openFileBrowser('job-target')">选择</button>
                </div>
              </div>

              <div>
                <div style="font-size:11.5px;color:var(--txt-sec);margin-bottom:4px;font-weight:600;">输出目录</div>
                <div style="display:flex;gap:6px;">
                  <input type="text" class="input" id="job-out" style="flex:1;" oninput="updateCmdPreview()"/>
                  <button class="btn btn-sm" onclick="openFileBrowser('job-out')">选择</button>
                  <button class="btn btn-sm" onclick="revealInExplorer(document.getElementById('job-out').value)">打开</button>
                </div>
              </div>

              <!-- Dynamic Visual Options Box -->
              <div id="job-vis-opts" style="background:var(--bg-elev);border:1px solid var(--border);border-radius:6px;padding:10px;display:flex;flex-direction:column;gap:8px;"></div>

              <div>
                <div style="font-size:11.5px;color:var(--txt-sec);margin-bottom:4px;font-weight:600;">高级附加参数（可选）</div>
                <input type="text" class="input" id="job-extra" placeholder="例如 --raw-arm64 --base-va 0x78a00000" style="width:100%;" oninput="updateCmdPreview()"/>
              </div>

              <div>
                <div style="font-size:11px;color:var(--txt-dim);margin-bottom:4px;display:flex;justify-content:space-between;">
                  <span>等价 CLI 命令预览</span>
                  <span style="cursor:pointer;color:var(--accent)" onclick="copyRaw(document.getElementById('job-cli-preview').textContent)">复制命令</span>
                </div>
                <div class="code-pill" id="job-cli-preview" style="width:100%;padding:6px 8px;font-size:11.2px;">tersafe-re ...</div>
              </div>

              <div style="display:flex;gap:8px;margin-top:2px;">
                <button class="btn btn-primary" id="btn-job-start" onclick="startJob()" style="flex:1;">启动后台任务</button>
                <button class="btn btn-danger" id="btn-job-kill" onclick="killCurrentJob()" style="display:none;">中止任务</button>
              </div>
            </div>
          </div>

          <!-- Terminal Stream & Artifact Reader -->
          <div class="panel-fill">
            <div class="panel-toolbar">
              <div style="display:flex;align-items:center;gap:8px;">
                <span style="font-weight:700;" id="job-view-title">实时终端输出</span>
                <span class="tag" id="job-state-tag">空闲</span>
              </div>
              <div style="display:flex;gap:6px;align-items:center;" id="job-art-bar"></div>
            </div>
            <div id="job-art-chips" style="display:none;padding:7px 12px;border-bottom:1px solid var(--border);background:var(--bg-side);gap:6px;flex-wrap:wrap;align-items:center;"></div>
            <pre class="code-box" id="job-console">选择左侧任务并点击「启动后台任务」，实时日志与生成的报告 / IDA 脚本将在此处呈现。</pre>
          </div>
        </div>
      </section>
    </div>
  </div>

  <!-- ================= STATUS FOOTER ================= -->
  <footer class="footer-bar">
    <div style="display:flex;align-items:center;gap:8px;min-width:0;">
      <span class="dot" id="status-dot"></span>
      <span id="status-text" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">就绪 · 本地安全回环服务运行中 (127.0.0.1)</span>
    </div>
    <div style="display:flex;align-items:center;gap:14px;flex-shrink:0;">
      <span id="unicorn-status">检测动态引擎...</span>
      <span style="color:var(--txt-dim)">Ctrl+O 浏览磁盘 · Ctrl+K 搜索 · 单击地址复制</span>
    </div>
  </footer>
</div>

<!-- ================= BUILT-IN ZERO-LATENCY FILE BROWSER MODAL ================= -->
<div class="modal-mask" id="fb-modal" onclick="if(event.target===this)closeFileBrowser()">
  <div class="modal-win">
    <div class="modal-hdr">
      <span id="fb-title">浏览本地文件或目录</span>
      <button class="btn btn-sm btn-ghost" onclick="closeFileBrowser()">关闭 (Esc)</button>
    </div>
    <div style="padding:8px 12px;border-bottom:1px solid var(--border);display:flex;gap:6px;align-items:center;">
      <button class="btn btn-sm" onclick="fbNavigate('__ROOT__')" title="返回盘符列表">盘符根</button>
      <button class="btn btn-sm" onclick="if(gFbParent!==null)fbNavigate(gFbParent)" title="返回上级目录">上级</button>
      <input type="text" class="input" id="fb-cur-path" style="flex:1;height:28px;" placeholder="输入目录路径回车跳转..." onkeydown="if(event.key==='Enter')fbNavigate(this.value)"/>
      <input type="text" class="input" id="fb-filter" style="width:165px;height:28px;" placeholder="过滤当前目录文件名..." oninput="renderFbEntries()"/>
    </div>
    <div class="modal-body">
      <div class="fb-places" id="fb-bookmarks"></div>
      <div class="fb-list" id="fb-entries"></div>
    </div>
    <div class="modal-ftr">
      <span style="font-size:11.5px;color:var(--txt-sec)" id="fb-hint">单击文件夹进入；单击目标文件直接选中</span>
      <div style="display:flex;gap:8px;">
        <button class="btn btn-sm" id="btn-fb-use-dir" onclick="fbConfirmCurrentDir()">选定当前文件夹</button>
        <button class="btn btn-sm" onclick="closeFileBrowser()">取消</button>
      </div>
    </div>
  </div>
</div>

<!-- Toast Stack -->
<div class="toast-stack" id="toast-stack"></div>

<script>
const CSRF_TOKEN = "__CSRF_TOKEN__";

// Global Workbench State
let gTargetPath = "";
let gProbe = null;
let gDefaultOutRoot = "";
let gActiveView = "view-overview";

// Cached Module Results (invalidated when gTargetPath changes)
let gElfLoadedFor = "";
let gElfData = null;
let gElfSubTab = "strs";

let gDetectLoadedFor = "";
let gDetectData = null;
let gDetectCat = "ALL";

let gOvLoadedFor = "";
let gOvData = null;
let gOvIdaPy = "";
let gOvOutDir = "";
let gOvSubTab = "scanners";

let gCloudLoadedFor = "";
let gCloudBundles = [];
let gCloudBundleIdx = 0;
let gCloudVendorIdx = 0;
let gCloudViewMode = "table";

// Sidebar & File Browser State
let gPresets = [];
let gSampleTab = "ws";
let gFbMode = "target"; // "target" | "outdir" | "job-target" | "job-out"
let gFbCurrentDir = "";
let gFbParent = "__ROOT__";
let gFbRawEntries = [];

// Async Runner State
let gCurJobId = "";
let gJobPollTimer = null;
let gLastJobLog = "";

// ---------------- UTILITIES ----------------
function esc(s) {
  if (s === null || s === undefined) return "";
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function fmtSize(bytes) {
  if (!bytes || bytes <= 0) return "—";
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MB";
}

function baseName(p) {
  if (!p) return "";
  const norm = p.replace(/\\/g, "/").replace(/\/+$/, "");
  return norm.split("/").pop() || p;
}

function joinWinPath(dir, leaf) {
  if (!dir) return leaf;
  const sep = dir.includes("/") && !dir.includes("\\") ? "/" : "\\";
  return dir.replace(/[\\/]+$/, "") + sep + leaf;
}

function setStatus(msg, busy = false) {
  document.getElementById("status-text").textContent = msg;
  const dot = document.getElementById("status-dot");
  dot.className = busy ? "dot busy" : "dot";
}

function notify(msg, level = "info", ms = 3200) {
  const stack = document.getElementById("toast-stack");
  const el = document.createElement("div");
  el.className = "toast " + level;
  el.innerHTML = `<span>${esc(msg)}</span><button class="btn btn-sm btn-ghost" style="height:22px;padding:0 6px" onclick="this.parentElement.remove()">×</button>`;
  stack.appendChild(el);
  setTimeout(() => { if (el.parentElement) el.remove(); }, ms);
}

function copyRaw(txt, label) {
  if (!txt) return;
  navigator.clipboard.writeText(txt).then(() => {
    const preview = label || (txt.length > 42 ? txt.slice(0, 42) + "..." : txt);
    notify("已复制: " + preview, "ok", 2000);
  }).catch(() => notify("复制失败", "err"));
}

async function apiPost(url, bodyObj) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json; charset=utf-8", "X-Tersafe-Token": CSRF_TOKEN },
    body: JSON.stringify(bodyObj || {})
  });
  const data = await res.json();
  if (!res.ok || data.error) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

// Theme Management
function toggleTheme() {
  const isLight = document.body.classList.toggle("theme-light");
  try { localStorage.setItem("tersafe_theme", isLight ? "light" : "dark"); } catch (_) {}
}
(function restoreTheme() {
  try {
    if (localStorage.getItem("tersafe_theme") === "light") document.body.classList.add("theme-light");
  } catch (_) {}
})();

// Global Keyboard Shortcuts & Click-to-Copy Delegation
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "o") {
    e.preventDefault();
    openFileBrowser("target");
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    const qMap = {
      "view-elf": "elf-q",
      "view-detect": "det-q",
      "view-objvm": "ov-q",
      "view-cloud": "cf-q"
    };
    const id = qMap[gActiveView] || "sample-filter";
    const el = document.getElementById(id);
    if (el) { el.focus(); el.select(); }
  } else if (e.key === "Escape") {
    closeFileBrowser();
  }
});

document.addEventListener("click", e => {
  const cp = e.target.closest("[data-copy]");
  if (cp) {
    copyRaw(cp.getAttribute("data-copy"));
  }
});

// Recent History
function getRecentList() {
  try { return JSON.parse(localStorage.getItem("tersafe_recents") || "[]"); } catch (_) { return []; }
}
function pushRecent(path, kind) {
  try {
    let list = getRecentList().filter(x => x.path !== path);
    list.unshift({ path, label: baseName(path), kind: kind || "so" });
    localStorage.setItem("tersafe_recents", JSON.stringify(list.slice(0, 20)));
  } catch (_) {}
}

// ---------------- SIDEBAR SAMPLES ----------------
function switchSampleTab(tab) {
  gSampleTab = tab;
  document.getElementById("stab-ws").classList.toggle("active", tab === "ws");
  document.getElementById("stab-recent").classList.toggle("active", tab === "recent");
  renderSidebarSamples();
}

function renderSidebarSamples() {
  const q = document.getElementById("sample-filter").value.trim().toLowerCase();
  const host = document.getElementById("sample-tree");

  if (gSampleTab === "recent") {
    const rec = getRecentList().filter(r => !q || r.path.toLowerCase().includes(q));
    if (!rec.length) {
      host.innerHTML = `<div style="padding:18px 10px;text-align:center;color:var(--txt-dim);font-size:12px;">暂无最近打开记录</div>`;
      return;
    }
    host.innerHTML = rec.map(r => sampleRowHtml(r.label, r.path, r.kind, 0)).join("");
    return;
  }

  const filtered = gPresets.filter(p => !q || p.label.toLowerCase().includes(q) || p.group.toLowerCase().includes(q) || p.path.toLowerCase().includes(q));
  if (!filtered.length) {
    host.innerHTML = `<div style="padding:18px 10px;text-align:center;color:var(--txt-dim);font-size:12px;">无匹配样本，点击上方「浏览磁盘」载入任意路径</div>`;
    return;
  }
  const groups = {};
  filtered.forEach(p => {
    if (!groups[p.group]) groups[p.group] = [];
    groups[p.group].push(p);
  });
  let h = "";
  Object.keys(groups).forEach(g => {
    h += `<div class="group-hdr" title="${esc(g)}">${esc(g)}</div>`;
    groups[g].forEach(item => {
      h += sampleRowHtml(item.label, item.path, item.kind, item.size);
    });
  });
  host.innerHTML = h;
}

function sampleRowHtml(label, path, kind, size) {
  const active = path === gTargetPath ? "active" : "";
  const kshort = kind === "apk_dir" ? "DIR" : (kind || "FILE").toUpperCase();
  const sz = size > 0 ? fmtSize(size) : "";
  return `<div class="sample-row ${active}" data-path="${esc(path)}" onclick="loadTarget(this.getAttribute('data-path'))" title="${esc(path)}">
    <span class="sample-row-left">
      <span class="kind-tag kind-${esc(kind)}">${esc(kshort)}</span>
      <span class="sample-name">${esc(label)}</span>
    </span>
    <span class="sample-size">${esc(sz)}</span>
  </div>`;
}

// ---------------- VIEW NAVIGATION ----------------
function switchView(viewId) {
  gActiveView = viewId;
  document.querySelectorAll(".view-pane").forEach(p => p.classList.toggle("active", p.id === viewId));
  document.querySelectorAll(".nav-item").forEach(b => b.classList.toggle("active", b.getAttribute("data-view") === viewId));

  // Auto-load active view data seamlessly if target matches!
  if (!gTargetPath || !gProbe) return;
  if (viewId === "view-elf" && gProbe.target_kind === "elf64" && gElfLoadedFor !== gTargetPath) {
    loadElfInspect(false);
  } else if (viewId === "view-detect" && gProbe.target_kind === "elf64" && gDetectLoadedFor !== gTargetPath) {
    loadDetectScan(false);
  } else if (viewId === "view-cloud" && (gProbe.has_cloud_xml || gProbe.target_kind === "cloud_xml") && gCloudLoadedFor !== gTargetPath) {
    loadCloudRules(false);
  } else if (viewId === "view-runner") {
    syncJobBuilderWithTarget();
  }
}

// ---------------- UNIFIED TARGET LOADER & SMART PROBE ----------------
async function loadTarget(rawPath) {
  const p = (rawPath || "").trim().replace(/^"(.*)"$/, "$1");
  if (!p) {
    notify("请输入或选择目标文件 / 目录路径", "err");
    return;
  }
  document.getElementById("global-target").value = p;
  const t0 = performance.now();
  setStatus("正在识别目标结构与特征: " + baseName(p) + " ...", true);

  try {
    const probe = await apiPost("/api/probe-target", { path: p });
    gTargetPath = probe.full_path;
    gProbe = probe;
    document.getElementById("global-target").value = gTargetPath;
    pushRecent(gTargetPath, probe.target_kind === "elf64" ? "so" : probe.target_kind);
    renderSidebarSamples();

    // Update Omnibar & Sidebar capability badges
    const kindMap = {
      elf64: "ARM64 ELF64",
      elf32: "ARM32 ELF32",
      apk: "APK 归档",
      apk_dir: "游戏解包目录",
      dir: "普通目录",
      cloud_xml: "云规则 XML",
      il2cpp_meta: "IL2CPP Metadata",
      qjbc: "QuickJS 字节码",
      dex: "Dalvik DEX",
      other: "二进制文件"
    };
    document.getElementById("omni-kind-tag").textContent = kindMap[probe.target_kind] || probe.target_kind;
    document.getElementById("badge-overview").textContent = kindMap[probe.target_kind] || "已载入";
    document.getElementById("badge-elf").textContent = probe.target_kind === "elf64" ? (probe.export_count + " 导出") : "—";
    document.getElementById("badge-detect").textContent = probe.target_kind === "elf64" ? "可扫描" : "—";
    document.getElementById("badge-objvm").textContent = probe.has_objvm ? "检出 VM" : "—";
    document.getElementById("badge-cloud").textContent = (probe.has_cloud_xml || probe.target_kind === "cloud_xml") ? "含规则" : "—";

    renderOverviewRadar(probe);
    syncJobBuilderWithTarget();

    const dt = Math.round(performance.now() - t0);
    setStatus(`已载入 ${probe.display_name} (${dt} ms)`);

    // Smart view routing: if user loaded a standalone XML, jump straight to Cloud Rules;
    // if user is currently on ELF / Detect / Cloud tab, auto-refresh that tab!
    if (probe.target_kind === "cloud_xml" && gActiveView !== "view-cloud") {
      switchView("view-cloud");
    } else if (gActiveView === "view-elf" && probe.target_kind === "elf64") {
      loadElfInspect(false);
    } else if (gActiveView === "view-detect" && probe.target_kind === "elf64") {
      loadDetectScan(false);
    } else if (gActiveView === "view-cloud" && (probe.has_cloud_xml || probe.target_kind === "cloud_xml")) {
      loadCloudRules(false);
    } else if ((probe.target_kind === "apk" || probe.target_kind === "apk_dir") && gActiveView !== "view-overview" && gActiveView !== "view-runner") {
      switchView("view-overview");
    }
  } catch (e) {
    setStatus("目标载入失败: " + e.message);
    notify(e.message, "err", 5000);
  }
}

function renderOverviewRadar(p) {
  document.getElementById("ovw-empty").style.display = "none";
  const box = document.getElementById("ovw-content");
  box.style.display = "flex";

  const tags = [];
  if (p.target_kind === "elf64") {
    tags.push(`<span class="tag tag-blue">AArch64 ELF64</span>`);
    if (p.sdk_version) tags.push(`<span class="tag tag-purple">SDK: ${esc(p.sdk_version)}</span>`);
    if (p.has_objvm) tags.push(`<span class="tag tag-ok">内嵌 ObjVM 容器</span>`);
    if (p.has_cloud_xml) tags.push(`<span class="tag tag-ok">内嵌 cloud_feature.xml</span>`);
    if (p.is_tp_packed) tags.push(`<span class="tag tag-warn">检出 TP 寄生保护壳</span>`);
    if (p.string_pool_hint && p.string_pool_hint !== "Standard .rodata") {
      tags.push(`<span class="tag tag-blue">串池: ${esc(p.string_pool_hint)}</span>`);
    }
  } else if (p.target_kind === "apk" || p.target_kind === "apk_dir") {
    tags.push(`<span class="tag tag-ok">${p.target_kind === "apk" ? "APK 安装包" : "APK 解包根目录"}</span>`);
    if (p.package_name) tags.push(`<span class="tag tag-blue">包名: ${esc(p.package_name)}</span>`);
    if (p.version_name) tags.push(`<span class="tag">版本: ${esc(p.version_name)}</span>`);
    if (p.packer_shell) tags.push(`<span class="tag tag-warn">壳特征: ${esc(p.packer_shell)}</span>`);
  }

  document.getElementById("ovw-header-card").innerHTML = `
    <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;">
      <div style="min-width:0;">
        <div style="font-size:16px;font-weight:700;margin-bottom:5px;">${esc(p.display_name)}</div>
        <div class="code-pill copyable" data-copy="${esc(p.full_path)}" title="单击复制完整路径">${esc(p.full_path)}</div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">${tags.join("")}</div>
    </div>
  `;

  // Metrics
  const mHost = document.getElementById("ovw-metrics");
  if (p.target_kind === "elf64") {
    mHost.innerHTML = `
      <div class="metric-card"><div class="metric-k">文件体积</div><div class="metric-v">${fmtSize(p.size_bytes)}</div></div>
      <div class="metric-card"><div class="metric-k">.eh_frame 函数边界</div><div class="metric-v">${p.fde_count}</div></div>
      <div class="metric-card"><div class="metric-k">导出 / 导入符号</div><div class="metric-v">${p.export_count} <span class="metric-sub">/ ${p.import_count}</span></div></div>
      <div class="metric-card"><div class="metric-k">直调 SVC #0 系统调用</div><div class="metric-v">${p.svc_count}</div></div>
      <div class="metric-card"><div class="metric-k">加密字符串池识别</div><div class="metric-v" style="font-size:13.5px">${esc(p.string_pool_hint)}</div></div>
    `;
  } else if (p.target_kind === "apk" || p.target_kind === "apk_dir") {
    const libsCnt = (p.arm64_libs || []).length;
    mHost.innerHTML = `
      <div class="metric-card"><div class="metric-k">应用包名</div><div class="metric-v" style="font-size:13.5px">${esc(p.package_name || "未检出 Manifest")}</div></div>
      <div class="metric-card"><div class="metric-k">classes*.dex 数量</div><div class="metric-v">${p.dex_count || 0}</div></div>
      <div class="metric-card"><div class="metric-k">arm64-v8a 原生库</div><div class="metric-v">${libsCnt} <span class="metric-sub">个 .so</span></div></div>
      <div class="metric-card"><div class="metric-k">签名证书 SHA-256</div><div class="metric-v" style="font-size:12px">${esc(p.cert_sha256 ? p.cert_sha256.slice(0, 20) + "..." : "—")}</div></div>
    `;
  } else {
    mHost.innerHTML = `<div class="metric-card"><div class="metric-k">文件体积</div><div class="metric-v">${fmtSize(p.size_bytes)}</div></div>`;
  }

  // Context-Aware Recommended Action Cards
  const acts = [];
  if (p.target_kind === "elf64") {
    if (p.has_objvm) {
      acts.push({
        rec: true,
        title: "ObjVM 端到端深度穿透",
        tag: "强烈推荐",
        desc: "检测到内嵌 ObjVM 虚拟机！一键重编译全部原生子 .so、破解内层 0x88/+4 异或串池、恢复 __ff_ 宿主 C 原型并导出 IDA 9.x 脚本。",
        fn: "switchView('view-objvm');runObjvmAuditNow();"
      });
    }
    if (p.has_cloud_xml) {
      acts.push({
        rec: true,
        title: "解码 cloud_feature.xml 伪 C 规则",
        tag: "云手机特征",
        desc: "检测到内嵌加密云手机检测规则包！自动剥离 key=\"B\" 诱饵条目，计算最小命中条数并翻译为宿主等价伪 C。",
        fn: "switchView('view-cloud');"
      });
    }
    if (p.is_tp_packed) {
      acts.push({
        rec: true,
        title: "TP 寄生保护壳静态脱壳",
        tag: "检出壳体",
        desc: "检测到 BBMG311 / TP 寄生壳签名，一键解密 AES+XOR .rodata、还原移位导入表与原始 .init_array。",
        fn: "launchQuickJob('tp-unpack')"
      });
    }
    acts.push({
      rec: !p.has_objvm,
      title: "8 大维度安全检测函数扫描",
      tag: "秒级内存扫描",
      desc: "融合加密串池、直调 SVC #0 与敏感 PLT，自动定位 Frida / Root / 云手机 / 多开 / 签名校验函数并生成 IDA9 & Ghidra 脚本。",
      fn: "switchView('view-detect');"
    });
    acts.push({
      rec: false,
      title: "ELF64 节熵、符号与加密串池透视",
      tag: "基础结构",
      desc: "查看节表香农熵、全部导出/导入函数、.init_array 构造器并实时检索自动解密的字符串池。",
      fn: "switchView('view-elf');"
    });
    acts.push({
      rec: false,
      title: "BINOBF 间跳求解与去平坦化修补",
      tag: "二进制修补",
      desc: "运行跨块跨栈槽 Worklist SCCP 间接跳转恢复 (binobf-recover) 或 72 向量 MBA 反平坦化补丁。",
      fn: "launchQuickJob('binobf-recover')"
    });
  } else if (p.target_kind === "apk" || p.target_kind === "apk_dir") {
    acts.push({
      rec: true,
      title: "整包 4 阶段全自动恢复流水线 (auto-recover)",
      tag: "整包一键跑通",
      desc: "多核并发串联 Manifest/证书提取、TP 脱壳、ObjVM 重建与深度审计、QuickJS 反编译、DEX↔JNI 绑定审计及 IDA/Ghidra 脚本生成。",
      fn: "launchQuickJob('auto-recover')"
    });
    acts.push({
      rec: false,
      title: "APK Manifest 与 DEX↔JNI 绑定审计",
      tag: "快速静态审计",
      desc: "解析二进制 AndroidManifest.xml、加固壳识别、证书指纹及全包 classes*.dex native 方法绑定覆盖率。",
      fn: "launchQuickJob('apk-audit')"
    });
    acts.push({
      rec: false,
      title: "QuickJS (QJBC) 字节码多核反编译",
      tag: "字节码还原",
      desc: "自动发现并反编译 assets/ 内全部 QJBC v12 字节码为 100% 栈平衡 JavaScript 伪代码。",
      fn: "launchQuickJob('qjbc-decompile')"
    });
    acts.push({
      rec: false,
      title: "Unity IL2CPP global-metadata.dat 静态还原",
      tag: "Unity 专属",
      desc: "自动识别 TP Stride-64K+AES16K (94437212)、FMN! v31 四层 ChaCha20+双异或池及标准 Metadata，一键还原 0xFAB11BAF 明文表。",
      fn: "launchQuickJob('il2cpp-metadata')"
    });
  } else if (p.target_kind === "il2cpp_meta") {
    acts.push({
      rec: true,
      title: "一键离线解密与审计 global-metadata.dat",
      tag: "IL2CPP 元数据",
      desc: "自动关联包内 libtprt.so / libil2cpp.so 提取种子与异或表，输出可直接导入 Il2CppDumper 的标准 global-metadata_restored.dat 与结构报告。",
      fn: "launchQuickJob('il2cpp-metadata')"
    });
  } else if (p.target_kind === "cloud_xml") {
    acts.push({
      rec: true,
      title: "打开云手机规则伪 C 审计台",
      tag: "XML 规则",
      desc: "解析 <dev> / <feature> / <element type=1..10>，过滤 key=\"B\" 诱饵并生成伪 C 函数。",
      fn: "switchView('view-cloud');"
    });
  } else if (p.target_kind === "qjbc") {
    acts.push({
      rec: true,
      title: "反编译 QuickJS 字节码",
      tag: "QJBC v12",
      desc: "执行 3 轮 SSA-Phi 栈平衡反编译输出可读 JS 源码与审计报告。",
      fn: "launchQuickJob('qjbc-decompile')"
    });
  }

  document.getElementById("ovw-actions").innerHTML = acts.map(a => `
    <div class="action-card ${a.rec ? 'recommended' : ''}">
      <div>
        <h4><span>${esc(a.title)}</span><span class="tag ${a.rec ? 'tag-blue' : ''}">${esc(a.tag)}</span></h4>
        <p>${esc(a.desc)}</p>
      </div>
      <div><button class="btn btn-sm ${a.rec ? 'btn-primary' : ''}" onclick="${a.fn}">立即打开</button></div>
    </div>
  `).join("");

  // Sub-libraries list for APK directory / APK archive
  const subPanel = document.getElementById("ovw-sublibs-panel");
  if (p.arm64_libs && p.arm64_libs.length > 0) {
    subPanel.style.display = "block";
    let sh = `<div style="font-weight:700;margin-bottom:8px;">包内发现的 arm64-v8a 原生库 (${p.arm64_libs.length} 个 — 点击「切入分析」直接作为当前目标深度逆向)</div>
      <div style="max-height:280px;overflow:auto;border:1px solid var(--border);border-radius:6px;">
      <table class="data-tbl"><thead><tr><th>SO 名称</th><th>文件大小</th><th>操作</th></tr></thead><tbody>`;
    p.arm64_libs.forEach(lib => {
      const btn = lib.path
        ? `<button class="btn btn-sm btn-primary" data-p="${esc(lib.path)}" onclick="loadTarget(this.getAttribute('data-p'))">切入分析此 SO</button>`
        : `<span style="color:var(--txt-dim);font-size:11.5px;">位于压缩包内 (可用整包 auto-recover 直接流式处理)</span>`;
      sh += `<tr><td class="nowrap"><span class="code-pill nowrap">${esc(lib.name)}</span></td><td class="nowrap mono">${fmtSize(lib.size)}</td><td>${btn}</td></tr>`;
    });
    sh += `</tbody></table></div>`;
    subPanel.innerHTML = sh;
  } else {
    subPanel.style.display = "none";
  }
}

// ---------------- VIEW 2: ELF64 & STRING POOL INSPECTOR ----------------
async function loadElfInspect(force) {
  if (!gTargetPath) return;
  if (!force && gElfLoadedFor === gTargetPath && gElfData) return;
  setStatus("正在解析 ELF64 节表、符号与加密串池...", true);
  try {
    gElfData = await apiPost("/api/elf-inspect", { path: gTargetPath });
    gElfLoadedFor = gTargetPath;
    document.getElementById("badge-elf").textContent = gElfData.strings.length
      ? (gElfData.strings.length + " 串")
      : (gElfData.exports.length + " 符号");

    // Default to strings tab if decrypted strings exist, otherwise symbols
    if (gElfData.strings.length === 0 && gElfSubTab === "strs") {
      gElfSubTab = "syms";
      document.querySelectorAll("#view-elf .seg-btn").forEach(b => b.classList.toggle("active", b.getAttribute("data-esub") === "syms"));
    }

    document.getElementById("elf-metrics").innerHTML = `
      <div class="metric-card"><div class="metric-k">文件大小</div><div class="metric-v">${fmtSize(gElfData.file_size)}</div></div>
      <div class="metric-card"><div class="metric-k">.eh_frame 函数数</div><div class="metric-v">${gElfData.fde_count}</div></div>
      <div class="metric-card"><div class="metric-k">导出 / 导入符号</div><div class="metric-v">${gElfData.exports.length} <span class="metric-sub">/ ${gElfData.imports.length}</span></div></div>
      <div class="metric-card"><div class="metric-k">自动解密字符串 (${esc(gElfData.string_pool_kind)})</div><div class="metric-v">${gElfData.strings.length}</div></div>
      <div class="metric-card"><div class="metric-k">直调 SVC #0 / 构造器</div><div class="metric-v">${gElfData.svcs.length} <span class="metric-sub">/ ${gElfData.init_array.length}</span></div></div>
    `;
    renderElfActiveTab();
    setStatus("ELF64 透视就绪: " + gElfData.file_name);
  } catch (e) {
    setStatus("ELF64 解析失败");
    notify(e.message, "err");
  }
}

function switchElfTab(sub, btn) {
  gElfSubTab = sub;
  document.querySelectorAll("#view-elf .seg-btn").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  renderElfActiveTab();
}

function renderElfActiveTab() {
  const host = document.getElementById("elf-table-host");
  if (!gElfData) return;
  const q = document.getElementById("elf-q").value.trim().toLowerCase();

  if (gElfSubTab === "strs") {
    const rows = gElfData.strings.filter(s => !q || s.text.toLowerCase().includes(q) || s.site.toLowerCase().includes(q));
    if (!rows.length) {
      host.innerHTML = `<div class="empty-box">未检出匹配加密字符串（当前串池类型: ${esc(gElfData.string_pool_kind)}）</div>`;
      return;
    }
    const shown = rows.slice(0, 2000);
    let h = `<table class="data-tbl"><thead><tr><th style="width:210px">调用点 / 串池偏移</th><th>解密明文 (共 ${rows.length} 条，显示 ${shown.length} 条 — 单击任意条目复制)</th></tr></thead><tbody>`;
    shown.forEach(s => {
      h += `<tr>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(s.site)}">${esc(s.site)}</span></td>
        <td><span class="code-pill copyable" data-copy="${esc(s.text)}">${esc(s.text)}</span></td>
      </tr>`;
    });
    h += `</tbody></table>`;
    host.innerHTML = h;
  } else if (gElfSubTab === "syms") {
    const ex = gElfData.exports.filter(s => !q || s.name.toLowerCase().includes(q) || s.va.toLowerCase().includes(q));
    const im = gElfData.imports.filter(s => !q || s.toLowerCase().includes(q));
    let h = `<table class="data-tbl"><thead><tr><th style="width:90px">类别</th><th style="width:130px">虚拟地址 VA</th><th style="width:90px">大小 (B)</th><th>符号名称 (${ex.length} 导出 + ${im.length} 导入)</th></tr></thead><tbody>`;
    ex.slice(0, 1200).forEach(s => {
      h += `<tr>
        <td class="nowrap"><span class="tag tag-ok">EXPORT</span></td>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(s.va)}">${esc(s.va)}</span></td>
        <td class="nowrap mono">${s.size}</td>
        <td><span class="code-pill copyable" data-copy="${esc(s.name)}">${esc(s.name)}</span></td>
      </tr>`;
    });
    im.slice(0, 600).forEach(s => {
      h += `<tr>
        <td class="nowrap"><span class="tag">IMPORT</span></td>
        <td class="nowrap mono">—</td>
        <td class="nowrap mono">—</td>
        <td><span class="code-pill copyable" data-copy="${esc(s)}">${esc(s)}</span></td>
      </tr>`;
    });
    h += `</tbody></table>`;
    host.innerHTML = h;
  } else if (gElfSubTab === "secs") {
    const secs = gElfData.sections.filter(s => !q || s.name.toLowerCase().includes(q));
    let h = `<table class="data-tbl"><thead><tr><th>节名称</th><th>虚拟地址 VA</th><th>文件偏移</th><th>大小</th><th>Shannon 熵 (0..8，>7.2 提示加密/压缩载荷)</th></tr></thead><tbody>`;
    secs.forEach(s => {
      const pct = Math.min(100, Math.round((s.entropy / 8.0) * 100));
      const color = s.entropy > 7.2 ? "var(--err)" : (s.entropy > 6.2 ? "var(--warn)" : "var(--ok)");
      h += `<tr>
        <td class="nowrap"><span class="code-pill nowrap">${esc(s.name)}</span></td>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(s.va)}">${esc(s.va)}</span></td>
        <td class="nowrap mono">${esc(s.offset)}</td>
        <td class="nowrap mono">${fmtSize(s.size)} (${s.size} B)</td>
        <td class="nowrap"><span class="entropy-track"><span class="entropy-fill" style="width:${pct}%;background:${color}"></span></span><span class="mono">${s.entropy.toFixed(3)}</span></td>
      </tr>`;
    });
    h += `</tbody></table>`;
    host.innerHTML = h;
  } else {
    let h = `<div style="display:grid;grid-template-columns:1fr 1.4fr;gap:12px;padding:12px;">
      <div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;">
        <div style="padding:8px 10px;background:var(--bg-elev);font-weight:700;border-bottom:1px solid var(--border);">.init_array 构造器 (${gElfData.init_array.length})</div>
        <table class="data-tbl"><thead><tr><th>槽位 VA</th><th>构造器函数 VA</th></tr></thead><tbody>`;
    gElfData.init_array.forEach(x => {
      h += `<tr><td><span class="code-pill nowrap copyable" data-copy="${esc(x.slot)}">${esc(x.slot)}</span></td><td><span class="code-pill nowrap copyable" data-copy="${esc(x.target)}">${esc(x.target)}</span></td></tr>`;
    });
    h += `</tbody></table></div>
      <div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;">
        <div style="padding:8px 10px;background:var(--bg-elev);font-weight:700;border-bottom:1px solid var(--border);">直调 SVC #0 系统调用 (${gElfData.svcs.length})</div>
        <table class="data-tbl"><thead><tr><th>指令 VA</th><th>所属函数</th><th>NR</th><th>系统调用名</th></tr></thead><tbody>`;
    gElfData.svcs.filter(s => !q || s.name.toLowerCase().includes(q) || s.va.toLowerCase().includes(q)).forEach(x => {
      h += `<tr>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(x.va)}">${esc(x.va)}</span></td>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(x.func_va || '')}">${esc(x.func_va || "—")}</span></td>
        <td class="nowrap mono">${x.nr < 0 ? "dyn" : x.nr}</td>
        <td class="nowrap"><span class="tag tag-warn">${esc(x.name)}</span></td>
      </tr>`;
    });
    h += `</tbody></table></div></div>`;
    host.innerHTML = h;
  }
}

function exportElfCurrentJson() {
  if (!gElfData) return;
  const blob = new Blob([JSON.stringify(gElfData, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = gElfData.file_name + "_elf_inspect.json";
  a.click();
}

// ---------------- VIEW 3: 8-CATEGORY SECURITY DETECTION SCANNER ----------------
async function loadDetectScan(force) {
  if (!gTargetPath) return;
  if (!force && gDetectLoadedFor === gTargetPath && gDetectData) return;
  setStatus("正在执行 8 大维度反作弊与环境检测函数静态扫描...", true);
  try {
    gDetectData = await apiPost("/api/detect-scan", { path: gTargetPath });
    gDetectLoadedFor = gTargetPath;
    gDetectCat = "ALL";
    const rep = gDetectData.report;
    document.getElementById("badge-detect").textContent = rep.functions.length + " 命中";

    document.getElementById("det-metrics").innerHTML = `
      <div class="metric-card"><div class="metric-k">检出安全检测函数</div><div class="metric-v" style="color:var(--accent)">${rep.functions.length}</div></div>
      <div class="metric-card"><div class="metric-k">覆盖检测维度</div><div class="metric-v">${gDetectData.categories.length} <span class="metric-sub">/ 8 类</span></div></div>
      <div class="metric-card"><div class="metric-k">关联加密串引用</div><div class="metric-v">${rep.mapped_str_refs}</div></div>
      <div class="metric-card"><div class="metric-k">直调 SVC #0 总数</div><div class="metric-v">${rep.total_svcs}</div></div>
      <div class="metric-card"><div class="metric-k">解密串来源引擎</div><div class="metric-v" style="font-size:12px">${esc(rep.string_source)}</div></div>
    `;
    renderDetectChips();
    renderDetectTable();
    setStatus(`检测函数扫描完成: 命中 ${rep.functions.length} 个高价值检测函数`);
  } catch (e) {
    setStatus("检测函数扫描失败");
    notify(e.message, "err");
  }
}

function renderDetectChips() {
  if (!gDetectData) return;
  const tot = gDetectData.report.functions.length;
  let h = `<button class="chip ${gDetectCat === 'ALL' ? 'active' : ''}" onclick="gDetectCat='ALL';renderDetectChips();renderDetectTable();">全部 (${tot})</button>`;
  gDetectData.categories.forEach(c => {
    const act = gDetectCat === c.category ? "active" : "";
    const shortCat = c.category.split("/")[0].trim();
    h += `<button class="chip ${act}" data-cat="${esc(c.category)}" onclick="gDetectCat=this.getAttribute('data-cat');renderDetectChips();renderDetectTable();" title="${esc(c.category)}">${esc(shortCat)} (${c.count})</button>`;
  });
  document.getElementById("det-cat-chips").innerHTML = h;
}

function renderDetectTable() {
  const host = document.getElementById("det-table-host");
  if (!gDetectData) return;
  const q = document.getElementById("det-q").value.trim().toLowerCase();
  const rows = gDetectData.report.functions.filter(f => {
    if (gDetectCat !== "ALL" && !f.categories.includes(gDetectCat)) return false;
    if (!q) return true;
    return f.va.toLowerCase().includes(q)
      || f.name.toLowerCase().includes(q)
      || f.matches.some(m => m.toLowerCase().includes(q))
      || f.svcs.some(s => s.name.toLowerCase().includes(q))
      || f.plts.some(p => p.toLowerCase().includes(q));
  });

  if (!rows.length) {
    host.innerHTML = `<div class="empty-box">当前过滤条件下无匹配检测函数</div>`;
    return;
  }

  let h = `<table class="data-tbl"><thead><tr>
    <th style="width:115px">函数 VA</th>
    <th style="width:70px">大小</th>
    <th style="width:230px">自动建议命名 / 导出名</th>
    <th style="width:200px">检测维度分类</th>
    <th>命中特征证据（解密字符串 / 直调 SVC / 敏感 PLT）</th>
  </tr></thead><tbody>`;

  rows.forEach(f => {
    const cats = f.categories.map(c => `<span class="tag tag-blue" style="margin:1px 3px 1px 0">${esc(c.split("/")[0].trim())}</span>`).join("");
    const svcs = f.svcs.map(s => `<span class="tag tag-err" style="margin:1px 3px 1px 0">SVC:${esc(s.name)}(${s.nr ?? 'dyn'})</span>`).join("");
    const plts = f.plts.map(p => `<span class="tag tag-warn" style="margin:1px 3px 1px 0">PLT:${esc(p)}</span>`).join("");
    const strs = f.matches.map(m => `<span class="code-pill copyable" style="margin:1px 4px 1px 0" data-copy="${esc(m)}">${esc(m)}</span>`).join("");
    h += `<tr>
      <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(f.va)}">${esc(f.va)}</span></td>
      <td class="nowrap mono">${f.size} B</td>
      <td><span class="code-pill copyable" data-copy="${esc(f.name)}">${esc(f.name)}</span></td>
      <td>${cats}</td>
      <td>${svcs}${plts}${strs}</td>
    </tr>`;
  });
  h += `</tbody></table>`;
  host.innerHTML = h;
}

function copyDetectScript(kind) {
  if (!gDetectData) { notify("请先对目标 SO 运行检测函数扫描", "warn"); return; }
  const txt = kind === "ida" ? gDetectData.ida9_script : gDetectData.ghidra_script;
  copyRaw(txt, kind === "ida" ? "IDA Pro 9.x 检测函数命名脚本" : "Ghidra 检测函数命名脚本");
}

// ---------------- VIEW 4: OBJVM END-TO-END DEEP AUDIT ----------------
async function runObjvmAuditNow() {
  if (!gTargetPath) { notify("请先在顶栏选择包含 ObjVM 的宿主 SO（如 libtersafe.so）", "warn"); return; }
  const stem = baseName(gTargetPath).replace(/\.so$/i, "");
  const parentTag = baseName(gTargetPath.replace(/\\/g, "/").split("/lib/")[0] || "sample").slice(0, 24);
  const outDir = joinWinPath(gDefaultOutRoot || "tersafe_out", `${parentTag}_${stem}_objvm_audit`);

  const btn = document.getElementById("btn-ov-run");
  btn.disabled = true;
  setStatus("正在纯静态重编译 ObjVM 子模块、破解内层 0x88/+4 异或串池并推导 __ff_ 原型...", true);

  try {
    const r = await apiPost("/api/objvm-audit", { so_path: gTargetPath, out_dir: outDir });
    gOvData = r.audit;
    gOvIdaPy = r.ida9_script || "";
    gOvOutDir = r.out_dir || outDir;
    gOvLoadedFor = gTargetPath;

    document.getElementById("ov-out-tag").textContent = "已输出至: " + baseName(gOvOutDir);
    document.getElementById("ov-out-tag").className = "tag tag-ok";
    document.getElementById("btn-ov-open").disabled = false;
    document.getElementById("badge-objvm").textContent = gOvData.modules.length + " 模块";

    // Also populate Cloud Rules tab automatically if present!
    if (gOvData.cloud_bundles && gOvData.cloud_bundles.length > 0) {
      gCloudBundles = gOvData.cloud_bundles;
      gCloudLoadedFor = gTargetPath;
      document.getElementById("badge-cloud").textContent = gCloudBundles.reduce((acc, b) => acc + b.total_vendors, 0) + " 厂商";
      initCloudBundlesUI();
    }

    renderOvMetricsAndSelectors();
    renderOvActiveTab();
    setStatus("ObjVM 深度穿透完成！产物已保存至 " + gOvOutDir);
    notify("ObjVM 深度穿透成功，已重建 " + gOvData.modules.length + " 个原生 ARM64 模块", "ok");
  } catch (e) {
    setStatus("ObjVM 穿透未执行: " + e.message);
    notify(e.message, "err", 4800);
  } finally {
    btn.disabled = false;
  }
}

function renderOvMetricsAndSelectors() {
  const d = gOvData;
  let totInner = 0, totCalls = 0, totScan = 0, totStrat = 0, totSys = 0;
  d.modules.forEach(m => {
    totInner += m.inner_strings.length;
    totCalls += m.inner_callsites.length;
    totScan += m.scanners.length;
    totStrat += m.strategy_switches.length;
    totSys += m.raw_syscalls.length;
  });
  const mRow = document.getElementById("ov-metrics");
  mRow.style.display = "grid";
  mRow.innerHTML = `
    <div class="metric-card"><div class="metric-k">重建原生 ARM64 模块</div><div class="metric-v">${d.modules.length}</div></div>
    <div class="metric-card"><div class="metric-k">宿主 __ff_&lt;id&gt; 语义桥</div><div class="metric-v">${d.ff_bridges.length}</div></div>
    <div class="metric-card"><div class="metric-k">内层 0x88/+4 异或串</div><div class="metric-v">${totInner} <span class="metric-sub">(${totCalls} 调用)</span></div></div>
    <div class="metric-card"><div class="metric-k">内置 Scanner / 看门狗</div><div class="metric-v">${totScan}</div></div>
    <div class="metric-card"><div class="metric-k">云控策略ID / 裸 Syscall</div><div class="metric-v">${totStrat} <span class="metric-sub">/ ${totSys}</span></div></div>
    <div class="metric-card"><div class="metric-k">云规则包 / 宿主探针</div><div class="metric-v">${d.cloud_bundles.length} <span class="metric-sub">/ ${d.host_probes.length}</span></div></div>
  `;

  const sel = document.getElementById("ov-mod-sel");
  sel.innerHTML = d.modules.map((m, i) => `<option value="${i}">${esc(m.rebuilt_so_name)} (${m.inner_strings.length} 串)</option>`).join("");
}

function switchOvTab(tab, btn) {
  gOvSubTab = tab;
  document.querySelectorAll("#view-objvm .seg-btn").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  document.getElementById("ov-mod-sel").style.display = tab === "inner" ? "inline-block" : "none";
  document.getElementById("ov-q").style.display = tab === "ida" ? "none" : "inline-block";
  renderOvActiveTab();
}

function renderOvActiveTab() {
  const host = document.getElementById("ov-body-host");
  if (!gOvData) return;
  const q = document.getElementById("ov-q").value.trim().toLowerCase();

  if (gOvSubTab === "scanners") {
    let h = `<div style="padding:12px;display:flex;flex-direction:column;gap:14px;">`;

    if (gOvData.host_probes.length > 0) {
      h += `<div>
        <div style="font-weight:700;margin-bottom:6px;color:var(--accent)">宿主互补高危探针定位 (${esc(gOvData.host_file_name)})</div>
        <div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;">
        <table class="data-tbl"><thead><tr><th>探针标识</th><th>宿主函数 VA</th><th>命中特征串</th><th>底层对抗机制</th></tr></thead><tbody>`;
      gOvData.host_probes.filter(p => !q || p.probe_tag.toLowerCase().includes(q) || p.mechanics.toLowerCase().includes(q)).forEach(p => {
        h += `<tr>
          <td class="nowrap"><b>${esc(p.probe_tag)}</b></td>
          <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(p.func_va)}">${esc(p.func_va)}</span></td>
          <td><span class="code-pill">${esc(p.matched_strings.join(", "))}</span></td>
          <td>${esc(p.mechanics)}</td>
        </tr>`;
      });
      h += `</tbody></table></div></div>`;
    }

    gOvData.modules.forEach(m => {
      const rebuiltFullPath = joinWinPath(gOvOutDir, m.rebuilt_so_name);
      h += `<div style="border:1px solid var(--border);border-radius:7px;overflow:hidden;">
        <div style="padding:8px 12px;background:var(--bg-elev);border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
          <div>
            <b>${esc(m.module_name)}</b> &rarr; <span class="code-pill nowrap">${esc(m.rebuilt_so_name)}</span>
            <span style="color:var(--txt-sec);font-size:12px;margin-left:8px;">重建函数: <b>${m.total_funcs}</b> | 内层异或串: <b>${m.inner_strings.length}</b></span>
          </div>
          <button class="btn btn-sm btn-primary" data-p="${esc(rebuiltFullPath)}" onclick="loadTarget(this.getAttribute('data-p'));switchView('view-detect');">载入此重建 SO 扫描检测函数</button>
        </div>`;

      if (m.scanners.length > 0) {
        h += `<table class="data-tbl"><thead><tr><th>检出内置 Scanner / 看门狗</th><th>分类</th><th>关联重建函数 VA</th><th>核心特征</th><th>机制说明</th></tr></thead><tbody>`;
        m.scanners.filter(s => !q || s.name.toLowerCase().includes(q) || s.summary.toLowerCase().includes(q) || s.indicators.some(x => x.toLowerCase().includes(q))).forEach(s => {
          const fns = s.functions.slice(0, 5).map(f => `<span class="code-pill nowrap copyable" style="margin:1px 3px 1px 0" data-copy="${esc(f.va)}">${esc(f.va)}</span>`).join("");
          const inds = s.indicators.slice(0, 4).map(x => `<span class="code-pill copyable" style="margin:1px 3px 1px 0" data-copy="${esc(x)}">${esc(x)}</span>`).join("");
          h += `<tr>
            <td class="nowrap"><b>${esc(s.name)}</b></td>
            <td class="nowrap"><span class="tag tag-blue">${esc(s.category)}</span></td>
            <td>${fns}</td>
            <td>${inds}</td>
            <td>${esc(s.summary)}</td>
          </tr>`;
        });
        h += `</tbody></table>`;
      }

      if (m.strategy_switches.length > 0 || m.raw_syscalls.length > 0) {
        h += `<table class="data-tbl"><thead><tr><th style="width:170px">跨层原语</th><th style="width:100px">调用点 VA</th><th style="width:170px">所在函数</th><th style="width:200px">策略 ID / Syscall</th><th>跨 VM 联动与处决语义</th></tr></thead><tbody>`;
        m.strategy_switches.filter(sa => !q || String(sa.key_id).includes(q) || sa.note.toLowerCase().includes(q)).forEach(sa => {
          h += `<tr>
            <td class="nowrap"><span class="tag tag-warn">${esc(sa.op)} __ff_${sa.op === "WRITE" ? "163" : "164"}</span></td>
            <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(sa.call_va)}">${esc(sa.call_va)}</span></td>
            <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(sa.func_name)}">${esc(sa.func_name)}</span></td>
            <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${sa.key_id}">ID=${sa.key_id}</span> <span class="mono">(${sa.val_or_default ?? "dyn"})</span></td>
            <td>${esc(sa.note)}</td>
          </tr>`;
        });
        m.raw_syscalls.filter(sc => !q || sc.sys_name.toLowerCase().includes(q) || sc.note.toLowerCase().includes(q)).forEach(sc => {
          h += `<tr>
            <td class="nowrap"><span class="tag tag-err">SYSCALL __ff_63</span></td>
            <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(sc.call_va)}">${esc(sc.call_va)}</span></td>
            <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(sc.func_name)}">${esc(sc.func_name)}</span></td>
            <td class="nowrap"><span class="code-pill nowrap">nr=${sc.sysno ?? "dyn"} (${esc(sc.sys_name)})</span> ${sc.symbol_hint ? `<span class="tag tag-purple">${esc(sc.symbol_hint)}</span>` : ""}</td>
            <td><b>${esc(sc.note)}</b></td>
          </tr>`;
        });
        h += `</tbody></table>`;
      }

      if (m.game_id_mappings.length > 0) {
        h += `<div style="padding:8px 12px;background:var(--bg-side);font-size:12px;border-top:1px solid var(--border);">
          <span style="color:var(--txt-sec);font-weight:600;">自举 GameID 硬编码映射: </span>
          ${m.game_id_mappings.map(g => `<span class="code-pill nowrap copyable" style="margin:2px 4px" data-copy="${esc(g.package_name)}=${g.game_id}">${esc(g.package_name)} &rarr; ${g.game_id}</span>`).join("")}
        </div>`;
      }
      h += `</div>`;
    });
    h += `</div>`;
    host.innerHTML = h;
  } else if (gOvSubTab === "inner") {
    const idx = parseInt(document.getElementById("ov-mod-sel").value || "0", 10) || 0;
    const m = gOvData.modules[idx];
    if (!m || !m.inner_strings.length) {
      host.innerHTML = `<div class="empty-box">该子模块不包含内层 0x88/+4 滚动异或加密串池</div>`;
      return;
    }
    const callMap = {};
    m.inner_callsites.forEach(c => {
      if (!callMap[c.offset]) callMap[c.offset] = [];
      if (!callMap[c.offset].includes(c.func_va)) callMap[c.offset].push(c.func_va);
    });
    const rows = m.inner_strings.filter(s => !q || s.text.toLowerCase().includes(q) || String(s.offset).includes(q));
    let h = `<table class="data-tbl"><thead><tr><th style="width:105px">池偏移 (W0)</th><th style="width:105px">串池 EA</th><th style="width:65px">长度</th><th>内层解密明文 (单击复制)</th><th style="width:260px">引用函数 VA</th></tr></thead><tbody>`;
    rows.forEach(s => {
      const refs = (callMap[s.offset] || []).slice(0, 6).map(v => `<span class="code-pill nowrap copyable" style="margin:1px 3px 1px 0" data-copy="${esc(v)}">${esc(v)}</span>`).join("");
      h += `<tr>
        <td class="nowrap mono">${s.offset}</td>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(s.ea)}">${esc(s.ea)}</span></td>
        <td class="nowrap mono">${s.len}</td>
        <td><span class="code-pill copyable" data-copy="${esc(s.text)}">${esc(s.text)}</span></td>
        <td>${refs || "<span style='color:var(--txt-dim)'>—</span>"}</td>
      </tr>`;
    });
    h += `</tbody></table>`;
    host.innerHTML = h;
  } else if (gOvSubTab === "ff") {
    const rows = gOvData.ff_bridges.filter(f =>
      !q || ("__ff_" + f.ff_id).includes(q) || f.alias.toLowerCase().includes(q) || f.c_signature.toLowerCase().includes(q) || f.host_va.toLowerCase().includes(q) || f.source.toLowerCase().includes(q)
    );
    let h = `<table class="data-tbl"><thead><tr><th style="width:95px">桥编号</th><th style="width:115px">宿主 VA</th><th style="width:240px">语义别名</th><th>Guest 视角 C 函数签名 (可直接用于 Hex-Rays SetType)</th><th style="width:130px">推导依据</th></tr></thead><tbody>`;
    rows.forEach(f => {
      const cls = f.source.includes("verified") ? "tag-ok" : (f.source.includes("ctx_slot") ? "tag-purple" : "");
      h += `<tr>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="__ff_${f.ff_id}">__ff_${f.ff_id}</span></td>
        <td class="nowrap"><span class="code-pill nowrap copyable" data-copy="${esc(f.host_va)}">${esc(f.host_va)}</span></td>
        <td><span class="code-pill copyable" data-copy="${esc(f.alias)}">${esc(f.alias)}</span></td>
        <td><span class="code-pill copyable" data-copy="${esc(f.c_signature)}">${esc(f.c_signature)}</span></td>
        <td class="nowrap"><span class="tag ${cls}">${esc(f.source)}</span></td>
      </tr>`;
    });
    h += `</tbody></table>`;
    host.innerHTML = h;
  } else {
    host.innerHTML = `
      <div style="padding:10px 14px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;background:var(--bg-side);">
        <span style="color:var(--txt-sec);font-size:12px;">在 IDA Pro 9.x 中打开任意 <code>*_rebuilt.so</code> 后运行此脚本，一键完成全部 <code>__ff_</code> 函数重命名、C 类型设置及内层异或串池注释</span>
        <button class="btn btn-sm btn-primary" onclick="copyRaw(gOvIdaPy, 'IDA Pro 9.x 深度穿透标注脚本')">一键复制全部脚本</button>
      </div>
      <pre class="code-box">${esc(gOvIdaPy)}</pre>
    `;
  }
}

// ---------------- VIEW 5: CLOUD_FEATURE.XML PSEUDO-C AUDITOR ----------------
async function loadCloudRules(force) {
  if (!gTargetPath) return;
  if (!force && gCloudLoadedFor === gTargetPath && gCloudBundles.length) return;
  setStatus("正在提取并解析 cloud_feature.xml 云手机检测规则...", true);
  try {
    const r = await apiPost("/api/cloud-rules", { path: gTargetPath });
    gCloudBundles = r.bundles || [];
    gCloudLoadedFor = gTargetPath;
    const totVendors = gCloudBundles.reduce((a, b) => a + b.total_vendors, 0);
    document.getElementById("badge-cloud").textContent = totVendors + " 厂商";
    initCloudBundlesUI();
    setStatus(`已解码 ${gCloudBundles.length} 份云手机规则包 (共 ${totVendors} 组云手机目标)`);
  } catch (e) {
    setStatus("云手机规则提取失败");
    notify(e.message, "err");
  }
}

function initCloudBundlesUI() {
  const sel = document.getElementById("cf-bundle-sel");
  sel.innerHTML = gCloudBundles.map((b, i) =>
    `<option value="${i}">${esc(b.bundle_label)} — ${b.total_vendors} 厂商 / 有效 ${b.active_elements} / B诱饵 ${b.decoy_key_b_elements}</option>`
  ).join("");
  selectCloudBundle(0);
}

function selectCloudBundle(idx) {
  gCloudBundleIdx = parseInt(idx, 10) || 0;
  gCloudVendorIdx = 0;
  renderCloudVendors();
  renderCloudDetail();
}

function setCloudViewMode(mode) {
  gCloudViewMode = mode;
  document.getElementById("cf-mode-tbl").classList.toggle("active", mode === "table");
  document.getElementById("cf-mode-code").classList.toggle("active", mode === "code");
  renderCloudDetail();
}

function renderCloudVendors() {
  const b = gCloudBundles[gCloudBundleIdx];
  const host = document.getElementById("cf-vendor-host");
  if (!b) return;
  const q = document.getElementById("cf-vendor-q").value.trim().toLowerCase();
  let h = "";
  b.vendors.forEach((v, i) => {
    if (q && !v.name.toLowerCase().includes(q)) return;
    let act = 0, dec = 0, mins = [];
    v.features.forEach(f => { act += f.active_elements; dec += f.decoy_key_b_elements; mins.push(f.min_hits_required); });
    h += `<div class="vendor-row ${i === gCloudVendorIdx ? 'active' : ''}" onclick="gCloudVendorIdx=${i};renderCloudVendors();renderCloudDetail();">
      <div style="min-width:0;">
        <div style="font-weight:700;overflow:hidden;text-overflow:ellipsis;">${esc(v.name)}</div>
        <div style="font-size:11px;color:var(--txt-dim)">有效 ${act} 条${dec ? ` · 剥离 B 诱饵 ${dec}` : ""}</div>
      </div>
      <span class="tag tag-ok">&ge; ${mins.join("+")}</span>
    </div>`;
  });
  host.innerHTML = h || `<div class="empty-box" style="padding:20px">无匹配厂商</div>`;
}

function buildVendorPseudoCFunction(vendor) {
  const slug = vendor.name.replace(/[^a-zA-Z0-9_]/g, "_");
  let lines = [];
  lines.push(`// Target Cloud-Phone Vendor: ${vendor.name} (dev_type=${vendor.dev_type})`);
  lines.push(`bool detect_cloud_phone_${slug}(void) {`);
  lines.push(`    char buf[256];`);
  lines.push(`    struct stat st;`);
  vendor.features.forEach((f, fi) => {
    lines.push(``);
    lines.push(`    // Feature #${fi + 1}: mode="${f.match_mode}", active=${f.active_elements}, stripped_key_B_decoys=${f.decoy_key_b_elements}, min_hits_required=${f.min_hits_required}`);
    lines.push(`    int hits_${fi} = 0;`);
    f.elements.forEach(el => {
      if (el.is_decoy_b) {
        lines.push(`    // [DECOY key="B" SKIPPED] type=${el.type} val=${JSON.stringify(el.value)}`);
      } else {
        lines.push(`    if (${el.pseudo_c}) hits_${fi}++;`);
      }
    });
    if (f.match_mode === "match_part") {
      lines.push(`    // Strict host threshold: (100 * hits_${fi}) / ${f.active_elements} > ${f.percent ?? 0}  <=>  hits_${fi} >= ${f.min_hits_required}`);
    }
    lines.push(`    if (hits_${fi} < ${f.min_hits_required}) return false;`);
  });
  lines.push(`    return true; // Reports 9009_new_error_alert("${vendor.name}")`);
  lines.push(`}`);
  return lines.join("\n");
}

function renderCloudDetail() {
  const b = gCloudBundles[gCloudBundleIdx];
  const hdr = document.getElementById("cf-detail-hdr");
  const host = document.getElementById("cf-detail-host");
  if (!b || !b.vendors[gCloudVendorIdx]) return;
  const v = b.vendors[gCloudVendorIdx];

  const cCode = buildVendorPseudoCFunction(v);
  hdr.innerHTML = `
    <div>
      <b>厂商 <span class="code-pill nowrap">${esc(v.name)}</span></b>
      <span style="color:var(--txt-sec);font-size:12px;margin-left:8px;">引擎: ${esc(b.engine_generation)} · ${v.features.length} 个 &lt;feature&gt; 子组 (逻辑 AND)</span>
    </div>
    <button class="btn btn-sm" onclick="copyRaw(buildVendorPseudoCFunction(gCloudBundles[gCloudBundleIdx].vendors[gCloudVendorIdx]), '${esc(v.name)} 完整伪 C 函数')">复制伪 C 函数</button>
  `;

  if (gCloudViewMode === "code") {
    host.innerHTML = `<pre class="code-box">${esc(cCode)}</pre>`;
    return;
  }

  const tf = document.getElementById("cf-type-sel").value;
  const hideB = document.getElementById("cf-hide-b").checked;
  const q = document.getElementById("cf-q").value.trim().toLowerCase();

  let h = `<div style="padding:10px 12px;display:flex;flex-direction:column;gap:12px;">`;
  v.features.forEach((f, fi) => {
    const formula = f.percent !== null
      ? `比例公式: floor(100 * hit / ${f.active_elements}) > ${f.percent}%`
      : `模式: ${f.match_mode}`;
    h += `<div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;">
      <div style="padding:8px 11px;background:var(--bg-elev);border-bottom:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
        <span><b>Feature #${fi + 1}</b> · <span class="tag tag-blue">${esc(formula)}</span></span>
        <span>有效特征: <b>${f.active_elements}</b> · 已剥离 key="B" 诱饵: <b>${f.decoy_key_b_elements}</b> · 触发最少需命中: <span class="tag tag-ok">&ge; ${f.min_hits_required} 条</span></span>
      </div>
      <table class="data-tbl"><thead><tr><th style="width:58px">type</th><th style="width:155px">原语类别</th><th style="width:155px">宿主处理函数</th><th>等价宿主 Hex-Rays 伪 C 表达式 (单击复制)</th></tr></thead><tbody>`;
    f.elements.filter(el => {
      if (hideB && el.is_decoy_b) return false;
      if (tf !== "all" && String(el.type) !== tf) return false;
      if (q && !(el.key.toLowerCase().includes(q) || el.value.toLowerCase().includes(q) || el.pseudo_c.toLowerCase().includes(q))) return false;
      return true;
    }).forEach(el => {
      h += `<tr class="${el.is_decoy_b ? 'decoy-tr' : ''}">
        <td class="nowrap mono">${el.type}</td>
        <td class="nowrap"><span class="tag ${el.is_decoy_b ? 'tag-err' : ''}">${esc(el.type_name)}</span></td>
        <td class="nowrap mono">${esc(el.host_handler)}</td>
        <td><span class="code-pill copyable" data-copy="${esc(el.pseudo_c)}">${esc(el.pseudo_c)}</span></td>
      </tr>`;
    });
    h += `</tbody></table></div>`;
  });
  h += `</div>`;
  host.innerHTML = h;
}

// ---------------- VIEW 6: VISUAL TASK BUILDER & ASYNC RUNNER ----------------
function launchQuickJob(cmd) {
  document.getElementById("job-cmd").value = cmd;
  switchView("view-runner");
  onJobCmdChanged();
}

function syncJobBuilderWithTarget() {
  if (!gTargetPath) return;
  document.getElementById("job-target").value = gTargetPath;
  onJobCmdChanged();
}

function onJobCmdChanged() {
  const cmd = document.getElementById("job-cmd").value;
  const tgt = document.getElementById("job-target").value.trim() || gTargetPath;
  const stem = baseName(tgt).replace(/\.[^.]+$/, "") || "task";
  if (gDefaultOutRoot) {
    document.getElementById("job-out").value = joinWinPath(gDefaultOutRoot, `${stem}_${cmd.replace(/-/g, "_")}`);
  }

  const box = document.getElementById("job-vis-opts");
  if (cmd === "auto-recover") {
    box.innerHTML = `
      <div style="font-weight:700;font-size:11.5px;color:var(--txt-sec)">流水线可视化开关</div>
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="opt-skip-patch" onchange="updateCmdPreview()"/> 跳过二进制修补 (--skip-patch，仅产出静态脱壳与分析报告)</label>
      <div style="display:flex;align-items:center;gap:8px;">
        <span style="min-width:75px;color:var(--txt-sec)">并发线程:</span>
        <select class="select" id="opt-jobs" onchange="updateCmdPreview()" style="height:27px;flex:1;">
          <option value="">默认自动多核</option><option value="4">4 线程</option><option value="8">8 线程</option><option value="16">16 线程</option>
        </select>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span style="min-width:75px;color:var(--txt-sec)">仅指定 SO:</span>
        <input type="text" class="input" id="opt-only" placeholder="可选，如 libtersafe.so,libtprt.so" style="height:27px;flex:1;" oninput="updateCmdPreview()"/>
      </div>`;
  } else if (cmd === "emu") {
    const pkgGuess = (gProbe && gProbe.package_name) ? gProbe.package_name : "com.tencent.tmgp.dfm";
    box.innerHTML = `
      <div style="font-weight:700;font-size:11.5px;color:var(--txt-sec)">Unicorn 动态仿真开关</div>
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="opt-emu-deep" checked onchange="updateCmdPreview()"/> 深度执行 JNI_OnLoad (--deep)</label>
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="opt-emu-thr" onchange="updateCmdPreview()"/> 追踪后台线程虚表入口 (--run-threads)</label>
      <div style="display:flex;align-items:center;gap:8px;">
        <span style="min-width:75px;color:var(--txt-sec)">注入包名:</span>
        <input type="text" class="input" id="opt-emu-pkg" value="${esc(pkgGuess)}" style="height:27px;flex:1;" oninput="updateCmdPreview()"/>
      </div>`;
  } else if (cmd === "qjbc-decompile") {
    box.innerHTML = `
      <div style="font-weight:700;font-size:11.5px;color:var(--txt-sec)">QuickJS 反编译选项</div>
      <label style="display:flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="opt-qjbc-asm" onchange="updateCmdPreview()"/> 同时输出字节码反汇编清单 (--emit-asm)</label>`;
  } else {
    box.innerHTML = `<div style="font-size:11.8px;color:var(--txt-sec)">已自动匹配 <code>${esc(cmd)}</code> 的标准输出报告与 IDA/Ghidra 脚本路径，无需额外配置参数。</div>`;
  }
  updateCmdPreview();
}

function collectVisualExtraFlags() {
  const cmd = document.getElementById("job-cmd").value;
  const parts = [];
  if (cmd === "auto-recover") {
    if (document.getElementById("opt-skip-patch")?.checked) parts.push("--skip-patch");
    const jb = document.getElementById("opt-jobs")?.value;
    if (jb) parts.push("--jobs", jb);
    const only = document.getElementById("opt-only")?.value.trim();
    if (only) parts.push("--only", only);
  } else if (cmd === "emu") {
    if (document.getElementById("opt-emu-deep")?.checked) parts.push("--deep");
    if (document.getElementById("opt-emu-thr")?.checked) parts.push("--run-threads");
    const pkg = document.getElementById("opt-emu-pkg")?.value.trim();
    if (pkg) parts.push("--pkg", pkg);
    const out = document.getElementById("job-out").value.trim();
    if (out) parts.push("--dump-jit", out);
  } else if (cmd === "qjbc-decompile") {
    if (document.getElementById("opt-qjbc-asm")?.checked) parts.push("--emit-asm");
  }
  const manual = document.getElementById("job-extra").value.trim();
  if (manual) parts.push(manual);
  return parts.join(" ");
}

function updateCmdPreview() {
  const cmd = document.getElementById("job-cmd").value;
  const tgt = document.getElementById("job-target").value.trim() || "<target>";
  const out = document.getElementById("job-out").value.trim();
  const extra = collectVisualExtraFlags();
  const outFlag = cmd === "emu" ? "" : (out ? ` --out-dir "${out}"` : "");
  document.getElementById("job-cli-preview").textContent = `tersafe-re ${cmd} "${tgt}"${outFlag}${extra ? " " + extra : ""}`;
}

async function startJob() {
  const cmd = document.getElementById("job-cmd").value;
  const target = document.getElementById("job-target").value.trim();
  const out = document.getElementById("job-out").value.trim();
  const extra = collectVisualExtraFlags();
  if (!target) { notify("请填写或选择输入目标路径", "warn"); return; }

  document.getElementById("btn-job-start").disabled = true;
  document.getElementById("btn-job-kill").style.display = "inline-flex";
  document.getElementById("job-view-title").textContent = "实时终端输出 [" + cmd + "]";
  document.getElementById("job-console").textContent = "正在启动后台任务...\n";
  document.getElementById("job-art-chips").style.display = "none";
  document.getElementById("job-art-bar").innerHTML = "";
  setStatus("正在执行后台任务: " + cmd, true);

  try {
    const r = await apiPost("/api/run-job", { cmd, target, out, extra });
    gCurJobId = r.job_id;
    pollActiveJob();
  } catch (e) {
    document.getElementById("job-console").textContent += "启动失败: " + e.message;
    document.getElementById("btn-job-start").disabled = false;
    document.getElementById("btn-job-kill").style.display = "none";
    setStatus("任务启动失败");
    notify(e.message, "err");
  }
}

async function killCurrentJob() {
  if (!gCurJobId) return;
  try {
    await apiPost("/api/kill-job", { job_id: gCurJobId });
    notify("已发送中止信号", "info");
  } catch (e) { notify(e.message, "err"); }
}

function pollActiveJob() {
  if (gJobPollTimer) clearInterval(gJobPollTimer);
  gJobPollTimer = setInterval(async () => {
    try {
      const r = await apiPost("/api/job-status", { job_id: gCurJobId });
      const stTag = document.getElementById("job-state-tag");
      stTag.textContent = `${r.status} (${(r.elapsed_ms / 1000).toFixed(1)}s)`;
      stTag.className = "tag " + (r.status === "DONE" ? "tag-ok" : (r.status === "RUNNING" ? "tag-blue" : "tag-err"));
      document.getElementById("badge-runner").textContent = r.status === "RUNNING" ? "运行中" : r.status;

      gLastJobLog = r.output || "";
      const con = document.getElementById("job-console");
      con.textContent = gLastJobLog;
      con.scrollTop = con.scrollHeight;

      if (r.status !== "RUNNING") {
        clearInterval(gJobPollTimer);
        document.getElementById("btn-job-start").disabled = false;
        document.getElementById("btn-job-kill").style.display = "none";
        setStatus(`后台任务已结束 (${r.status}, ${(r.elapsed_ms / 1000).toFixed(1)}s)`);
        if (r.status === "DONE") notify("后台任务执行完成", "ok");

        if (r.artifacts && r.artifacts.length > 0) {
          const bar = document.getElementById("job-art-chips");
          bar.style.display = "flex";
          let ch = `<span style="font-size:11.5px;color:var(--txt-sec);font-weight:600;">生成产物 (${r.artifacts.length}):</span>`;
          ch += `<button class="chip active" onclick="showJobLog()">终端日志</button>`;
          r.artifacts.forEach(ap => {
            const nm = baseName(ap);
            ch += `<button class="chip" data-ap="${esc(ap)}" onclick="previewJobArtifact(this.getAttribute('data-ap'), this)">${esc(nm)}</button>`;
          });
          bar.innerHTML = ch;
        }
      }
    } catch (_) {
      clearInterval(gJobPollTimer);
      document.getElementById("btn-job-start").disabled = false;
      document.getElementById("btn-job-kill").style.display = "none";
    }
  }, 550);
}

function showJobLog() {
  document.getElementById("job-view-title").textContent = "实时终端输出";
  document.getElementById("job-art-bar").innerHTML = "";
  document.getElementById("job-console").textContent = gLastJobLog;
}

async function previewJobArtifact(path, btn) {
  document.querySelectorAll("#job-art-chips .chip").forEach(c => c.classList.remove("active"));
  if (btn) btn.classList.add("active");
  try {
    const r = await apiPost("/api/read-artifact", { path });
    document.getElementById("job-view-title").textContent = "预览产物: " + baseName(path);
    let actions = `<button class="btn btn-sm" data-p="${esc(path)}" onclick="revealInExplorer(this.getAttribute('data-p'))">定位文件</button>`;
    if (r.is_binary_elf) {
      actions = `<button class="btn btn-sm btn-primary" data-p="${esc(path)}" onclick="loadTarget(this.getAttribute('data-p'));switchView('view-overview');">载入为当前目标继续分析</button>` + actions;
    } else {
      actions = `<button class="btn btn-sm" onclick="copyRaw(document.getElementById('job-console').textContent, '${esc(baseName(path))}')">复制全文</button>` + actions;
    }
    document.getElementById("job-art-bar").innerHTML = actions;
    document.getElementById("job-console").textContent = r.content;
    document.getElementById("job-console").scrollTop = 0;
  } catch (e) { notify(e.message, "err"); }
}

// ---------------- NATIVE & BUILT-IN FILE BROWSERS ----------------
async function pickNativeFile() {
  setStatus("已打开系统文件选择对话框...", true);
  try {
    const r = await apiPost("/api/pick-file", { initial_dir: gTargetPath || gDefaultOutRoot });
    setStatus("就绪");
    if (r.path) loadTarget(r.path);
  } catch (e) {
    setStatus("就绪");
    notify(e.message, "err");
  }
}

async function revealInExplorer(path) {
  if (!path) return;
  try { await apiPost("/api/open-explorer", { path }); } catch (e) { notify(e.message, "err"); }
}

function openFileBrowser(mode) {
  gFbMode = mode;
  const titles = {
    "target": "选择分析目标（单击文件直接载入，或进入游戏解包目录后点『选定当前文件夹』）",
    "outdir": "选择默认成果输出根目录",
    "job-target": "选择批处理任务输入目标",
    "job-out": "选择批处理任务输出目录"
  };
  document.getElementById("fb-title").textContent = titles[mode] || "浏览本地磁盘";
  document.getElementById("fb-filter").value = "";
  document.getElementById("fb-modal").classList.add("open");

  const startDir = (mode === "outdir" || mode === "job-out")
    ? (gDefaultOutRoot || "__ROOT__")
    : (gTargetPath || gDefaultOutRoot || "__ROOT__");
  fbNavigate(startDir);
}

function closeFileBrowser() {
  document.getElementById("fb-modal").classList.remove("open");
}

async function fbNavigate(dir) {
  try {
    const r = await apiPost("/api/fs-list", { dir: dir || "__ROOT__" });
    gFbCurrentDir = r.current_dir || "";
    gFbParent = r.parent_dir ?? "__ROOT__";
    gFbRawEntries = r.entries || [];
    document.getElementById("fb-cur-path").value = gFbCurrentDir;

    let bh = `<div style="font-size:11px;font-weight:700;color:var(--txt-dim);padding:4px 6px;">快捷位置</div>`;
    bh += `<div class="fb-row" onclick="fbNavigate('__ROOT__')"><span>此电脑 (全部盘符)</span></div>`;
    (r.bookmarks || []).forEach(b => {
      bh += `<div class="fb-row" data-p="${esc(b.path)}" onclick="fbNavigate(this.getAttribute('data-p'))" title="${esc(b.path)}"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(b.label)}</span></div>`;
    });
    document.getElementById("fb-bookmarks").innerHTML = bh;
    renderFbEntries();
  } catch (e) {
    notify(e.message, "err");
  }
}

function renderFbEntries() {
  const q = document.getElementById("fb-filter").value.trim().toLowerCase();
  const dirOnly = gFbMode === "outdir" || gFbMode === "job-out";
  const rows = gFbRawEntries.filter(e => {
    if (dirOnly && !e.is_dir) return false;
    if (q && !e.name.toLowerCase().includes(q)) return false;
    return true;
  });
  if (!rows.length) {
    document.getElementById("fb-entries").innerHTML = `<div class="empty-box" style="padding:30px">当前目录无匹配项</div>`;
    return;
  }
  document.getElementById("fb-entries").innerHTML = rows.map(e => {
    const badge = e.is_dir
      ? `<span class="kind-tag kind-dir">${e.kind === 'drive' ? 'DISK' : 'DIR'}</span>`
      : `<span class="kind-tag kind-${esc(e.kind)}">${esc(e.kind)}</span>`;
    return `<div class="fb-row" data-p="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}" onclick="onFbEntryClick(this)">
      <span style="display:flex;align-items:center;gap:8px;min-width:0;overflow:hidden;">
        ${badge}
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(e.name)}</span>
      </span>
      <span class="mono" style="font-size:11px;color:var(--txt-dim);flex-shrink:0;">${e.is_dir ? "" : fmtSize(e.size)}</span>
    </div>`;
  }).join("");
}

function onFbEntryClick(el) {
  const p = el.getAttribute("data-p");
  const isDir = el.getAttribute("data-dir") === "1";
  if (isDir) {
    fbNavigate(p);
  } else {
    applyFbSelection(p);
  }
}

function fbConfirmCurrentDir() {
  const p = document.getElementById("fb-cur-path").value.trim() || gFbCurrentDir;
  if (!p) { notify("请先进入一个具体文件夹", "warn"); return; }
  applyFbSelection(p);
}

function applyFbSelection(p) {
  closeFileBrowser();
  if (gFbMode === "target") {
    loadTarget(p);
  } else if (gFbMode === "outdir") {
    gDefaultOutRoot = p;
    document.getElementById("out-root-label").textContent = baseName(p);
    document.getElementById("out-root-label").title = p;
    onJobCmdChanged();
    notify("默认输出根目录已更新: " + p, "ok");
  } else if (gFbMode === "job-target") {
    document.getElementById("job-target").value = p;
    updateCmdPreview();
  } else if (gFbMode === "job-out") {
    document.getElementById("job-out").value = p;
    updateCmdPreview();
  }
}

// ---------------- BOOTSTRAP ----------------
(async function bootstrap() {
  try {
    const st = await apiPost("/api/status", {});
    gDefaultOutRoot = st.default_out_dir || "";
    gPresets = st.presets || [];

    const outLbl = document.getElementById("out-root-label");
    outLbl.textContent = baseName(gDefaultOutRoot) || "默认临时目录";
    outLbl.title = gDefaultOutRoot;

    const uEl = document.getElementById("unicorn-status");
    uEl.innerHTML = st.unicorn_ready
      ? `<span class="dot"></span>Unicorn 动态引擎就绪`
      : `<span class="dot warn"></span>纯静态引擎就绪 (Unicorn 未加载)`;

    renderSidebarSamples();
    onJobCmdChanged();

    // Auto-select the first high-value libtersafe.so preset (or most recent valid target) so the workbench opens ready-to-inspect!
    const preferred = gPresets.find(p => p.label === "libtersafe.so") || gPresets[0];
    if (preferred) {
      loadTarget(preferred.path);
    }
  } catch (e) {
    setStatus("工作台初始化异常: " + e.message);
  }
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_workbench_html_template_integrity() {
        assert!(WORKBENCH_HTML_TEMPLATE.contains("__VERSION__"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("__CSRF_TOKEN__"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/probe-target"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/fs-list"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/detect-scan"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/objvm-audit"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/cloud-rules"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/elf-inspect"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/run-job"));
        assert!(WORKBENCH_HTML_TEMPLATE.contains("/api/kill-job"));
    }
}

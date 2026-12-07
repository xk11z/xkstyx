// xkstyx 内置武器工作台（功能驱动版）。
// 左侧为功能导航树（工具 → 分组 → 功能），右侧为功能操作台：
// 展示功能说明、动态参数表单与原生请求，点击启动后由 .NET 后台作业执行。
// 工具可用性来自后端 list_builtin，功能与参数定义来自 BUILTIN_SEED。
// 收藏与近期使用保存在 AppConfig.builtin，沿用 saveConfig 本地持久化通道。

const builtinState = {
  tools: [],            // [{ key, name, icon, badge, description, features[], available }]
  selected: null,       // `${toolKey}:${featureId}`
  filter: 'all',        // all | favorites
  search: '',
  formValues: {},       // 会话内表单值缓存：{ [sel]: { target, output, debug, fields:{} } }
  jobs: {},             // 原生作业：{ [featureId]: job }
  logs: {},             // 原生日志：{ [jobId]: [] }
  recordFilters: {},    // 结果状态码筛选：{ [featureId]: { jobId, codes, text } }
  loaded: false
};

let builtinPersistTimer = null;

// 左侧分组固定展示顺序：用户拖拽只调整功能顺序，不再改变分类顺序。
const builtinGroupOrder = ['Web 侦察', 'API 测试', '小程序测试', '漏洞检测与利用', '信息收集', 'Webshell 与内存马', '其他工具'];

// ---------------- 基础工具 ----------------
function ensureBuiltinData() {
  if (!AppConfig.builtin || typeof AppConfig.builtin !== 'object' || Array.isArray(AppConfig.builtin)) {
    AppConfig.builtin = {};
  }
  const store = AppConfig.builtin;
  if (!Array.isArray(store.favorites)) store.favorites = [];
  if (!store.usage || typeof store.usage !== 'object' || Array.isArray(store.usage)) store.usage = {};
  if (typeof store.saveResults !== 'boolean') store.saveResults = true;
  if (!store.proxy || typeof store.proxy !== 'object' || Array.isArray(store.proxy)) store.proxy = { enabled: false, url: '' };
  if (typeof store.proxy.enabled !== 'boolean') store.proxy.enabled = false;
  if (typeof store.proxy.url !== 'string') store.proxy.url = '';
  if (!Array.isArray(store.layout)) store.layout = [];
  return store;
}

function builtinNowIso() { return new Date().toISOString(); }

function formatBuiltinTime(value) {
  if (!value) return '未使用';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '未使用';
  return date.toLocaleString('zh-CN', { hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function setBuiltinSaveState(text) {
  const node = document.getElementById('builtin-save-state');
  if (node) node.textContent = text;
}

async function persistBuiltin(successMessage) {
  try {
    await saveConfig();
    setBuiltinSaveState('已就绪');
    if (successMessage && typeof showNotification === 'function') showNotification('成功', successMessage, 'success');
    return true;
  } catch (error) {
    setBuiltinSaveState('保存失败');
    return false;
  }
}

function scheduleBuiltinPersist() {
  if (builtinPersistTimer) clearTimeout(builtinPersistTimer);
  builtinPersistTimer = setTimeout(() => { builtinPersistTimer = null; persistBuiltin(); }, 900);
}

// ---------------- 数据加载 ----------------
async function loadBuiltinTools() {
  const seed = window.BUILTIN_SEED;
  const seedTools = (seed && Array.isArray(seed.tools)) ? seed.tools : [];
  let availableKeys = seedTools.map(t => t.key);
  const nativeByTool = {};
  let wafTampers = [];
  try {
    if (window.api && typeof window.api.listBuiltin === 'function') {
      const result = await window.api.listBuiltin();
      if (Array.isArray(result) && result.length > 0) {
        result.forEach(item => {
          if (item && item.key) nativeByTool[item.key] = Array.isArray(item.nativeFeatures) ? item.nativeFeatures : [];
          if (item && Array.isArray(item.wafTampers) && item.wafTampers.length > 0)
            wafTampers = item.wafTampers.map(String);
        });
        availableKeys = result
          .filter(item => item && (item.available !== false))
          .map(item => String(item.key || item.Key || ''))
          .filter(Boolean);
      }
    }
  } catch (error) {
    console.warn('listBuiltin 调用失败，使用种子清单：', error);
  }
  builtinState.tools = seedTools
    .filter(t => availableKeys.includes(t.key))
    .map(t => ({
      key: t.key,
      name: t.name || t.key,
      icon: t.icon || 'fa-toolbox',
      badge: t.badge || '内置',
      description: t.description || '',
      features: (Array.isArray(t.features) ? t.features : [])
        .filter(feature => !(t.key in nativeByTool) || nativeByTool[t.key].includes(feature.id)),
      nativeFeatures: nativeByTool[t.key] || [],
      available: true
    }));
  applyBuiltinLayout();
  builtinState.loaded = true;
  // tamper 名称由后端签名表提供，下拉列表始终与原生实现保持一致。
  if (wafTampers.length > 0) {
    const waf = seedTools.flatMap(t => Array.isArray(t.features) ? t.features : []).find(f => f && f.id === 'waf');
    const param = waf && Array.isArray(waf.params) ? waf.params.find(p => p && p.key === 'tampers') : null;
    if (param) {
      param.options = wafTampers.map(name => [name, name]);
      param.placeholder = '可下拉选择，多个用逗号分隔';
    }
  }
  if (!builtinState.selected) {
    const first = builtinState.tools.find(t => t.features.length > 0);
    if (first) builtinState.selected = `${first.key}:${first.features[0].id}`;
  }
}

function allFeatures() {
  const list = [];
  builtinState.tools.forEach(tool => {
    tool.features.forEach(f => list.push({ tool, feature: f, sel: `${tool.key}:${f.id}` }));
  });
  return list;
}

function findSelected() {
  if (!builtinState.selected) return null;
  return allFeatures().find(x => x.sel === builtinState.selected) || null;
}

function featureVisible(tool, feature) {
  const store = ensureBuiltinData();
  const sel = `${tool.key}:${feature.id}`;
  if (builtinState.filter === 'favorites' && !store.favorites.includes(sel)) return false;
  const kw = builtinState.search.trim().toLowerCase();
  if (kw) {
    const hay = `${feature.name} ${feature.group} ${feature.desc || ''} ${tool.name}`.toLowerCase();
    if (!hay.includes(kw)) return false;
  }
  return true;
}

// ---------------- 左侧功能树 ----------------
// 拖拽排序：布局按“工具 + 功能 id + 分类”持久化到 AppConfig.builtin.layout，
// 重启后先重新分组再按保存顺序排序，种子新增的功能会自动排在末尾。
let builtinDrag = null;

function applyBuiltinLayout() {
  const store = ensureBuiltinData();
  if (!Array.isArray(store.layout) || store.layout.length === 0) return;
  // 种子版本高于布局版本时，分组以种子为准（保留用户拖拽顺序），避免内置分类调整被旧布局覆盖。
  const seedVersion = Number(window.BUILTIN_SEED && window.BUILTIN_SEED.version) || 0;
  const savedVersion = Number(store.layoutVersion) || 0;
  const groupsFromSeed = savedVersion < seedVersion;
  const order = new Map();
  const groups = new Map();
  store.layout.forEach((entry, index) => {
    if (!entry || !entry.id) return;
    const key = `${entry.tool || ''}:${entry.id}`;
    order.set(key, index);
    if (typeof entry.group === 'string' && entry.group) groups.set(key, entry.group);
  });
  builtinState.tools.forEach(tool => {
    tool.features.forEach(feature => {
      const key = `${tool.key}:${feature.id}`;
      if (!groupsFromSeed && groups.has(key)) feature.group = groups.get(key);
    });
    tool.features.sort((a, b) => {
      const oa = order.has(`${tool.key}:${a.id}`) ? order.get(`${tool.key}:${a.id}`) : Number.MAX_SAFE_INTEGER;
      const ob = order.has(`${tool.key}:${b.id}`) ? order.get(`${tool.key}:${b.id}`) : Number.MAX_SAFE_INTEGER;
      return oa - ob;
    });
  });
  if (groupsFromSeed) {
    store.layoutVersion = seedVersion;
    scheduleBuiltinPersist();
  }
}

function saveBuiltinLayout() {
  const store = ensureBuiltinData();
  const layout = [];
  builtinState.tools.forEach(tool => {
    tool.features.forEach(feature => {
      layout.push({ tool: tool.key, id: feature.id, group: feature.group || '其他' });
    });
  });
  store.layout = layout;
  store.layoutVersion = Number(window.BUILTIN_SEED && window.BUILTIN_SEED.version) || 0;
  scheduleBuiltinPersist();
}

// 把功能移动到目标分类的指定位置；beforeId 为空表示放到该分类末尾。
function moveBuiltinFeature(toolKey, featureId, groupName, beforeId) {
  const tool = builtinState.tools.find(item => item.key === toolKey);
  if (!tool) return;
  const feature = tool.features.find(item => item.id === featureId);
  if (!feature) return;
  const others = tool.features.filter(item => item !== feature);
  feature.group = groupName;
  let index = -1;
  if (beforeId && beforeId !== featureId) index = others.findIndex(item => item.id === beforeId);
  if (index < 0) {
    let last = -1;
    others.forEach((item, position) => {
      if ((item.group || '其他') === groupName) last = position;
    });
    index = last >= 0 ? last + 1 : others.length;
  }
  others.splice(index, 0, feature);
  tool.features = others;
  saveBuiltinLayout();
  renderBuiltinSidebar();
}

function clearBuiltinDropMarkers() {
  document.querySelectorAll('.bf-drop-marker').forEach(node => node.remove());
  document.querySelectorAll('.bf-items.drop-active, .bf-group.drop-active')
    .forEach(node => node.classList.remove('drop-active'));
}

function renderBuiltinSidebar() {
  const list = document.getElementById('builtin-categories-list');
  if (!list) return;
  const store = ensureBuiltinData();
  list.innerHTML = '';

  builtinState.tools.forEach(tool => {
    const groups = [];
    const seen = new Set();
    tool.features.forEach(f => {
      if (!featureVisible(tool, f)) return;
      const g = f.group || '其他';
      if (!seen.has(g)) { seen.add(g); groups.push({ name: g, features: [] }); }
      groups.find(x => x.name === g).features.push(f);
    });
    if (groups.length === 0) return;
    groups.sort((a, b) => {
      const ia = builtinGroupOrder.indexOf(a.name);
      const ib = builtinGroupOrder.indexOf(b.name);
      return (ia < 0 ? builtinGroupOrder.length : ia) - (ib < 0 ? builtinGroupOrder.length : ib);
    });

    const toolHead = document.createElement('div');
    toolHead.className = 'bf-tool';
    toolHead.innerHTML = `<i class="fas ${tool.icon}"></i><span>${escapeHtml(tool.name)}</span><em>${tool.badge}</em>`;
    list.appendChild(toolHead);

    groups.forEach(group => {
      const gEl = document.createElement('div');
      gEl.className = 'bf-group';
      const canDrag = builtinState.filter === 'all' && !builtinState.search.trim();
      const gTitle = document.createElement('div');
      gTitle.className = 'bf-group-title';
      gTitle.innerHTML = `<i class="fas fa-angle-down"></i><span>${escapeHtml(group.name)}</span><small>${group.features.length}</small>`;
      gTitle.addEventListener('click', () => gEl.classList.toggle('collapsed'));
      gTitle.addEventListener('dragover', (event) => {
        if (!canDrag || !builtinDrag || builtinDrag.tool !== tool.key) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        clearBuiltinDropMarkers();
        gEl.classList.add('drop-active');
        const first = items.querySelector('.bf-item');
        items.dataset.dropBefore = first ? first.dataset.bfSelect : '';
      });
      gTitle.addEventListener('dragleave', (event) => {
        if (!gEl.contains(event.relatedTarget)) clearBuiltinDropMarkers();
      });
      gTitle.addEventListener('drop', (event) => {
        if (!canDrag || !builtinDrag || builtinDrag.tool !== tool.key) return;
        event.preventDefault();
        const first = items.querySelector('.bf-item');
        const before = first ? first.dataset.bfSelect : '';
        moveBuiltinFeature(tool.key, builtinDrag.id, group.name, before ? before.split(':')[1] : '');
        builtinDrag = null;
        clearBuiltinDropMarkers();
      });
      gEl.appendChild(gTitle);

      const items = document.createElement('div');
      items.className = 'bf-items';
      items.addEventListener('dragover', (event) => {
        if (!canDrag || !builtinDrag || builtinDrag.tool !== tool.key) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        clearBuiltinDropMarkers();
        items.classList.add('drop-active');
        const draggedSel = `${tool.key}:${builtinDrag.id}`;
        const marker = document.createElement('div');
        marker.className = 'bf-drop-marker';
        const rows = Array.from(items.querySelectorAll('.bf-item'))
          .filter(el => el.dataset.bfSelect !== draggedSel);
        let before = null;
        rows.forEach(el => {
          const box = el.getBoundingClientRect();
          if (!before && event.clientY < box.top + box.height / 2) before = el;
        });
        if (before) items.insertBefore(marker, before);
        else items.appendChild(marker);
        items.dataset.dropBefore = before ? before.dataset.bfSelect : '';
      });
      items.addEventListener('dragleave', (event) => {
        if (!items.contains(event.relatedTarget)) clearBuiltinDropMarkers();
      });
      items.addEventListener('drop', (event) => {
        if (!canDrag || !builtinDrag || builtinDrag.tool !== tool.key) return;
        event.preventDefault();
        const before = items.dataset.dropBefore || '';
        moveBuiltinFeature(tool.key, builtinDrag.id, group.name, before ? before.split(':')[1] : '');
        builtinDrag = null;
        clearBuiltinDropMarkers();
      });
      group.features.forEach(f => {
        const sel = `${tool.key}:${f.id}`;
        const fav = store.favorites.includes(sel);
        const row = document.createElement('div');
        row.className = 'bf-item' + (sel === builtinState.selected ? ' active' : '');
        row.dataset.bfSelect = sel;
        row.innerHTML =
          `<i class="fas ${f.icon || 'fa-cube'}"></i>` +
          `<span class="bf-item-name">${escapeHtml(f.name)}</span>` +
          `<button type="button" class="bf-star${fav ? ' on' : ''}" data-bf-fav="${sel}" title="${fav ? '取消收藏' : '收藏'}">` +
          `<i class="${fav ? 'fas' : 'far'} fa-star"></i></button>`;
        row.addEventListener('click', (e) => {
          if (e.target.closest('[data-bf-fav]')) return;
          selectFeature(sel);
        });
        if (canDrag) {
          row.draggable = true;
          row.title = '拖动可调整顺序或分类';
          row.addEventListener('dragstart', (event) => {
            builtinDrag = { tool: tool.key, id: f.id };
            row.classList.add('dragging');
            event.dataTransfer.effectAllowed = 'move';
            event.dataTransfer.setData('text/plain', sel);
          });
          row.addEventListener('dragend', () => {
            row.classList.remove('dragging');
            builtinDrag = null;
            clearBuiltinDropMarkers();
          });
        }
        items.appendChild(row);
      });
      gEl.appendChild(items);
      list.appendChild(gEl);
    });
  });

  if (list.children.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'bf-tree-empty';
    empty.textContent = builtinState.filter === 'favorites' ? '暂无收藏的功能' : '没有匹配的功能';
    list.appendChild(empty);
  }
}

// ---------------- 表单值 ----------------
function currentValues(feature) {
  const sel = builtinState.selected;
  if (!builtinState.formValues[sel]) {
    const fields = {};
    (feature.params || []).forEach((p, idx) => {
      fields[idx] = p.type === 'checkbox' ? !!p.value : (p.value != null ? p.value : '');
    });
    builtinState.formValues[sel] = { target: '', output: '', debug: false, fields };
  }
  return builtinState.formValues[sel];
}

function collectForm(feature) {
  const values = currentValues(feature);
  const consoleEl = document.getElementById('builtin-console');
  if (!consoleEl) return values;
  const targetInput = consoleEl.querySelector('#bf-target');
  if (targetInput) values.target = targetInput.value;
  const outputInput = consoleEl.querySelector('#bf-output');
  if (outputInput) values.output = outputInput.value;
  const debugInput = consoleEl.querySelector('#bf-debug');
  if (debugInput) values.debug = debugInput.checked;
  (feature.params || []).forEach((p, idx) => {
    const el = consoleEl.querySelector(`[data-bf="${idx}"]`);
    if (!el) return;
    values.fields[idx] = p.type === 'checkbox' ? el.checked : el.value;
  });
  return values;
}

function buildRequest(feature, values) {
  const options = {};
  (feature.params || []).forEach((p, idx) => {
    const key = p.key || String(p.flag || `option${idx}`).replace(/^-+/, '');
    options[key] = values.fields[idx];
  });
  options.save = ensureBuiltinData().saveResults;
  const proxy = ensureBuiltinData().proxy;
  options.proxy = proxy.enabled ? String(proxy.url || '').trim() : '';
  return { feature: feature.id, target: values.target.trim(), output: values.output.trim(), debug: !!values.debug, options };
}

// ---------------- 右侧操作台 ----------------
function fieldOptions(p, feature, values) {
  if (!p.optionsBy) return p.options || [];
  const controller = (feature.params || []).findIndex((item, index) =>
    (item.key || String(item.flag || `option${index}`).replace(/^-+/, '')) === p.dependsOn);
  const selected = controller >= 0 ? String(values.fields[controller] || '') : '';
  return p.optionsBy[selected] || [];
}

function fieldVisible(p, feature, values) {
  if (!p.showWhen) return true;
  return Object.entries(p.showWhen).every(([key, accepted]) => {
    const controller = (feature.params || []).findIndex((item, index) =>
      (item.key || String(item.flag || `option${index}`).replace(/^-+/, '')) === key);
    if (controller < 0) return false;
    const allowed = Array.isArray(accepted) ? accepted : [accepted];
    return allowed.some(value => String(value) === String(values.fields[controller]));
  });
}

function keyValueRows(value, options) {
  let rows = value;
  if (!Array.isArray(rows)) {
    try { rows = JSON.parse(String(value || '[]')); } catch { rows = []; }
  }
  if (!Array.isArray(rows)) rows = [];
  const fallback = options?.[0]?.[0] || '';
  return rows.map(row => ({
    key: String(row?.key || row?.[0] || fallback),
    value: String(row?.value ?? row?.[1] ?? '')
  }));
}

function fieldControl(p, idx, value, feature, values) {
  const idAttr = `data-bf="${idx}"`;
  if (p.type === 'keyvalues') {
    const rows = keyValueRows(value, p.options);
    const items = rows.map((row, rowIndex) => {
      const opts = (p.options || []).map(([key, text]) =>
        `<option value="${escapeHtml(key)}"${key === row.key ? ' selected' : ''}>${escapeHtml(text || key)}</option>`).join('');
      return `<div class="bf-keyvalue-row"><select class="bf-input" data-bf-kv-key>${opts}</select>` +
        `<input type="text" class="bf-input" data-bf-kv-value value="${escapeHtml(row.value)}" placeholder="${escapeHtml(p.placeholder || '请输入信息值')}">` +
        `<button type="button" class="bf-kv-delete" data-bf-kv-remove="${rowIndex}" title="删除此行"><i class="fas fa-trash-alt"></i></button></div>`;
    }).join('');
    return `<div class="bf-keyvalues" data-bf-keyvalues="${idx}">${items}` +
      `<button type="button" class="bf-kv-add" data-bf-kv-add="${idx}"><i class="fas fa-plus"></i> 添加信息</button></div>` +
      `<input type="hidden" ${idAttr} value="${escapeHtml(JSON.stringify(rows))}">`;
  }
  if (p.type === 'textarea') {
    return `<textarea class="bf-input bf-textarea" ${idAttr} rows="${p.rows || 4}" placeholder="${escapeHtml(p.placeholder || '')}">${escapeHtml(value)}</textarea>`;
  }
  if (p.type === 'checkboxes') {
    const options = fieldOptions(p, feature, values);
    const selected = new Set(String(value || '').split(',').map(x => x.trim()).filter(Boolean));
    const selectAll = selected.size === 0 || selected.has('all');
    const boxes = options.map(([optionValue, text]) => {
      const checked = selectAll || selected.has(optionValue);
      return `<label class="bf-check bf-check-item"><input type="checkbox" data-bf-choice="${escapeHtml(optionValue)}"${checked ? ' checked' : ''}>` +
        `<span>${escapeHtml(text || optionValue)}</span></label>`;
    }).join('');
    return `<div class="bf-checkboxes" data-bf-checkboxes="${idx}">${boxes}</div>` +
      `<input type="hidden" ${idAttr} value="${escapeHtml(selectAll ? 'all' : [...selected].join(','))}">`;
  }
  if (p.type === 'select') {
    const opts = (p.options || []).map(([v, text]) =>
      `<option value="${escapeHtml(v)}"${String(v) === String(value) ? ' selected' : ''}>${escapeHtml(text)}</option>`).join('');
    return `<select class="bf-input" ${idAttr}>${opts}</select>`;
  }
  if (p.type === 'number') {
    return `<input type="number" class="bf-input" ${idAttr} value="${escapeHtml(value)}"` +
      `${p.min != null ? ` min="${p.min}"` : ''}${p.max != null ? ` max="${p.max}"` : ''}>`;
  }
  if (p.type === 'checkbox') {
    return `<label class="bf-check"><input type="checkbox" ${idAttr}${value ? ' checked' : ''}><span>启用</span></label>`;
  }
  if (Array.isArray(p.options) && p.options.length > 0) {
    const items = p.options.map(([v, text]) =>
      `<button type="button" class="bf-combo-option" data-value="${escapeHtml(v)}">${escapeHtml(text || v)}</button>`).join('');
    return `<div class="bf-combo"><input type="text" class="bf-input" ${idAttr} value="${escapeHtml(value)}"` +
      ` placeholder="${escapeHtml(p.placeholder || '可下拉选择')}"><div class="bf-combo-list">${items}</div></div>`;
  }
  return `<input type="text" class="bf-input" ${idAttr} value="${escapeHtml(value)}" placeholder="${escapeHtml(p.placeholder || '')}">`;
}

function fieldRow(p, idx, value, feature, values) {
  const wide = ['checkboxes', 'textarea', 'keyvalues'].includes(p.type);
  return `<div class="bf-field${wide ? ' bf-field-wide' : ''}" data-advanced="${p.advanced ? '1' : '0'}">` +
    `<label class="bf-label">${escapeHtml(p.label)}</label>${fieldControl(p, idx, value, feature, values)}</div>`;
}

function renderBuiltinConsole() {
  const consoleEl = document.getElementById('builtin-console');
  if (!consoleEl) return;
  // 下拉选项使用事件委托，避免每次重绘重复绑定。
  if (!consoleEl.dataset.comboBound) {
    consoleEl.dataset.comboBound = '1';
    consoleEl.addEventListener('mousedown', event => {
      if (event.target.closest('.bf-combo-option')) event.preventDefault();
    });
    consoleEl.addEventListener('click', event => {
      const option = event.target.closest('.bf-combo-option');
      if (!option) return;
      const input = option.closest('.bf-combo')?.querySelector('input');
      if (!input) return;
      const value = option.dataset.value || '';
      const parts = input.value.split(',').map(x => x.trim()).filter(Boolean);
      if (!parts.includes(value)) parts.push(value);
      input.value = parts.join(',');
      input.blur();
    });
  }
  const sel = findSelected();
  const store = ensureBuiltinData();
  const viewTitle = document.getElementById('builtin-view-title');
  const viewDesc = document.getElementById('builtin-view-description');
  if (viewTitle && viewDesc) {
    if (sel) {
      viewTitle.textContent = sel.feature.group || sel.tool.name;
      viewDesc.textContent = sel.feature.name;
    } else {
      viewTitle.textContent = '内置武器库';
      viewDesc.textContent = '选择左侧功能模块，配置参数后由原生引擎执行。';
    }
  }

  if (!sel) {
    consoleEl.innerHTML =
      `<div class="bf-placeholder"><i class="fas fa-toolbox"></i>` +
      `<strong>请选择左侧功能</strong><p>在内置武器导航中选择一个功能模块，配置参数后即可由原生引擎启动。</p></div>`;
    return;
  }

  const { tool, feature } = sel;
  const values = currentValues(feature);
  const fav = store.favorites.includes(sel.sel);
  const usage = store.usage[sel.sel] || { count: 0, lastUsed: null };

  const basicParams = (feature.params || []).map((p, idx) => ({ p, idx })).filter(x => !x.p.advanced && fieldVisible(x.p, feature, values));
  const advParams = (feature.params || []).map((p, idx) => ({ p, idx })).filter(x => x.p.advanced && fieldVisible(x.p, feature, values));

  let html = '';
  // 头部
  html += `<div class="bf-head">` +
    `<div class="bf-head-title"><span class="bf-head-icon"><i class="fas ${feature.icon || 'fa-cube'}"></i></span>` +
    `<div><h3>${escapeHtml(feature.name)}</h3>` +
    `<span class="bf-head-sub">${escapeHtml(tool.name)} · ${escapeHtml(feature.group || '')}</span></div></div>` +
    `<button type="button" id="bf-fav" class="bf-fav-btn${fav ? ' on' : ''}"><i class="${fav ? 'fas' : 'far'} fa-star"></i> ${fav ? '已收藏' : '收藏'}</button>` +
    `</div>`;

  html += `<p class="bf-desc">${escapeHtml(feature.desc || '')}</p>`;

  // 参数表单
  html += `<div class="bf-form">`;
  if (feature.target && feature.target !== 'none') {
    html += `<div class="bf-field bf-field-target">` +
      `<label class="bf-label">${escapeHtml(feature.targetLabel || '目标')} <em>*</em></label>` +
      `<input type="text" id="bf-target" class="bf-input" value="${escapeHtml(values.target)}" placeholder="${escapeHtml(feature.targetPlaceholder || '')}">` +
      `</div>`;
  }
  basicParams.forEach(({ p, idx }) => { html += fieldRow(p, idx, values.fields[idx], feature, values); });
  html += `</div>`;

  // 高级参数（含通用输出/调试）
  html += `<div class="bf-adv">` +
    `<button type="button" id="bf-adv-toggle" class="bf-adv-toggle"><i class="fas fa-angle-right"></i> 高级参数</button>` +
    `<div class="bf-adv-body" hidden>` +
    `<div class="bf-form">`;
  advParams.forEach(({ p, idx }) => { html += fieldRow(p, idx, values.fields[idx], feature, values); });
  html += `<div class="bf-field"><label class="bf-label">${escapeHtml(feature.outputLabel || '结果导出路径')}</label>` +
    `<input type="text" id="bf-output" class="bf-input" value="${escapeHtml(values.output)}" placeholder="${escapeHtml(feature.outputPlaceholder || 'result.csv / result.json (可选)')}"></div>`;
  html += `<div class="bf-field"><label class="bf-label">调试模式</label>` +
    `<label class="bf-check"><input type="checkbox" id="bf-debug"${values.debug ? ' checked' : ''}><span>显示详细请求与错误</span></label></div>`;
  html += `</div></div></div>`;

  // 操作区
  html += `<div class="bf-run">` +
    `<div class="bf-actions">` +
    `<span class="bf-usage">${usage.lastUsed ? `已启动 ${usage.count} 次 · 最近 ${formatBuiltinTime(usage.lastUsed)}` : '尚未启动'}</span>` +
    `<button type="button" id="bf-reset" class="bf-btn bf-btn-ghost"><i class="fas fa-undo-alt"></i> 重置</button>` +
    `<button type="button" id="bf-launch" class="bf-btn bf-btn-primary"><i class="fas fa-play"></i> 启动</button>` +
    `</div></div>`;

  html += `<div id="bf-native-job" class="bf-native-job"></div>`;

  consoleEl.innerHTML = html;

  consoleEl.querySelectorAll('[data-bf-checkboxes]').forEach(group => {
    const hidden = consoleEl.querySelector(`[data-bf="${group.dataset.bfCheckboxes}"]`);
    const boxes = [...group.querySelectorAll('[data-bf-choice]')];
    const allBox = boxes.find(box => box.dataset.bfChoice === 'all');
    const individuals = boxes.filter(box => box !== allBox);
    group.addEventListener('change', event => {
      if (allBox && event.target === allBox) {
        boxes.forEach(box => { box.checked = allBox.checked; });
      } else if (allBox) {
        allBox.checked = individuals.length > 0 && individuals.every(box => box.checked);
      }
      hidden.value = allBox?.checked ? 'all' : individuals.filter(box => box.checked).map(box => box.dataset.bfChoice).join(',');
    });
  });

  const syncKeyValues = group => {
    const hidden = consoleEl.querySelector(`[data-bf="${group.dataset.bfKeyvalues}"]`);
    const rows = [...group.querySelectorAll('.bf-keyvalue-row')].map(row => ({
      key: row.querySelector('[data-bf-kv-key]').value,
      value: row.querySelector('[data-bf-kv-value]').value
    }));
    hidden.value = JSON.stringify(rows);
  };
  consoleEl.querySelectorAll('[data-bf-keyvalues]').forEach(group => {
    const sync = () => syncKeyValues(group);
    group.addEventListener('input', sync);
    group.addEventListener('change', sync);
  });
  consoleEl.querySelectorAll('[data-bf-kv-add]').forEach(button => button.addEventListener('click', () => {
    const idx = Number(button.dataset.bfKvAdd);
    const group = consoleEl.querySelector(`[data-bf-keyvalues="${idx}"]`);
    syncKeyValues(group);
    collectForm(feature);
    const rows = keyValueRows(values.fields[idx], feature.params[idx].options);
    rows.push({ key: feature.params[idx].options?.[0]?.[0] || '', value: '' });
    values.fields[idx] = JSON.stringify(rows);
    renderBuiltinConsole();
  }));
  consoleEl.querySelectorAll('[data-bf-kv-remove]').forEach(button => button.addEventListener('click', () => {
    const group = button.closest('[data-bf-keyvalues]');
    syncKeyValues(group);
    collectForm(feature);
    const idx = Number(group.dataset.bfKeyvalues);
    const rows = keyValueRows(values.fields[idx], feature.params[idx].options);
    rows.splice(Number(button.dataset.bfKvRemove), 1);
    values.fields[idx] = JSON.stringify(rows);
    renderBuiltinConsole();
  }));

  (feature.params || []).forEach((p, idx) => {
    const key = p.key || String(p.flag || `option${idx}`).replace(/^-+/, '');
    const dependents = (feature.params || []).map((item, index) => ({ item, index })).filter(x =>
      x.item.dependsOn === key || (x.item.showWhen && Object.hasOwn(x.item.showWhen, key)));
    if (dependents.length === 0) return;
    const control = consoleEl.querySelector(`[data-bf="${idx}"]`);
    control?.addEventListener('change', () => {
      collectForm(feature);
      dependents.forEach(({ item, index }) => {
        if (item.dependsOn === key && item.optionsBy)
          values.fields[index] = item.type === 'checkbox' ? !!item.value : (item.value != null ? item.value : '');
      });
      renderBuiltinConsole();
    });
  });

  // 事件
  const advToggle = consoleEl.querySelector('#bf-adv-toggle');
  const advBody = consoleEl.querySelector('.bf-adv-body');
  if (advToggle && advBody) {
    advToggle.addEventListener('click', () => {
      const open = advBody.hasAttribute('hidden');
      if (open) advBody.removeAttribute('hidden'); else advBody.setAttribute('hidden', '');
      advToggle.classList.toggle('open', open);
    });
  }
  const favBtn = consoleEl.querySelector('#bf-fav');
  if (favBtn) favBtn.addEventListener('click', () => toggleBuiltinFavorite(sel.sel));
  const launchBtn = consoleEl.querySelector('#bf-launch');
  if (launchBtn) launchBtn.addEventListener('click', launchFeature);
  const resetBtn = consoleEl.querySelector('#bf-reset');
  if (resetBtn) resetBtn.addEventListener('click', () => {
    delete builtinState.formValues[sel.sel];
    renderBuiltinConsole();
  });

  renderNativeJob();
}

// ---------------- 选择与操作 ----------------
function selectFeature(sel) {
  const prev = findSelected();
  if (prev) collectForm(prev.feature); // 保存切换前的填写值
  builtinState.selected = sel;
  renderBuiltinSidebar();
  renderBuiltinConsole();
}

function toggleBuiltinFavorite(sel) {
  const store = ensureBuiltinData();
  const idx = store.favorites.indexOf(sel);
  if (idx >= 0) store.favorites.splice(idx, 1); else store.favorites.push(sel);
  scheduleBuiltinPersist();
  renderBuiltinSidebar();
  renderBuiltinConsole();
}

function markBuiltinUsed(sel) {
  const store = ensureBuiltinData();
  const prev = store.usage[sel] || { count: 0, lastUsed: null };
  store.usage[sel] = { count: (prev.count || 0) + 1, lastUsed: builtinNowIso() };
  scheduleBuiltinPersist();
}

async function launchFeature() {
  const sel = findSelected();
  if (!sel) return;
  const { feature } = sel;
  const values = collectForm(feature);

  const offlineWafTamper = feature.id === 'waf' && buildRequest(feature, values).options['waf-mode'] === 'tamper';
  if (feature.target && feature.target !== 'none' && !values.target.trim() && !offlineWafTamper) {
    if (typeof showNotification === 'function') showNotification('缺少目标', `请先填写${feature.targetLabel || '目标'}。`, 'warning');
    const t = document.getElementById('bf-target');
    if (t) t.focus();
    return;
  }

  await launchNativeFeature(sel, values);
}

async function launchNativeFeature(sel, values) {
  const previous = builtinState.jobs[sel.feature.id];
  if (previous && previous.canCancel) {
    if (typeof showNotification === 'function') showNotification('作业运行中', '请先取消或等待当前原生作业完成。', 'warning');
    return;
  }
  try {
    const request = buildRequest(sel.feature, values);
    if (sel.feature.id === 'ip' && ['b', 'a'].includes(request.options.range)) {
      const message = `即将扫描 ${request.options.range === 'a' ? 'A 段（16581375 个地址）' : 'B 段（65025 个地址）'}。请确认目标已获授权且确实需要大范围扫描。`;
      if (!window.confirm(message)) return;
    }
    if (sel.feature.id === 'poc' && request.options.action === 'attack') {
      if (!request.options.confirm) {
        if (typeof showNotification === 'function') showNotification('需要授权确认', 'POC 利用与检测分开执行，请先勾选授权确认。', 'warning');
        return;
      }
      if (!window.confirm(`即将对 ${request.target} 执行 POC 利用动作。请确认目标已获授权，且该动作可能造成数据或配置变更。`)) return;
    }
    if (sel.feature.id === 'vulnscan') {
      const broad = request.options.range && request.options.range !== 'single';
      const weakpass = request.options['scan-mode'] === 'active' && ['weakpass', 'all'].includes(request.options['vuln-type']);
      if ((broad || weakpass) && !request.options.confirm) {
        if (typeof showNotification === 'function') showNotification('需要授权确认', '大范围扫描或弱密码主动检测需要先勾选授权确认。', 'warning');
        return;
      }
      if ((broad || weakpass) && !window.confirm(`即将执行${broad ? '大范围' : '弱密码主动'}检测，请确认目标范围已获授权。`)) return;
    }
    let job = await window.api.nativeScanStart(request);
    builtinState.jobs[sel.feature.id] = job;
    builtinState.logs[job.jobId] = builtinState.logs[job.jobId] || [];
    job = await window.api.nativeScanGet(job.jobId);
    builtinState.jobs[sel.feature.id] = job;
    markBuiltinUsed(sel.sel);
    renderNativeJob();
    pollNativeJob(sel.feature.id, job.jobId);
    if (typeof showNotification === 'function') showNotification('原生作业已创建', `${sel.feature.name} 正在 .NET 后台执行。`, 'success');
  } catch (error) {
    if (typeof showNotification === 'function') showNotification('启动失败', error && error.message ? error.message : String(error), 'error');
  }
}

// 事件推送可能因页面重载或跨线程竞态丢失，轮询作为兜底保证状态一定收敛。
async function pollNativeJob(featureId, jobId) {
  for (;;) {
    await new Promise(resolve => setTimeout(resolve, 800));
    const current = builtinState.jobs[featureId];
    if (!current || current.jobId !== jobId) return;
    let job;
    try { job = await window.api.nativeScanGet(jobId); } catch (error) { return; }
    if (!job || job.jobId !== jobId) return;
    builtinState.jobs[featureId] = job;
    const selected = findSelected();
    if (selected && selected.feature.id === featureId) renderNativeJob();
    if (!job.canCancel) return;
  }
}

function handleNativeJobEvent(payload) {
  if (!payload || !payload.jobId || !payload.feature) return;
  const old = builtinState.jobs[payload.feature];
  if (old && old.jobId !== payload.jobId) return;
  builtinState.jobs[payload.feature] = payload;
  if (payload.log) {
    const logs = builtinState.logs[payload.jobId] || (builtinState.logs[payload.jobId] = []);
    logs.push({ level: payload.level || 'info', text: payload.log });
    if (logs.length > 200) logs.shift();
  }
  const selected = findSelected();
  if (selected && selected.feature.id === payload.feature) renderNativeJob();
}

// 目录扫描、信息泄露等结果带 HTTP 状态码，在列表顶部提供按钮过滤，避免长列表反复滚动。
function nativeRecordCode(record) {
  const data = record && record.data;
  if (!data) return '';
  const code = String(data.status == null ? '' : data.status).trim();
  return /^\d{3}$/.test(code) ? code : '';
}

// apibatch 等功能会把完整响应包（状态行+响应头+响应体）放进 record.data，按角色折叠展示，避免长响应撑爆列表。
function nativeRespHtml(record) {
  const roles = [
    ['resp_anon', '匿名'],
    ['resp_auth', '登录态'],
    ['resp_second', '对照账号'],
  ];
  const blocks = roles
    .map(([key, label]) => {
      const text = record.data && record.data[key];
      if (!text) return '';
      return `<div class="bf-native-resp-block"><label>${escapeHtml(label)}</label><pre>${escapeHtml(text)}</pre></div>`;
    })
    .filter(Boolean);
  if (!blocks.length) return '';
  return `<details class="bf-native-resp"><summary><i class="fas fa-file-code"></i>完整响应包（${blocks.length} 份）</summary>${blocks.join('')}</details>`;
}

function renderNativeJob() {
  const container = document.getElementById('bf-native-job');
  const selected = findSelected();
  if (!container || !selected) return;
  const job = builtinState.jobs[selected.feature.id];
  const launch = document.getElementById('bf-launch');
  if (launch) launch.disabled = !!(job && job.canCancel);
  if (!job) {
    container.innerHTML = `<div class="bf-native-empty"><i class="fas fa-wave-square"></i> 原生结果将在这里显示</div>`;
    return;
  }
  const statusNames = { queued: '等待执行', running: '运行中', completed: '已完成', failed: '失败', cancelled: '已取消' };
  const logs = builtinState.logs[job.jobId] || [];
  const records = Array.isArray(job.records) ? job.records : [];
  const files = Array.isArray(job.files) ? job.files : [];
  let html = `<div class="bf-native-head"><div><strong>原生作业</strong><code>${escapeHtml(job.jobId)}</code></div>` +
    `<span class="bf-job-status ${escapeHtml(job.status)}">${escapeHtml(statusNames[job.status] || job.status)}</span></div>` +
    `<div class="bf-progress"><span style="width:${Math.max(0, Math.min(100, Number(job.progress) || 0))}%"></span></div>` +
    `<div class="bf-job-message">${escapeHtml(job.message || '')}${job.summary ? ` · ${escapeHtml(job.summary)}` : ''}</div>`;
  if (job.canCancel) html += `<button type="button" id="bf-native-cancel" class="bf-btn bf-btn-ghost"><i class="fas fa-stop"></i> 取消作业</button>`;
  if (job.error) html += `<pre class="bf-native-error">${escapeHtml(job.error)}</pre>`;
  if (logs.length) html += `<div class="bf-native-logs">${logs.map(item => `<div class="${escapeHtml(item.level)}">${escapeHtml(item.text)}</div>`).join('')}</div>`;
  const codeCounts = new Map();
  records.forEach(record => {
    const code = nativeRecordCode(record);
    if (code) codeCounts.set(code, (codeCounts.get(code) || 0) + 1);
  });
  let codeFilter = builtinState.recordFilters[selected.feature.id];
  if (!codeFilter || codeFilter.jobId !== job.jobId) {
    codeFilter = builtinState.recordFilters[selected.feature.id] = { jobId: job.jobId, codes: [], text: '' };
  }
  const activeCodes = codeFilter.codes;
  // 结果里不再带状态码（例如重扫换了无状态码的功能）时重置筛选，避免停留在空列表。
  if (!codeCounts.size && activeCodes.length) { codeFilter.codes = []; codeFilter.text = ''; }
  const selectedCodes = codeFilter.codes;
  const visibleRecords = selectedCodes.length
    ? records.filter(record => selectedCodes.includes(nativeRecordCode(record)))
    : records;
  if (codeCounts.size) {
    // 常用状态码优先排列；手动输入但本次结果中不存在的状态码也保留按钮，便于取消筛选。
    const common = ['200', '301', '302', '401', '403', '404', '500'];
    const codes = [...codeCounts.keys()].sort((a, b) => {
      const ia = common.indexOf(a), ib = common.indexOf(b);
      if (ia !== ib) return (ia < 0 ? common.length : ia) - (ib < 0 ? common.length : ib);
      return a.localeCompare(b);
    });
    selectedCodes.forEach(code => { if (!codeCounts.has(code)) codes.push(code); });
    html += '<div class="bf-code-filter">' +
      `<button type="button" class="bf-code-chip${selectedCodes.length ? '' : ' active'}" data-code="">全部<em>${records.length}</em></button>` +
      codes.map(code => `<button type="button" class="bf-code-chip${selectedCodes.includes(code) ? ' active' : ''}" data-code="${escapeHtml(code)}">${escapeHtml(code)}${codeCounts.has(code) ? `<em>${codeCounts.get(code)}</em>` : ''}</button>`).join('') +
      `<input type="text" id="bf-code-custom" class="bf-code-input" value="${escapeHtml(codeFilter.text || '')}" placeholder="自定义：200,302,403">` +
      '<button type="button" id="bf-code-apply" class="bf-code-apply">筛选</button>' +
      '</div>' +
      `<div class="bf-code-hint">显示 ${visibleRecords.length} / ${records.length} 条` +
      `${selectedCodes.length ? `　状态码：${escapeHtml(selectedCodes.join('、'))}` : ''}</div>`;
  }
  if (visibleRecords.length) {
    html += `<div class="bf-native-records">${visibleRecords.map(record => record.status === 'code'
      ? `<details class="bf-native-code"><summary>${escapeHtml(record.title || '生成内容')}</summary><pre>${escapeHtml(record.value || '')}</pre></details>`
      : `<div class="bf-native-record"><span>${escapeHtml(record.title)}</span><strong>${escapeHtml(record.value)}</strong>${record.detail ? (record.detail.split('\n').length > 4
        ? `<details class="bf-native-detail"><summary>${escapeHtml(record.detail.split('\n')[0])}，展开查看</summary><div class="bf-native-detail-body">${escapeHtml(record.detail)}</div></details>`
        : `<small>${escapeHtml(record.detail)}</small>`) : ''}${nativeRespHtml(record)}</div>`).join('')}</div>`;
  } else if (records.length) {
    html += '<div class="bf-native-empty">当前状态码筛选下没有记录</div>';
  }
  if (files.length) html += `<div class="bf-native-files"><label>生成文件</label>${files.map(file => `<button type="button" data-native-file="${escapeHtml(file)}"><i class="fas fa-file-code"></i>${escapeHtml(file)}</button>`).join('')}</div>`;
  container.innerHTML = html;
  const cancel = container.querySelector('#bf-native-cancel');
  if (cancel) cancel.addEventListener('click', async () => {
    try { builtinState.jobs[selected.feature.id] = await window.api.nativeScanCancel(job.jobId); renderNativeJob(); }
    catch (error) { if (typeof showNotification === 'function') showNotification('取消失败', error.message || String(error), 'error'); }
  });
  container.querySelectorAll('[data-code]').forEach(button => button.addEventListener('click', () => {
    const code = button.dataset.code || '';
    if (!code) codeFilter.codes = [];
    else if (codeFilter.codes.includes(code)) codeFilter.codes = codeFilter.codes.filter(item => item !== code);
    else codeFilter.codes = [...codeFilter.codes, code];
    codeFilter.text = codeFilter.codes.join(',');
    renderNativeJob();
  }));
  const customInput = container.querySelector('#bf-code-custom');
  const applyButton = container.querySelector('#bf-code-apply');
  if (customInput && applyButton) {
    const applyCustomCodes = () => {
      const codes = [...new Set(customInput.value.split(/[\s,，]+/).map(item => item.trim()).filter(item => /^\d{3}$/.test(item)))];
      if (!codes.length) {
        if (typeof showNotification === 'function') showNotification('状态码无效', '请输入 3 位 HTTP 状态码，例如 200,302,403。', 'warning');
        return;
      }
      codeFilter.codes = codes;
      codeFilter.text = customInput.value.trim();
      renderNativeJob();
      const next = document.getElementById('bf-code-custom');
      if (next) next.focus();
    };
    applyButton.addEventListener('click', applyCustomCodes);
    customInput.addEventListener('keydown', event => {
      if (event.key === 'Enter') { event.preventDefault(); applyCustomCodes(); }
    });
  }
  container.querySelectorAll('[data-native-file]').forEach(button => button.addEventListener('click', () => window.api.openPath(button.dataset.nativeFile)));
}

function setBuiltinFilter(filter) {
  builtinState.filter = filter;
  document.querySelectorAll('[data-builtin-filter]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.builtinFilter === filter);
  });
  renderBuiltinSidebar();
}

// ---------------- 初始化 ----------------
async function initBuiltinWorkspace() {
  ensureBuiltinData();
  if (window.api && typeof window.api.receive === 'function') {
    window.api.receive('native-scan-progress', handleNativeJobEvent);
    window.api.receive('native-scan-log', handleNativeJobEvent);
    window.api.receive('native-scan-finished', handleNativeJobEvent);
  }

  const configModal = document.getElementById('builtin-config-modal');
  const configToggle = document.getElementById('builtin-config-toggle');
  const configSave = document.getElementById('builtin-config-save');
  const proxyEnabled = document.getElementById('builtin-config-proxy-enabled');
  const proxyUrl = document.getElementById('builtin-config-proxy-url');
  if (configModal && configToggle && configSave) {
    const syncBuiltinConfig = () => {
      const store = ensureBuiltinData();
      configSave.checked = store.saveResults;
      if (proxyEnabled) proxyEnabled.checked = store.proxy.enabled;
      if (proxyUrl) {
        proxyUrl.value = store.proxy.url;
        proxyUrl.disabled = !store.proxy.enabled;
      }
      configToggle.classList.toggle('off', !store.saveResults && !store.proxy.enabled);
    };
    const closeConfig = () => configModal.classList.add('hidden');
    configToggle.addEventListener('click', () => {
      configModal.classList.toggle('hidden');
      if (!configModal.classList.contains('hidden')) syncBuiltinConfig();
    });
    configModal.querySelectorAll('[data-builtin-config-cancel]').forEach(btn => btn.addEventListener('click', closeConfig));
    configModal.addEventListener('click', event => { if (event.target === configModal) closeConfig(); });
    configSave.addEventListener('change', () => {
      ensureBuiltinData().saveResults = configSave.checked;
      syncBuiltinConfig();
      scheduleBuiltinPersist();
    });
    if (proxyEnabled) {
      proxyEnabled.addEventListener('change', () => {
        ensureBuiltinData().proxy.enabled = proxyEnabled.checked;
        syncBuiltinConfig();
        scheduleBuiltinPersist();
      });
    }
    if (proxyUrl) {
      proxyUrl.addEventListener('input', () => {
        ensureBuiltinData().proxy.url = proxyUrl.value;
        scheduleBuiltinPersist();
      });
    }
    syncBuiltinConfig();
  }

  const searchInput = document.getElementById('builtin-search-input');
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      builtinState.search = searchInput.value;
      renderBuiltinSidebar();
    });
  }
  document.querySelectorAll('[data-builtin-filter]').forEach(btn => {
    btn.addEventListener('click', () => setBuiltinFilter(btn.dataset.builtinFilter));
  });

  renderBuiltinConsole();
  try {
    await loadBuiltinTools();
  } catch (error) {
    console.warn('加载内置武器清单失败：', error);
  }
  renderBuiltinSidebar();
  renderBuiltinConsole();
}

// 供工作台切换时刷新
function renderBuiltinPage() {
  renderBuiltinSidebar();
  renderBuiltinConsole();
}

// xkstyx 漏洞知识库：与武器库并列的第二工作台
// 数据保存在 AppConfig.knowledge 中，沿用现有 saveConfig 本地持久化通道。

let knowledgeState = {
  mode: 'all',        // all | favorites | recent | category
  categoryId: null,
  entryId: null,
  editing: false,
  search: '',
};

let knowledgeCategoryEditingId = null;
let knowledgeConfirmAction = null;
let knowledgePersistTimer = null;

function ensureKnowledgeData() {
  if (!AppConfig.knowledge || typeof AppConfig.knowledge !== 'object' || Array.isArray(AppConfig.knowledge)) {
    AppConfig.knowledge = {};
  }
  const store = AppConfig.knowledge;
  if (!Array.isArray(store.categories)) store.categories = [];
  if (!Array.isArray(store.entries)) store.entries = [];
  if (!store.usage || typeof store.usage !== 'object' || Array.isArray(store.usage)) store.usage = {};
  store.categories = store.categories.filter(category => category && category.id && category.name);
  store.entries = store.entries.filter(entry => entry && entry.id);
  return store;
}

function knowledgeNowIso() {
  return new Date().toISOString();
}

function formatKnowledgeTime(value) {
  if (!value) return '未保存';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '未保存';
  return date.toLocaleString('zh-CN', { hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

function findKnowledgeEntry(id) {
  return ensureKnowledgeData().entries.find(entry => entry.id === id) || null;
}

function findKnowledgeCategory(id) {
  return ensureKnowledgeData().categories.find(category => category.id === id) || null;
}

function knowledgeCategoryName(id) {
  const category = findKnowledgeCategory(id);
  return category ? category.name : '未分类';
}

function setKnowledgeSaveState(text) {
  const node = document.getElementById('knowledge-save-state');
  if (node) node.textContent = text;
}

async function persistKnowledge(successMessage) {
  setKnowledgeSaveState('保存中...');
  try {
    await saveConfig();
    setKnowledgeSaveState('已同步');
    if (successMessage) showNotification('成功', successMessage, 'success');
    return true;
  } catch (error) {
    setKnowledgeSaveState('保存失败');
    return false;
  }
}

function scheduleKnowledgePersist() {
  if (knowledgePersistTimer) clearTimeout(knowledgePersistTimer);
  knowledgePersistTimer = setTimeout(() => {
    knowledgePersistTimer = null;
    persistKnowledge();
  }, 1200);
}

// ---------- 工作台切换 ----------
function setWorkspaceMode(mode) {
  const valid = ['weapons', 'knowledge', 'builtin'];
  if (!valid.includes(mode)) mode = 'weapons';

  document.body.classList.remove('mode-weapons', 'mode-knowledge', 'mode-builtin');
  document.body.classList.add('mode-' + mode);
  document.querySelectorAll('.workspace-mode-tab').forEach(tab => {
    tab.classList.toggle('active', tab.dataset.workspaceMode === mode);
  });

  if (mode === 'knowledge') {
    ensureKnowledgeData();
    renderKnowledgeSidebar();
    renderKnowledgePage();
  } else if (mode === 'builtin') {
    if (typeof ensureBuiltinData === 'function') ensureBuiltinData();
    if (typeof renderBuiltinSidebar === 'function') renderBuiltinSidebar();
    if (typeof renderBuiltinPage === 'function') renderBuiltinPage();
  } else if (typeof renderItems === 'function') {
    renderItems();
  }
}

// ---------- 左侧分类 ----------
function createKnowledgeSidebarItem(options) {
  const item = document.createElement('div');
  item.className = 'category-list-item flex items-center justify-between px-3 py-2 rounded-lg cursor-pointer transition-custom';
  if (options.active) item.classList.add('bg-primary/10');

  const label = document.createElement('div');
  label.className = 'flex items-center min-w-0';
  const icon = document.createElement('i');
  icon.className = `fas ${options.icon} mr-3 text-sm`;
  const text = document.createElement('span');
  text.className = 'truncate';
  text.textContent = options.label;
  label.append(icon, text);

  const trailing = document.createElement('div');
  trailing.className = 'flex items-center space-x-2';
  const count = document.createElement('span');
  count.className = 'item-count text-xs px-2 py-0.5 rounded-full border border-light-2';
  count.textContent = String(options.count);
  trailing.appendChild(count);

  if (options.actions) {
    const actions = document.createElement('span');
    actions.className = 'knowledge-category-actions';
    options.actions.forEach(action => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'knowledge-category-action';
      button.dataset.knowledgeAction = action.action;
      button.dataset.knowledgeCategoryId = options.categoryId;
      button.title = action.title;
      button.innerHTML = `<i class="fas ${action.icon}"></i>`;
      actions.appendChild(button);
    });
    trailing.appendChild(actions);
  }

  item.append(label, trailing);
  if (options.filter) item.dataset.knowledgeFilter = options.filter;
  if (options.categoryId) item.dataset.knowledgeCategory = options.categoryId;
  return item;
}

function renderKnowledgeSidebar() {
  const list = document.getElementById('knowledge-categories-list');
  if (!list) return;
  const store = ensureKnowledgeData();
  const usage = store.usage;
  const recentCount = store.entries.filter(entry => usage[entry.id] && usage[entry.id].lastUsed).length;

  list.innerHTML = '';
  list.appendChild(createKnowledgeSidebarItem({
    label: '全部知识',
    icon: 'fa-layer-group',
    count: store.entries.length,
    filter: 'all',
    active: knowledgeState.mode === 'all',
  }));
  list.appendChild(createKnowledgeSidebarItem({
    label: '漏洞收藏',
    icon: 'fa-star',
    count: store.entries.filter(entry => entry.isFavorite).length,
    filter: 'favorites',
    active: knowledgeState.mode === 'favorites',
  }));
  list.appendChild(createKnowledgeSidebarItem({
    label: '近期使用',
    icon: 'fa-history',
    count: recentCount,
    filter: 'recent',
    active: knowledgeState.mode === 'recent',
  }));

  if (store.categories.length > 0) {
    const divider = document.createElement('div');
    divider.className = 'knowledge-sidebar-divider';
    divider.textContent = '自定义分类';
    list.appendChild(divider);
  }

  store.categories.forEach(category => {
    const count = store.entries.filter(entry => entry.categoryId === category.id).length;
    list.appendChild(createKnowledgeSidebarItem({
      label: category.name,
      icon: 'fa-folder-open',
      count,
      categoryId: category.id,
      active: knowledgeState.mode === 'category' && knowledgeState.categoryId === category.id,
      actions: [
        { action: 'edit', title: '重命名分类', icon: 'fa-pen' },
        { action: 'delete', title: '删除分类', icon: 'fa-trash-alt' },
      ],
    }));
  });
}

// ---------- 条目筛选与渲染 ----------
function getKnowledgeEntries() {
  const store = ensureKnowledgeData();
  const keyword = knowledgeState.search.trim().toLowerCase();
  let entries = store.entries.slice();

  if (knowledgeState.mode === 'favorites') {
    entries = entries.filter(entry => entry.isFavorite);
  } else if (knowledgeState.mode === 'recent') {
    entries = entries
      .filter(entry => store.usage[entry.id] && store.usage[entry.id].lastUsed)
      .sort((a, b) => String(store.usage[b.id].lastUsed).localeCompare(String(store.usage[a.id].lastUsed)));
  } else if (knowledgeState.mode === 'category') {
    entries = entries.filter(entry => (entry.categoryId || '') === (knowledgeState.categoryId || ''));
  }

  if (keyword) {
    entries = entries.filter(entry =>
      String(entry.title || '').toLowerCase().includes(keyword) ||
      String(entry.content || '').toLowerCase().includes(keyword));
  }

  if (knowledgeState.mode !== 'recent') {
    entries.sort((a, b) => String(b.updatedAt || b.createdAt || '').localeCompare(String(a.updatedAt || a.createdAt || '')));
  }
  return entries;
}

function renderKnowledgeMetrics() {
  const store = ensureKnowledgeData();
  const recentCount = store.entries.filter(entry => store.usage[entry.id] && store.usage[entry.id].lastUsed).length;
  const values = {
    'knowledge-metric-total': store.entries.length,
    'knowledge-metric-categories': store.categories.length,
    'knowledge-metric-favorites': store.entries.filter(entry => entry.isFavorite).length,
    'knowledge-metric-recent': recentCount,
  };
  Object.entries(values).forEach(([id, value]) => {
    const node = document.getElementById(id);
    if (node) node.textContent = String(value);
  });
}

function updateKnowledgeHeading() {
  const title = document.getElementById('knowledge-view-title');
  const description = document.getElementById('knowledge-view-description');
  const listTitle = document.getElementById('knowledge-list-title');
  if (!title || !description || !listTitle) return;

  if (knowledgeState.mode === 'favorites') {
    title.textContent = '漏洞收藏';
    description.textContent = '沉淀高价值漏洞笔记，随时快速回看。';
    listTitle.textContent = '收藏的知识';
  } else if (knowledgeState.mode === 'recent') {
    title.textContent = '近期使用';
    description.textContent = '按最近查看与编辑时间排序的漏洞知识。';
    listTitle.textContent = '近期使用';
  } else if (knowledgeState.mode === 'category') {
    const category = findKnowledgeCategory(knowledgeState.categoryId);
    title.textContent = category ? category.name : '未分类';
    description.textContent = '点击左侧分类即可查看并编辑对应漏洞知识。';
    listTitle.textContent = category ? category.name : '未分类';
  } else {
    title.textContent = '漏洞知识库总览';
    description.textContent = '沉淀实战漏洞挖掘方法、复现步骤与修复建议。';
    listTitle.textContent = '全部知识';
  }
}

function renderKnowledgeEntryList() {
  const list = document.getElementById('knowledge-entry-list');
  const empty = document.getElementById('knowledge-empty');
  const counter = document.getElementById('knowledge-visible-count');
  if (!list || !empty) return;

  const entries = getKnowledgeEntries();
  if (counter) counter.textContent = String(entries.length);

  list.innerHTML = '';
  empty.classList.toggle('hidden', entries.length > 0);
  if (entries.length === 0) return;

  entries.forEach(entry => {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'knowledge-entry-card';
    card.dataset.knowledgeEntryId = entry.id;

    const head = document.createElement('div');
    head.className = 'knowledge-entry-card-head';
    const name = document.createElement('strong');
    name.textContent = entry.title || '未命名漏洞';
    head.appendChild(name);
    if (entry.isFavorite) {
      const star = document.createElement('i');
      star.className = 'fas fa-star knowledge-favorite-mark';
      head.appendChild(star);
    }

    const excerpt = document.createElement('p');
    const content = String(entry.content || '').replace(/\s+/g, ' ').trim();
    excerpt.textContent = content ? (content.length > 120 ? `${content.slice(0, 120)}...` : content) : '暂无内容，点击编辑。';

    const meta = document.createElement('div');
    meta.className = 'knowledge-entry-card-meta';
    const category = document.createElement('span');
    category.textContent = knowledgeCategoryName(entry.categoryId);
    const time = document.createElement('span');
    time.textContent = `更新 ${formatKnowledgeTime(entry.updatedAt || entry.createdAt)}`;
    meta.append(category, time);

    card.append(head, excerpt, meta);
    list.appendChild(card);
  });
}

function renderKnowledgePage() {
  renderKnowledgeMetrics();
  updateKnowledgeHeading();
  renderKnowledgeEntryList();
}

// ---------- 编辑器 ----------
function renderKnowledgeCategoryOptions(selectedId) {
  const select = document.getElementById('knowledge-entry-category');
  if (!select) return;
  const store = ensureKnowledgeData();
  select.innerHTML = '';
  const uncategorized = document.createElement('option');
  uncategorized.value = '';
  uncategorized.textContent = '未分类';
  select.appendChild(uncategorized);
  store.categories.forEach(category => {
    const option = document.createElement('option');
    option.value = category.id;
    option.textContent = category.name;
    select.appendChild(option);
  });
  select.value = selectedId && store.categories.some(category => category.id === selectedId) ? selectedId : '';
}

function updateKnowledgeFavoriteButton(isFavorite) {
  const button = document.getElementById('knowledge-favorite-btn');
  if (!button) return;
  button.classList.toggle('active', !!isFavorite);
  button.innerHTML = `<i class="${isFavorite ? 'fas' : 'far'} fa-star"></i> ${isFavorite ? '已收藏' : '收藏'}`;
}

function setKnowledgeEditing(editing) {
  knowledgeState.editing = editing;
  const workspace = document.getElementById('knowledge-workspace');
  if (workspace) workspace.classList.toggle('editing', editing);
}

// 阅读 / 输入两种形态：默认查看文章，点击铅笔图标后才进入输入框
function setKnowledgeEditMode(editing) {
  const panel = document.getElementById('knowledge-editor-panel');
  if (panel) panel.classList.toggle('is-editing', !!editing);
  if (editing) {
    const titleInput = document.getElementById('knowledge-entry-title');
    requestAnimationFrame(() => {
      if (titleInput) titleInput.focus();
    });
  }
}

function renderKnowledgeArticle(entry) {
  const titleNode = document.getElementById('knowledge-entry-title-view');
  const contentNode = document.getElementById('knowledge-entry-content-view');
  const emptyNode = document.getElementById('knowledge-entry-empty-view');
  const chip = document.getElementById('knowledge-entry-category-view');
  if (!titleNode || !contentNode) return;

  titleNode.textContent = entry ? (entry.title || '未命名漏洞') : '新建漏洞知识';
  const content = entry ? String(entry.content || '') : '';
  contentNode.textContent = content;
  if (emptyNode) emptyNode.classList.toggle('hidden', content.trim().length > 0);

  if (chip) {
    const categoryId = entry
      ? (entry.categoryId || '')
      : (knowledgeState.mode === 'category' ? knowledgeState.categoryId : '');
    chip.textContent = knowledgeCategoryName(categoryId);
  }
}

function openKnowledgeEditor(entryId, options = {}) {
  const store = ensureKnowledgeData();
  const entry = entryId ? findKnowledgeEntry(entryId) : null;
  const titleInput = document.getElementById('knowledge-entry-title');
  const contentInput = document.getElementById('knowledge-entry-content');
  const updated = document.getElementById('knowledge-entry-updated');
  if (!titleInput || !contentInput || !updated) return;

  knowledgeState.entryId = entry ? entry.id : null;
  knowledgeState.search = '';
  const searchInput = document.getElementById('knowledge-search-input');
  if (searchInput) searchInput.value = '';

  if (entry) {
    titleInput.value = entry.title || '';
    contentInput.value = entry.content || '';
    updated.textContent = `更新于 ${formatKnowledgeTime(entry.updatedAt || entry.createdAt)}`;
    renderKnowledgeCategoryOptions(entry.categoryId || '');
    updateKnowledgeFavoriteButton(entry.isFavorite);
  } else {
    const defaultCategory = options.categoryId || (knowledgeState.mode === 'category' ? knowledgeState.categoryId : '');
    titleInput.value = '';
    contentInput.value = '';
    updated.textContent = '未保存';
    renderKnowledgeCategoryOptions(defaultCategory);
    updateKnowledgeFavoriteButton(false);
  }

  setKnowledgeEditing(true);
  renderKnowledgeArticle(entry);
  setKnowledgeEditMode(!entry || options.edit === true);
  if (entry && options.markUsed !== false) {
    markKnowledgeUsed(entry.id);
  }
}

function markKnowledgeUsed(entryId) {
  const store = ensureKnowledgeData();
  const previous = store.usage[entryId] || { count: 0, lastUsed: null };
  store.usage[entryId] = {
    count: (Number(previous.count) || 0) + 1,
    lastUsed: knowledgeNowIso(),
  };
  scheduleKnowledgePersist();
}

function closeKnowledgeEditor() {
  setKnowledgeEditing(false);
  knowledgeState.entryId = null;
  renderKnowledgePage();
}

async function saveKnowledgeEntry() {
  const store = ensureKnowledgeData();
  const titleInput = document.getElementById('knowledge-entry-title');
  const contentInput = document.getElementById('knowledge-entry-content');
  const categorySelect = document.getElementById('knowledge-entry-category');
  const updated = document.getElementById('knowledge-entry-updated');
  if (!titleInput || !contentInput || !categorySelect || !updated) return;

  const title = titleInput.value.trim();
  if (!title) {
    showNotification('提示', '请先填写漏洞名称', 'warning');
    titleInput.focus();
    return;
  }

  const now = knowledgeNowIso();
  let entry = knowledgeState.entryId ? findKnowledgeEntry(knowledgeState.entryId) : null;
  if (!entry) {
    entry = {
      id: `k-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
      createdAt: now,
    };
    store.entries.push(entry);
  }
  entry.title = title;
  entry.content = contentInput.value;
  entry.categoryId = categorySelect.value || '';
  entry.updatedAt = now;
  knowledgeState.entryId = entry.id;

  updated.textContent = `更新于 ${formatKnowledgeTime(now)}`;
  renderKnowledgeCategoryOptions(entry.categoryId);
  updateKnowledgeFavoriteButton(entry.isFavorite);

  const ok = await persistKnowledge('漏洞知识已保存');
  if (ok) {
    renderKnowledgeArticle(entry);
    setKnowledgeEditMode(false);
    renderKnowledgeSidebar();
    renderKnowledgePage();
  }
}

async function toggleKnowledgeFavorite() {
  if (!knowledgeState.entryId) {
    showNotification('提示', '请先保存知识后再收藏', 'info');
    return;
  }
  const entry = findKnowledgeEntry(knowledgeState.entryId);
  if (!entry) return;
  entry.isFavorite = !entry.isFavorite;
  entry.updatedAt = knowledgeNowIso();
  updateKnowledgeFavoriteButton(entry.isFavorite);
  const ok = await persistKnowledge(entry.isFavorite ? '已加入收藏' : '已取消收藏');
  if (ok) {
    renderKnowledgeSidebar();
    renderKnowledgePage();
  }
}

function requestDeleteKnowledgeEntry() {
  if (!knowledgeState.entryId) return;
  const entry = findKnowledgeEntry(knowledgeState.entryId);
  if (!entry) return;
  openKnowledgeConfirm(`确定删除「${entry.title || '未命名漏洞'}」？该操作不可撤销。`, async () => {
    const store = ensureKnowledgeData();
    store.entries = store.entries.filter(item => item.id !== entry.id);
    delete store.usage[entry.id];
    knowledgeState.entryId = null;
    setKnowledgeEditing(false);
    const ok = await persistKnowledge('漏洞知识已删除');
    if (ok) {
      renderKnowledgeSidebar();
      renderKnowledgePage();
    }
  });
}

// ---------- 分类管理 ----------
function openKnowledgeCategoryModal(category) {
  const modal = document.getElementById('knowledge-category-modal');
  const title = document.getElementById('knowledge-category-modal-title');
  const input = document.getElementById('knowledge-category-name');
  if (!modal || !title || !input) return;
  knowledgeCategoryEditingId = category ? category.id : null;
  title.textContent = category ? '重命名知识分类' : '新建知识分类';
  input.value = category ? category.name : '';
  modal.classList.remove('hidden');
  requestAnimationFrame(() => {
    input.focus();
    input.select();
  });
}

function closeKnowledgeCategoryModal() {
  const modal = document.getElementById('knowledge-category-modal');
  if (modal) modal.classList.add('hidden');
  knowledgeCategoryEditingId = null;
}

async function confirmKnowledgeCategory() {
  const input = document.getElementById('knowledge-category-name');
  if (!input) return;
  const name = input.value.trim();
  if (!name) {
    showNotification('提示', '请填写分类名称', 'warning');
    input.focus();
    return;
  }
  const store = ensureKnowledgeData();
  const duplicated = store.categories.some(category =>
    category.id !== knowledgeCategoryEditingId && category.name.toLowerCase() === name.toLowerCase());
  if (duplicated) {
    showNotification('提示', '已存在同名分类', 'warning');
    return;
  }

  if (knowledgeCategoryEditingId) {
    const category = findKnowledgeCategory(knowledgeCategoryEditingId);
    if (category) category.name = name;
  } else {
    const category = {
      id: `kc-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`,
      name,
      createdAt: knowledgeNowIso(),
    };
    store.categories.push(category);
    knowledgeState.mode = 'category';
    knowledgeState.categoryId = category.id;
  }

  closeKnowledgeCategoryModal();
  const ok = await persistKnowledge('知识分类已保存');
  if (ok) {
    renderKnowledgeSidebar();
    renderKnowledgePage();
    renderKnowledgeCategoryOptions(knowledgeCategoryEditingId || knowledgeState.categoryId);
  }
}

function requestDeleteKnowledgeCategory(categoryId) {
  const category = findKnowledgeCategory(categoryId);
  if (!category) return;
  const affected = ensureKnowledgeData().entries.filter(entry => entry.categoryId === categoryId).length;
  openKnowledgeConfirm(
    `确定删除分类「${category.name}」？${affected > 0 ? `其中 ${affected} 条知识会移入未分类。` : ''}`,
    async () => {
      const store = ensureKnowledgeData();
      store.categories = store.categories.filter(item => item.id !== categoryId);
      store.entries.forEach(entry => {
        if (entry.categoryId === categoryId) entry.categoryId = '';
      });
      if (knowledgeState.mode === 'category' && knowledgeState.categoryId === categoryId) {
        knowledgeState.mode = 'all';
        knowledgeState.categoryId = null;
        knowledgeState.entryId = null;
        setKnowledgeEditing(false);
      }
      const ok = await persistKnowledge('知识分类已删除');
      if (ok) {
        renderKnowledgeSidebar();
        renderKnowledgePage();
      }
    });
}

// ---------- 通用确认弹窗 ----------
function openKnowledgeConfirm(message, action) {
  const modal = document.getElementById('knowledge-confirm-modal');
  const text = document.getElementById('knowledge-confirm-message');
  if (!modal || !text) return;
  text.textContent = message;
  knowledgeConfirmAction = action;
  modal.classList.remove('hidden');
}

function closeKnowledgeConfirm() {
  const modal = document.getElementById('knowledge-confirm-modal');
  if (modal) modal.classList.add('hidden');
  knowledgeConfirmAction = null;
}

// ---------- 筛选切换 ----------
function selectKnowledgeFilter(mode, categoryId) {
  knowledgeState.mode = mode;
  knowledgeState.categoryId = categoryId || null;
  knowledgeState.entryId = null;
  setKnowledgeEditing(false);
  renderKnowledgeSidebar();
  renderKnowledgePage();
}

// ---------- 初始化 ----------
// 首次启动时把 文章/ 目录导入的知识写入配置，之后按 seedVersion 只执行一次
function applyKnowledgeSeed() {
  const seed = window.KNOWLEDGE_SEED;
  if (!seed || !Array.isArray(seed.categories) || !Array.isArray(seed.entries)) {
    return false;
  }
  const store = ensureKnowledgeData();
  if (store.seedVersion === seed.version) {
    return false;
  }

  const now = knowledgeNowIso();
  const categoryIds = {};

  seed.categories.forEach(item => {
    const name = String(item.name || '').trim();
    if (!name) return;
    let category = store.categories.find(existing => (existing.name || '').trim() === name);
    if (!category) {
      category = {
        id: `kc-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`,
        name,
        createdAt: now,
      };
      store.categories.push(category);
    }
    categoryIds[item.key || name] = category.id;
  });

  let added = 0;
  seed.entries.forEach(item => {
    const title = String(item.title || '').trim();
    if (!title) return;
    const seedKey = String(item.seedKey || '');
    if (seedKey && store.entries.some(entry => entry.seedKey === seedKey)) return;
    store.entries.push({
      id: `k-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}${added}`,
      title,
      content: String(item.content || ''),
      categoryId: categoryIds[item.categoryKey] || '',
      isFavorite: false,
      seedKey,
      createdAt: now,
      updatedAt: now,
    });
    added += 1;
  });

  store.seedVersion = seed.version;
  return true;
}

function initKnowledgeBase() {
  ensureKnowledgeData();
  if (applyKnowledgeSeed()) {
    persistKnowledge(`已导入 ${window.KNOWLEDGE_SEED.entries.length} 篇漏洞知识`);
  }
  setWorkspaceMode('weapons');

  document.querySelectorAll('.workspace-mode-tab').forEach(tab => {
    tab.addEventListener('click', () => setWorkspaceMode(tab.dataset.workspaceMode));
  });

  const sidebar = document.getElementById('knowledge-categories-list');
  if (sidebar) {
    sidebar.addEventListener('click', event => {
      const actionButton = event.target.closest('[data-knowledge-action]');
      if (actionButton) {
        event.stopPropagation();
        const categoryId = actionButton.dataset.knowledgeCategoryId;
        if (actionButton.dataset.knowledgeAction === 'edit') {
          openKnowledgeCategoryModal(findKnowledgeCategory(categoryId));
        } else if (actionButton.dataset.knowledgeAction === 'delete') {
          requestDeleteKnowledgeCategory(categoryId);
        }
        return;
      }
      const categoryItem = event.target.closest('[data-knowledge-category]');
      if (categoryItem) {
        selectKnowledgeFilter('category', categoryItem.dataset.knowledgeCategory);
        return;
      }
      const filterItem = event.target.closest('[data-knowledge-filter]');
      if (filterItem) {
        selectKnowledgeFilter(filterItem.dataset.knowledgeFilter, null);
      }
    });
  }

  const addCategoryBtn = document.getElementById('add-knowledge-category-btn');
  if (addCategoryBtn) addCategoryBtn.addEventListener('click', () => openKnowledgeCategoryModal(null));

  const categoryName = document.getElementById('knowledge-category-name');
  if (categoryName) {
    categoryName.addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        confirmKnowledgeCategory();
      } else if (event.key === 'Escape') {
        closeKnowledgeCategoryModal();
      }
    });
  }
  const categoryConfirm = document.getElementById('knowledge-category-confirm');
  if (categoryConfirm) categoryConfirm.addEventListener('click', confirmKnowledgeCategory);
  document.querySelectorAll('[data-knowledge-category-cancel]').forEach(button => {
    button.addEventListener('click', closeKnowledgeCategoryModal);
  });

  const confirmOk = document.getElementById('knowledge-confirm-ok');
  if (confirmOk) {
    confirmOk.addEventListener('click', async () => {
      const action = knowledgeConfirmAction;
      closeKnowledgeConfirm();
      if (typeof action === 'function') await action();
    });
  }
  document.querySelectorAll('[data-knowledge-confirm-cancel]').forEach(button => {
    button.addEventListener('click', closeKnowledgeConfirm);
  });

  const addEntryBtn = document.getElementById('add-knowledge-entry-btn');
  if (addEntryBtn) {
    addEntryBtn.addEventListener('click', () => {
      openKnowledgeEditor(null, { categoryId: knowledgeState.mode === 'category' ? knowledgeState.categoryId : '' });
    });
  }

  const entryList = document.getElementById('knowledge-entry-list');
  if (entryList) {
    entryList.addEventListener('click', event => {
      const card = event.target.closest('[data-knowledge-entry-id]');
      if (card) openKnowledgeEditor(card.dataset.knowledgeEntryId);
    });
  }

  const searchInput = document.getElementById('knowledge-search-input');
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      knowledgeState.search = searchInput.value;
      renderKnowledgeEntryList();
    });
    searchInput.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        searchInput.value = '';
        knowledgeState.search = '';
        renderKnowledgeEntryList();
      }
    });
  }

  const backBtn = document.getElementById('knowledge-back-btn');
  if (backBtn) backBtn.addEventListener('click', closeKnowledgeEditor);
  const editBtn = document.getElementById('knowledge-edit-btn');
  if (editBtn) editBtn.addEventListener('click', () => setKnowledgeEditMode(true));
  const saveBtn = document.getElementById('knowledge-save-btn');
  if (saveBtn) saveBtn.addEventListener('click', saveKnowledgeEntry);
  const favoriteBtn = document.getElementById('knowledge-favorite-btn');
  if (favoriteBtn) favoriteBtn.addEventListener('click', toggleKnowledgeFavorite);
  const deleteBtn = document.getElementById('knowledge-delete-btn');
  if (deleteBtn) deleteBtn.addEventListener('click', requestDeleteKnowledgeEntry);

  const editor = document.getElementById('knowledge-editor-panel');
  if (editor) {
    editor.addEventListener('keydown', event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
        event.preventDefault();
        saveKnowledgeEntry();
      }
    });
  }
}

// 供其他模块在配置恢复后刷新知识库界面
function refreshKnowledgeBase() {
  ensureKnowledgeData();
  renderKnowledgeSidebar();
  renderKnowledgePage();
}

// js/app.js
document.addEventListener('DOMContentLoaded', async () => {
  console.log('应用初始化...');

  // 显示加载提示
  const loadingElement = document.createElement('div');
  loadingElement.id = 'loading';
  loadingElement.textContent = '正在加载配置...';
  loadingElement.style.position = 'fixed';
  loadingElement.style.top = '50%';
  loadingElement.style.left = '50%';
  loadingElement.style.transform = 'translate(-50%, -50%)';
  loadingElement.style.fontSize = '18px';
  document.body.appendChild(loadingElement);

  try {
    // 初始化配置
    await loadConfig();

    // 首次渲染前应用启动页设置，确保左侧高亮与项目列表一致。
    currentCategoryId = AppConfig.settings?.initialSidebarView === 'recent' ? 'recent' : null;
    showFavoritesOnly = false;

    // 移除加载提示
    document.body.removeChild(loadingElement);

    // 渲染UI
    renderCategories();
    renderItems();
    initParticleOrb();
    initIntelOrb();
    initBuiltinOrb();
    initTitlebarFx();
    initPlutoTextRing();

    // 通知原生外壳：首屏已渲染完成，可以撤掉启动加载动画（Python 版无此接口，忽略即可）
    try {
      const readyBridge = window.pywebview && window.pywebview.api;
      if (readyBridge) {
        const ready = readyBridge.app_ready();
        if (ready && typeof ready.catch === 'function') ready.catch(() => {});
      }
    } catch (error) {
      // 忽略
    }

    // 标题栏系统资源监控（CPU / 内存）
    refreshSystemStats();
    setInterval(refreshSystemStats, 3000);
    updateDesktopBallUi(!!(AppConfig.settings && AppConfig.settings.desktopBall));

    // 后端会保证同一次应用进程最多执行一次自动体检。
    if (typeof runStartupDiagnosticsOnce === 'function') {
      setTimeout(() => runStartupDiagnosticsOnce(), 450);
    }

    // 设置事件监听
    setupCategoryEvents();
    setupItemEvents();
    if (typeof initKnowledgeBase === 'function') {
      initKnowledgeBase();
    }
    if (typeof initBuiltinWorkspace === 'function') {
      initBuiltinWorkspace();
    }

    // 设置确认模态框事件
    document.getElementById('confirm-ok-btn').addEventListener('click', async () => {
      try {
        if (currentItemId) {
          // 删除项目
          await deleteItem(currentItemId);
          showNotification('成功', '武器已删除', 'success');
        } else if (currentCategoryIdForEdit) {
          // 删除分类
          await deleteCategory(currentCategoryIdForEdit);
          showNotification('成功', '分类已删除', 'success');
        }
      } catch (error) {
        console.error('删除失败:', error);
        showNotification('错误', '删除失败: ' + error.message, 'error');
      }

      document.getElementById('confirm-modal').classList.add('hidden');
      currentItemId = null;
      currentCategoryIdForEdit = null;
    });

    document.getElementById('confirm-cancel-btn').addEventListener('click', () => {
      document.getElementById('confirm-modal').classList.add('hidden');
      currentItemId = null;
      currentCategoryIdForEdit = null;
    });

    // 导出功能
    document.getElementById('export-btn').addEventListener('click', async () => {
      try {
        const configJson = JSON.stringify(AppConfig, null, 2);
        const blob = new Blob([configJson], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'config.json';
        a.click();
        URL.revokeObjectURL(url);

        showNotification('成功', '配置已导出', 'success');
      } catch (error) {
        console.error('导出失败:', error);
        showNotification('错误', '导出失败: ' + error.message, 'error');
      }
    });

    // 导入功能
    document.getElementById('import-btn').addEventListener('click', async () => {
      // 创建并触发文件输入
      const input = document.createElement('input');
      input.type = 'file';
      input.accept = '.json';
      input.style.display = 'none';

      document.body.appendChild(input);

      input.onchange = async (e) => {
        const file = e.target.files[0];
        if (!file) return;

        try {
          const reader = new FileReader();
          reader.onload = async (event) => {
            try {
              const newConfig = JSON.parse(event.target.result);

              // 在覆盖当前内存配置之前完成结构校验；后端还会进行第二次校验。
              const isObject = value => value && typeof value === 'object' && !Array.isArray(value);
              if (!isObject(newConfig) ||
                  !Array.isArray(newConfig.items) ||
                  !Array.isArray(newConfig.categories) ||
                  (newConfig.settings !== undefined && !isObject(newConfig.settings)) ||
                  (newConfig.environment !== undefined && !isObject(newConfig.environment))) {
                throw new Error('无效的配置文件');
              }
              const migration = normalizeImportedConfig(newConfig);

              // 确认覆盖现有配置
              document.getElementById('confirm-title').textContent = '确认导入';
              const currentItems = (AppConfig.items || []).length;
              const incomingItems = (newConfig.items || []).length;
              const currentCategories = (AppConfig.categories || []).length;
              const incomingCategories = (newConfig.categories || []).length;
              document.getElementById('confirm-message').textContent =
                `当前 ${currentItems} 个武器/${currentCategories} 个分类，将替换为 ${incomingItems} 个武器/${incomingCategories} 个分类。导入前会自动备份当前配置。`;
              document.getElementById('confirm-ok-btn').textContent = '确认导入';
              document.getElementById('confirm-ok-btn').onclick = async () => {
                const previousConfig = AppConfig;
                try {
                  await window.api.createConfigBackup();
                  AppConfig = newConfig;
                  await saveConfig();
                  renderCategories();
                  renderItems(currentSearchTerm);
                  if (typeof refreshKnowledgeBase === 'function') refreshKnowledgeBase();
                  document.getElementById('confirm-modal').classList.add('hidden');
                  showNotification('成功', migration.corrections > 0
                    ? `配置已导入，并自动修正 ${migration.corrections} 个兼容字段`
                    : '配置已导入', 'success');
                } catch (error) {
                  AppConfig = previousConfig;
                  console.error('保存导入的配置失败:', error);
                  showNotification('错误', '保存配置失败: ' + error.message, 'error');
                }
              };
              document.getElementById('confirm-modal').classList.remove('hidden');
            } catch (parseError) {
              console.error('解析配置文件失败:', parseError);
              showNotification('错误', '解析配置文件失败: ' + parseError.message, 'error');
            }
          };
          reader.readAsText(file);
        } catch (error) {
          console.error('导入失败:', error);
          showNotification('错误', '导入失败: ' + error.message, 'error');
        }
      };

      input.click();
      document.body.removeChild(input);
    });

    // 打开设置模态框
    document.getElementById('settings-btn').addEventListener('click', async () => {
      openSettingsModal();
    });


  } catch (error) {
    console.error('应用初始化失败:', error);
    showNotification('错误', '应用初始化失败: ' + error.message, 'error');
    if (loadingElement.parentNode) {
      document.body.removeChild(loadingElement);
    }
  }
});



// 左侧身份图标：canvas 粒子球
function initParticleOrb() {
  const canvas = document.getElementById('particle-orb');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const size = canvas.width;
  const center = size / 2;
  const particles = [];
  for (let i = 0; i < 30; i++) {
    const ring = i % 3;
    particles.push({
      baseRadius: 12 + ring * 7 + (Math.random() - 0.5) * 3,
      angle: Math.random() * Math.PI * 2,
      speed: (0.35 + Math.random() * 0.6) * (ring % 2 ? -1 : 1),
      tilt: 0.55 + ring * 0.12,
      phase: Math.random() * Math.PI * 2
    });
  }
  const rings = [
    { r: 13, tilt: 0.55, alpha: 0.16 },
    { r: 20, tilt: 0.67, alpha: 0.11 },
    { r: 27, tilt: 0.79, alpha: 0.07 }
  ];
  let raf = 0;
  let last = performance.now();

  function frame(now) {
    const dt = Math.min(64, now - last) / 1000;
    last = now;
    ctx.clearRect(0, 0, size, size);
    ctx.save();
    ctx.translate(center, center);

    rings.forEach(ring => {
      ctx.beginPath();
      ctx.ellipse(0, 0, ring.r, ring.r * ring.tilt, -0.35, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(125, 211, 252, ${ring.alpha})`;
      ctx.lineWidth = 1;
      ctx.stroke();
    });

    particles.forEach(p => {
      p.angle += p.speed * dt;
      const depth = Math.sin(p.angle + p.phase);
      const r = p.baseRadius + depth * 2;
      const x = Math.cos(p.angle) * r;
      const y = Math.sin(p.angle) * r * p.tilt - Math.cos(p.angle) * 1.5;
      const alpha = 0.3 + (depth + 1) * 0.35;

      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(x, y);
      ctx.strokeStyle = `rgba(56, 189, 248, ${alpha * 0.12})`;
      ctx.lineWidth = 0.7;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(x, y, 1 + (depth + 1) * 0.8, 0, Math.PI * 2);
      ctx.fillStyle = depth > 0 ? `rgba(186, 230, 253, ${alpha})` : `rgba(56, 189, 248, ${alpha})`;
      ctx.shadowBlur = 6;
      ctx.shadowColor = 'rgba(56, 189, 248, 0.85)';
      ctx.fill();
      ctx.shadowBlur = 0;
    });

    const glow = ctx.createRadialGradient(0, 0, 0, 0, 0, 13);
    glow.addColorStop(0, 'rgba(255, 255, 255, 0.95)');
    glow.addColorStop(0.35, 'rgba(125, 211, 252, 0.75)');
    glow.addColorStop(1, 'rgba(56, 189, 248, 0)');
    ctx.beginPath();
    ctx.arc(0, 0, 13, 0, Math.PI * 2);
    ctx.fillStyle = glow;
    ctx.fill();
    ctx.beginPath();
    ctx.arc(0, 0, 2.4, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255, 255, 255, 0.95)';
    ctx.fill();

    ctx.restore();
    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    }
  }

  function stop() {
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }

  start();
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
}

// 左上身份图标（漏洞知识库）：琥珀六边形护盾 + 环绕尘埃粒子
function initIntelOrb() {
  const canvas = document.getElementById('particle-intel');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const size = canvas.width;
  const center = size / 2;
  const dust = [];
  for (let i = 0; i < 46; i++) {
    dust.push({
      radius: 7 + Math.random() * 24,
      angle: Math.random() * Math.PI * 2,
      speed: (0.2 + Math.random() * 0.55) * (i % 4 === 0 ? -1 : 1),
      size: 0.55 + Math.random() * 1.6,
      hue: 20 + Math.random() * 18,
      wobble: Math.random() * Math.PI * 2,
      wobbleSpeed: 0.8 + Math.random() * 1.6
    });
  }
  let raf = 0;
  let last = performance.now();
  let spin = 0;
  let sweep = 0;

  function hexagon(radius, rotation) {
    ctx.beginPath();
    for (let i = 0; i < 6; i++) {
      const angle = rotation + (i * Math.PI) / 3;
      const x = Math.cos(angle) * radius;
      const y = Math.sin(angle) * radius;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.closePath();
  }

  function frame(now) {
    const dt = Math.min(64, now - last) / 1000;
    last = now;
    ctx.clearRect(0, 0, size, size);

    spin += dt * 0.55;
    sweep += dt * 1.5;
    ctx.save();
    ctx.translate(center, center);

      // 雷达扫掠
      const wedge = ctx.createRadialGradient(0, 0, 2, 0, 0, 30);
      wedge.addColorStop(0, 'rgba(253, 186, 116, 0.34)');
      wedge.addColorStop(1, 'rgba(249, 115, 22, 0)');
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.arc(0, 0, 30, sweep, sweep + 0.7);
      ctx.closePath();
      ctx.fillStyle = wedge;
      ctx.fill();

      // 双层六边形护盾，反向旋转
      hexagon(25, spin);
      ctx.strokeStyle = 'rgba(251, 146, 60, 0.5)';
      ctx.lineWidth = 1;
      ctx.stroke();
      hexagon(17, -spin * 0.75 + Math.PI / 6);
      ctx.strokeStyle = 'rgba(253, 186, 116, 0.32)';
      ctx.stroke();

      // 环绕尘埃
      dust.forEach(p => {
        p.angle += p.speed * dt;
        p.wobble += p.wobbleSpeed * dt;
        const r = p.radius + Math.sin(p.wobble) * 1.8;
        const x = Math.cos(p.angle) * r;
        const y = Math.sin(p.angle) * r * 0.92;
        const depth = 0.35 + ((Math.sin(p.angle) + 1) / 2) * 0.5;

        ctx.beginPath();
        ctx.moveTo(x, y);
        ctx.lineTo(Math.cos(p.angle - p.speed * 0.22) * r, Math.sin(p.angle - p.speed * 0.22) * r * 0.92);
        ctx.strokeStyle = `hsla(${p.hue}, 95%, 72%, ${depth * 0.3})`;
        ctx.lineWidth = 0.55;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(x, y, p.size, 0, Math.PI * 2);
        ctx.fillStyle = `hsla(${p.hue}, 96%, ${62 + p.size * 8}%, ${depth})`;
        ctx.shadowBlur = 6;
        ctx.shadowColor = 'rgba(249, 115, 22, 0.9)';
        ctx.fill();
        ctx.shadowBlur = 0;
      });

      // 核心辉光
      const core = ctx.createRadialGradient(0, 0, 0, 0, 0, 8);
      core.addColorStop(0, 'rgba(255, 237, 213, 0.75)');
      core.addColorStop(1, 'rgba(249, 115, 22, 0)');
      ctx.beginPath();
      ctx.arc(0, 0, 8, 0, Math.PI * 2);
      ctx.fillStyle = core;
      ctx.fill();

      ctx.restore();

    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    }
  }

  function stop() {
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }

  start();
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
}

// 内置武器标签：紫色等离子反应堆 —— 反向旋转的八边形 + 三角线框、轨道火花与脉冲核心
function initBuiltinOrb() {
  const canvas = document.getElementById('particle-builtin');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const size = canvas.width;        // 72
  const center = size / 2;          // 36
  const sparks = [];
  for (let i = 0; i < 32; i++) {
    sparks.push({
      radius: 9 + Math.random() * 20,
      angle: Math.random() * Math.PI * 2,
      speed: (0.35 + Math.random() * 0.8) * (i % 3 === 0 ? -1 : 1),
      size: 0.6 + Math.random() * 1.5,
      hue: i % 2 === 0 ? 280 : 188,   // 紫 / 青 双色火花
      wobble: Math.random() * Math.PI * 2,
      wobbleSpeed: 0.6 + Math.random() * 1.4
    });
  }
  let raf = 0;
  let last = performance.now();
  let spin = 0;
  let pulse = 0;

  function polygon(sides, radius, rotation) {
    ctx.beginPath();
    for (let i = 0; i < sides; i++) {
      const a = rotation + (i * Math.PI * 2) / sides;
      const x = Math.cos(a) * radius;
      const y = Math.sin(a) * radius;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.closePath();
  }

  function frame(now) {
    const dt = Math.min(64, now - last) / 1000;
    last = now;
    ctx.clearRect(0, 0, size, size);
    spin += dt * 0.7;
    pulse += dt * 2.2;
    ctx.save();
    ctx.translate(center, center);

    // 外层八边形（紫色）顺时针
    polygon(8, 28, spin);
    ctx.strokeStyle = 'rgba(168, 85, 247, 0.55)';
    ctx.lineWidth = 1;
    ctx.shadowBlur = 8;
    ctx.shadowColor = 'rgba(168, 85, 247, 0.8)';
    ctx.stroke();
    ctx.shadowBlur = 0;

    // 内层三角形（青色）逆时针
    polygon(3, 18, -spin * 1.3 + Math.PI / 2);
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.5)';
    ctx.lineWidth = 1;
    ctx.shadowBlur = 8;
    ctx.shadowColor = 'rgba(34, 211, 238, 0.8)';
    ctx.stroke();
    ctx.shadowBlur = 0;

    // 轨道火花（带拖尾）
    sparks.forEach(p => {
      p.angle += p.speed * dt;
      p.wobble += p.wobbleSpeed * dt;
      const r = p.radius + Math.sin(p.wobble) * 2;
      const x = Math.cos(p.angle) * r;
      const y = Math.sin(p.angle) * r * 0.95;
      const depth = 0.3 + ((Math.sin(p.angle) + 1) / 2) * 0.6;

      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(Math.cos(p.angle - p.speed * 0.18) * r, Math.sin(p.angle - p.speed * 0.18) * r * 0.95);
      ctx.strokeStyle = `hsla(${p.hue}, 95%, 70%, ${depth * 0.28})`;
      ctx.lineWidth = 0.6;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(x, y, p.size, 0, Math.PI * 2);
      ctx.fillStyle = `hsla(${p.hue}, 96%, ${64 + p.size * 7}%, ${depth})`;
      ctx.shadowBlur = 6;
      ctx.shadowColor = p.hue === 280 ? 'rgba(217, 70, 239, 0.9)' : 'rgba(34, 211, 238, 0.9)';
      ctx.fill();
      ctx.shadowBlur = 0;
    });

    // 脉冲核心
    const coreR = 6 + Math.sin(pulse) * 1.6;
    const core = ctx.createRadialGradient(0, 0, 0, 0, 0, coreR + 5);
    core.addColorStop(0, 'rgba(255, 255, 255, 0.85)');
    core.addColorStop(0.35, 'rgba(217, 70, 239, 0.55)');
    core.addColorStop(1, 'rgba(168, 85, 247, 0)');
    ctx.beginPath();
    ctx.arc(0, 0, coreR + 5, 0, Math.PI * 2);
    ctx.fillStyle = core;
    ctx.fill();

    ctx.restore();
    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    }
  }
  function stop() {
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
  }

  start();
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
}

// 标题栏粒子层：缓慢漂移的星尘 + 周期性掠过的光迹
function initTitlebarFx() {
  const bar = document.getElementById('custom-titlebar');
  const canvas = document.getElementById('titlebar-fx');
  if (!bar || !canvas) return;
  const ctx = canvas.getContext('2d');
  let width = 0;
  let height = 0;
  const dust = [];
  const streaks = [];
  let streakTimer = 0;

  function seed() {
    dust.length = 0;
    const count = Math.max(24, Math.round(width / 28));
    for (let i = 0; i < count; i++) {
      dust.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: -(3 + Math.random() * 12),
        vy: (Math.random() - 0.5) * 3,
        r: 0.5 + Math.random() * 1.2,
        phase: Math.random() * Math.PI * 2,
        pulse: 1 + Math.random() * 2
      });
    }
  }

  function resize() {
    const rect = bar.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    width = Math.max(1, Math.round(rect.width));
    height = Math.max(1, Math.round(rect.height));
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    seed();
  }

  let raf = 0;
  let last = 0;

  function frame(now) {
    const dt = last ? Math.min(64, now - last) / 1000 : 0;
    last = now;
    ctx.clearRect(0, 0, width, height);

    // 星尘
    dust.forEach(p => {
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      p.phase += p.pulse * dt;
      if (p.x < -4) {
        p.x = width + 4;
        p.y = Math.random() * height;
      }
      if (p.y < -2) p.y = height + 2;
      if (p.y > height + 2) p.y = -2;
      const twinkle = 0.3 + ((Math.sin(p.phase) + 1) / 2) * 0.65;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(186, 230, 253, ${twinkle * 0.8})`;
      ctx.shadowBlur = 5;
      ctx.shadowColor = 'rgba(56, 189, 248, 0.9)';
      ctx.fill();
      ctx.shadowBlur = 0;
    });

    // 光迹
    streakTimer -= dt;
    if (streakTimer <= 0) {
      streakTimer = 2.2 + Math.random() * 2.6;
      streaks.push({ x: -80, y: 6 + Math.random() * (height - 12), vx: 260 + Math.random() * 220, life: 1 });
    }
    for (let i = streaks.length - 1; i >= 0; i--) {
      const s = streaks[i];
      s.x += s.vx * dt;
      s.life -= dt * 0.55;
      if (s.life <= 0 || s.x > width + 100) {
        streaks.splice(i, 1);
        continue;
      }
      const tail = 72 * s.life;
      const grad = ctx.createLinearGradient(s.x - tail, s.y, s.x, s.y);
      grad.addColorStop(0, 'rgba(56, 189, 248, 0)');
      grad.addColorStop(0.7, `rgba(125, 211, 252, ${0.35 * s.life})`);
      grad.addColorStop(1, `rgba(255, 255, 255, ${0.8 * s.life})`);
      ctx.beginPath();
      ctx.moveTo(s.x - tail, s.y);
      ctx.lineTo(s.x, s.y);
      ctx.strokeStyle = grad;
      ctx.lineWidth = 1.4;
      ctx.lineCap = 'round';
      ctx.stroke();
    }

    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (!raf) {
      last = 0;
      raf = requestAnimationFrame(frame);
    }
  }

  function stop() {
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }

  resize();
  window.addEventListener('resize', resize);
  start();
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
}

// 标题栏中央：XKSTYX 文字环绕星球横向转动（环球影城式）
function initPlutoTextRing() {
  const ring = document.getElementById('pluto-textring');
  if (!ring) return;

  const text = 'XKSTYX';
  const radius = 33;
  const bulge = 8;
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const spans = Array.from(text).map(char => {
    const span = document.createElement('span');
    span.textContent = char;
    ring.appendChild(span);
    return span;
  });

  let raf = 0;
  let last = 0;
  let angle = -Math.PI / 2;

  // 逐字计算位置：正面放大清晰，转到背面时缩小、变暗并被星球遮住
  function render() {
    spans.forEach((span, index) => {
      const a = angle + (index / spans.length) * Math.PI * 2;
      const depth = Math.cos(a);
      const x = Math.sin(a) * radius;
      const y = depth * bulge;
      const scale = 0.72 + 0.28 * ((depth + 1) / 2);
      const alpha = 0.3 + 0.7 * Math.pow((depth + 1) / 2, 1.2);
      span.style.transform = `translate(-50%, -50%) translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0) scale(${scale.toFixed(3)})`;
      span.style.opacity = alpha.toFixed(3);
      span.style.zIndex = depth >= 0 ? '6' : '1';
    });
  }

  function frame(now) {
    const dt = last ? Math.min(64, now - last) / 1000 : 0;
    last = now;
    angle -= dt * 0.55;
    render();
    raf = requestAnimationFrame(frame);
  }

  function start() {
    if (!raf) {
      last = 0;
      raf = requestAnimationFrame(frame);
    }
  }

  function stop() {
    if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }

  render();
  if (reduceMotion) return;
  start();
  document.addEventListener('visibilitychange', () => (document.hidden ? stop() : start()));
}

// 刷新标题栏 CPU / 内存占用
async function refreshSystemStats() {
  try {
    const stats = await window.api.getSystemStats();
    if (!stats) return;
    const cpu = document.getElementById('sys-cpu');
    const mem = document.getElementById('sys-mem');
    if (cpu) cpu.textContent = `${stats.cpu}%`;
    if (mem) mem.textContent = `${stats.mem}%`;
    const box = document.getElementById('sys-stat-box');
    if (box && stats.totalGb) {
      box.title = `CPU ${stats.cpu}% · 内存 ${stats.usedGb}/${stats.totalGb} GB (${stats.mem}%)`;
    }
    const ip = document.getElementById('local-ip');
    if (ip && stats.ip) ip.textContent = stats.ip;
    const publicIp = document.getElementById('public-ip');
    if (publicIp) publicIp.textContent = stats.publicIp || '--';
  } catch (error) {
    // 统计失败不影响界面
  }
}

// 渲染 Java 环境列表
function renderJavaEnvironments(environments) {
  const listContainer = document.getElementById('java-environments-list');
  const noEnvironmentsText = document.getElementById('no-java-environments');
  const defaultJavaEnvId = AppConfig.environment.defaultJavaEnvironmentId || '';
  
  listContainer.innerHTML = '';
  
  if (environments && environments.length > 0) {
    noEnvironmentsText.classList.add('hidden');
    
    environments.forEach(env => {
      const envItem = document.createElement('div');
      envItem.className = 'java-environment-item border border-light-2 rounded-lg p-3 flex flex-col space-y-2';
      envItem.dataset.id = env.id || Date.now().toString();
      
      const topRow = document.createElement('div');
      topRow.className = 'flex justify-between items-center';
      
      const envName = document.createElement('input');
      envName.className = 'java-env-name w-40 px-2 py-1 border border-light-2 rounded-lg focus:outline-none focus:ring-2 focus:ring-primary/50 focus:border-primary transition-custom';
      envName.value = env.name;
      envName.placeholder = '环境名称（例如：Java 8, Java 11）';
      
      const actionsContainer = document.createElement('div');
      actionsContainer.className = 'flex items-center space-x-2';
      
      // 添加默认环境切换
      const defaultToggle = document.createElement('div');
      defaultToggle.className = 'theme-toggle relative inline-block w-11 h-6 rounded-full transition-all duration-300 cursor-pointer mx-0';
      if (env.id === defaultJavaEnvId) {
        defaultToggle.classList.add('active');
      }
      
      const defaultKnob = document.createElement('div');
      defaultKnob.className = 'theme-toggle-knob absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full transition-transform duration-300 transform translate-x-0 flex items-center justify-center shadow-md';
      if (env.id === defaultJavaEnvId) {
        defaultKnob.style.transform = 'translateX(20px)';
      }
      
      defaultToggle.appendChild(defaultKnob);
      
      defaultToggle.addEventListener('click', async function() {
        // 取消其他环境的默认状态
        document.querySelectorAll('.java-environment-item .theme-toggle').forEach(toggle => {
          if (toggle !== this) {
            toggle.classList.remove('active');
            const knob = toggle.querySelector('.theme-toggle-knob');
            if (knob) {
              knob.style.transform = 'translateX(0)';
            }
          }
        });
        
        // 激活当前环境
        this.classList.add('active');
        const knob = this.querySelector('.theme-toggle-knob');
        if (knob) {
          knob.style.transform = 'translateX(20px)';
        }
        
        // 更新默认环境配置
        const envId = envItem.dataset.id;
        AppConfig.environment.defaultJavaEnvironmentId = envId;
        
        // 保存配置
        try {
          await saveConfig();
        } catch (error) {
          console.error('保存默认环境配置失败:', error);
        }
      });
      
      const defaultLabel = document.createElement('span');
      defaultLabel.className = 'ml-2 text-xs text-light-3';
      defaultLabel.textContent = '默认';
      
      actionsContainer.appendChild(defaultToggle);
      actionsContainer.appendChild(defaultLabel);
      
      const deleteBtn = document.createElement('button');
      deleteBtn.className = 'ml-2 px-2 py-1 border border-light-2 rounded-lg text-danger hover:bg-danger/10 transition-custom';
      deleteBtn.innerHTML = '<i class="fas fa-trash-alt" style="color: var(--danger-color, #FF4D4F)"></i>';
      deleteBtn.onclick = function() {
        // 显示确认对话框
        document.getElementById('confirm-title').textContent = '确认删除';
        document.getElementById('confirm-message').textContent = '你确定要删除这个 Java 环境吗？';
        
        // 设置确认按钮的回调
        document.getElementById('confirm-ok-btn').onclick = function() {
          envItem.remove();
          // 检查是否还有环境
          if (document.querySelectorAll('.java-environment-item').length === 0) {
            noEnvironmentsText.classList.remove('hidden');
          }
          // 关闭对话框
          document.getElementById('confirm-modal').classList.add('hidden');
        };
        
        // 显示对话框
        document.getElementById('confirm-modal').classList.remove('hidden');
      };
      
      actionsContainer.appendChild(deleteBtn);
      topRow.appendChild(envName);
      topRow.appendChild(actionsContainer);
      
      const bottomRow = document.createElement('div');
      bottomRow.className = 'flex space-x-2';
      
      const envPath = document.createElement('input');
      envPath.className = 'java-env-path flex-grow px-3 py-2 border border-light-2 rounded-lg focus:outline-none focus:ring-2 focus:ring-primary/50 focus:border-primary transition-custom';
      envPath.value = env.path;
      envPath.placeholder = 'Java 可执行文件路径';
      
      const browseBtn = document.createElement('button');
      browseBtn.className = 'px-3 py-2 border border-light-2 rounded-lg hover:bg-light-1 transition-custom';
      browseBtn.innerHTML = '<i class="fas fa-folder-open"></i>';
      browseBtn.onclick = function() {
        browseJavaEnvPath(envPath);
      };
      
      bottomRow.appendChild(envPath);
      bottomRow.appendChild(browseBtn);
      
      envItem.appendChild(topRow);
      envItem.appendChild(bottomRow);
      listContainer.appendChild(envItem);
    });
  } else {
    noEnvironmentsText.classList.remove('hidden');
  }
}

// 添加 Java 环境
function addJavaEnvironment() {
  const listContainer = document.getElementById('java-environments-list');
  const noEnvironmentsText = document.getElementById('no-java-environments');
  
  const envItem = document.createElement('div');
  envItem.className = 'java-environment-item border border-light-2 rounded-lg p-3 flex flex-col space-y-2';
  envItem.dataset.id = Date.now().toString();
  
  const topRow = document.createElement('div');
  topRow.className = 'flex justify-between items-center';
  
  const envName = document.createElement('input');
  envName.className = 'java-env-name w-40 px-2 py-1 border border-light-2 rounded-lg focus:outline-none focus:ring-2 focus:ring-primary/50 focus:border-primary transition-custom';
  envName.placeholder = '环境名称（例如：Java 8, Java 11）';
  
  const actionsContainer = document.createElement('div');
  actionsContainer.className = 'flex items-center space-x-2';
  
  // 添加默认环境切换
      const defaultToggle = document.createElement('div');
      defaultToggle.className = 'theme-toggle relative inline-block w-11 h-6 rounded-full transition-all duration-300 cursor-pointer mx-0';
      
      // 检查是否是第一个Java环境，如果是则设为默认
      const existingEnvironments = document.querySelectorAll('.java-environment-item');
      const isFirstEnvironment = existingEnvironments.length === 0;
      
      if (isFirstEnvironment) {
        defaultToggle.classList.add('active');
      }
      
      const defaultKnob = document.createElement('div');
      defaultKnob.className = 'theme-toggle-knob absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full transition-transform duration-300 transform translate-x-0 flex items-center justify-center shadow-md';
      if (isFirstEnvironment) {
        defaultKnob.style.transform = 'translateX(20px)';
      }
      
      defaultToggle.appendChild(defaultKnob);
      
      defaultToggle.addEventListener('click', async function() {
        // 取消其他环境的默认状态
        document.querySelectorAll('.java-environment-item .theme-toggle').forEach(toggle => {
          if (toggle !== this) {
            toggle.classList.remove('active');
            const knob = toggle.querySelector('.theme-toggle-knob');
            if (knob) {
              knob.style.transform = 'translateX(0)';
            }
          }
        });
        
        // 激活当前环境
        this.classList.add('active');
        const knob = this.querySelector('.theme-toggle-knob');
        if (knob) {
          knob.style.transform = 'translateX(20px)';
        }
        
        // 更新默认环境配置
        const envId = envItem.dataset.id;
        AppConfig.environment.defaultJavaEnvironmentId = envId;
        
        // 保存配置
        try {
          await saveConfig();
        } catch (error) {
          console.error('保存默认环境配置失败:', error);
        }
      });
  
  const defaultLabel = document.createElement('span');
  defaultLabel.className = 'ml-2 text-xs text-light-3';
  defaultLabel.textContent = '默认';
  
  actionsContainer.appendChild(defaultToggle);
  actionsContainer.appendChild(defaultLabel);
  
  const deleteBtn = document.createElement('button');
  deleteBtn.className = 'ml-2 px-2 py-1 border border-light-2 rounded-lg text-danger hover:bg-danger/10 transition-custom';
  deleteBtn.innerHTML = '<i class="fas fa-trash-alt" style="color: var(--danger-color, #FF4D4F)"></i>';
  deleteBtn.onclick = function() {
    envItem.remove();
    // 检查是否还有环境
    if (document.querySelectorAll('.java-environment-item').length === 0) {
      noEnvironmentsText.classList.remove('hidden');
    }
  };
  
  actionsContainer.appendChild(deleteBtn);
  topRow.appendChild(envName);
  topRow.appendChild(actionsContainer);
  
  const bottomRow = document.createElement('div');
  bottomRow.className = 'flex space-x-2';
  
  const envPath = document.createElement('input');
  envPath.className = 'java-env-path flex-grow px-3 py-2 border border-light-2 rounded-lg focus:outline-none focus:ring-2 focus:ring-primary/50 focus:border-primary transition-custom';
  envPath.placeholder = 'Java 可执行文件路径';
  
  const browseBtn = document.createElement('button');
  browseBtn.className = 'px-3 py-2 border border-light-2 rounded-lg hover:bg-light-1 transition-custom';
  browseBtn.innerHTML = '<i class="fas fa-folder-open"></i>';
  browseBtn.onclick = function() {
    browseJavaEnvPath(envPath);
  };
  
  bottomRow.appendChild(envPath);
  bottomRow.appendChild(browseBtn);
  
  envItem.appendChild(topRow);
  envItem.appendChild(bottomRow);
  listContainer.appendChild(envItem);
  
  // 隐藏无环境提示
  noEnvironmentsText.classList.add('hidden');
  
  // 聚焦到新环境的名称输入框
  setTimeout(() => {
    envName.focus();
  }, 100);
}

// 浏览 Java 环境路径
async function browseJavaEnvPath(inputElement) {
  try {
    const path = await window.api.browsePath('folder');
    if (path) {
      inputElement.value = path;
    }
  } catch (error) {
    console.error('浏览路径失败:', error);
    showNotification('错误', '浏览路径失败: ' + error.message, 'error');
  }
}

let portablePathInfo = null;

function renderToolsRootHelp() {
  const input = document.getElementById('tools-root');
  const help = document.getElementById('tools-root-help');
  if (!input || !help) return;
  const configured = input.value.trim();
  if (configured) {
    help.textContent = `手动指定：${configured}；保存后 \${TOOLS_ROOT} 将解析到此目录`;
    return;
  }
  const automatic = portablePathInfo?.automaticToolsRoot || portablePathInfo?.toolsRoot || '';
  help.textContent = automatic
    ? `自动检测：${automatic}`
    : '留空后将根据 HackLauncher.exe 的位置自动检测同级 Tools 目录';
}

async function browseToolsRoot() {
  try {
    const path = await window.api.browsePath('folder');
    if (path) {
      document.getElementById('tools-root').value = path;
      renderToolsRootHelp();
    }
  } catch (error) {
    showNotification('错误', '浏览武器根目录失败: ' + (error?.message || String(error)), 'error');
  }
}

function resetToolsRoot() {
  document.getElementById('tools-root').value = '';
  renderToolsRootHelp();
}

// 打开设置模态框
async function openSettingsModal() {
  try {
    // 从主进程获取最新的环境配置
    const [envConfig, pathInfo] = await Promise.all([
      window.api.getEnvironment(),
      window.api.getPortablePathInfo()
    ]);
    portablePathInfo = pathInfo;
    
    // 更新界面
    document.getElementById('python-path').value = envConfig.python || '';
    document.getElementById('tools-root').value = envConfig.toolsRoot || '';
    renderToolsRootHelp();
    
    // 渲染 Java 环境列表
    renderJavaEnvironments(envConfig.javaEnvironments || []);

    // 刷新 MCP 服务状态
    void loadMcpStatus();
    
    // 同时更新AppConfig，确保数据一致性
    AppConfig.environment = envConfig;
    
    // 加载窗口设置
    const closeBehavior = AppConfig.settings.closeBehavior || 'ask';
    const autoMinimize = AppConfig.settings.autoMinimizeAfterRun || false;
    const initialSidebarView = AppConfig.settings.initialSidebarView === 'recent' ? 'recent' : 'all';
    const showWindowHotkey = AppConfig.settings.showWindowHotkey || 'Ctrl+Shift+H';
    const notificationLevel = AppConfig.settings.notificationLevel || 'all';
    const autoDiagnosticsOnStartup = AppConfig.settings.autoDiagnosticsOnStartup !== false;
    
    // 更新关闭行为单选按钮
    document.querySelectorAll('input[name="close-behavior"]').forEach(radio => {
      radio.checked = radio.value === closeBehavior;
    });
    
    // 更新自动最小化复选框
    document.getElementById('auto-minimize').checked = autoMinimize;
    document.getElementById('initial-sidebar-view').value = initialSidebarView;
    document.getElementById('show-window-hotkey').value = showWindowHotkey;
    document.getElementById('notification-level').value = notificationLevel;
    document.getElementById('auto-diagnostics-startup').checked = autoDiagnosticsOnStartup;
    await refreshCurrentWindowSize();
    
    document.getElementById('settings-modal').classList.remove('hidden');
  } catch (error) {
    console.error('获取环境配置失败:', error);
    showNotification('错误', '获取环境配置失败: ' + error.message, 'error');
  }
}

// 关闭设置模态框
function closeSettingsModal() {
  document.getElementById('settings-modal').classList.add('hidden');
}

async function refreshCurrentWindowSize() {
  const label = document.getElementById('current-window-size');
  if (!label) return;
  try {
    const size = await window.api.getCurrentWindowSize();
    label.textContent = `${size.width} × ${size.height}`;
  } catch (_) {
    label.textContent = '读取失败';
  }
}

async function saveCurrentWindowSize() {
  const button = document.getElementById('save-current-window-size');
  try {
    button.disabled = true;
    const size = await window.api.saveCurrentWindowSize();
    AppConfig.settings = AppConfig.settings || {};
    AppConfig.settings.initialWindowWidth = size.width;
    AppConfig.settings.initialWindowHeight = size.height;
    document.getElementById('current-window-size').textContent = `${size.width} × ${size.height}`;
    showNotification('成功', `已将 ${size.width} × ${size.height} 保存为初始窗口大小`, 'success');
  } catch (error) {
    showNotification('错误', '保存窗口大小失败: ' + (error?.message || String(error)), 'error');
  } finally {
    button.disabled = false;
  }
}

// 保存设置
async function saveSettings() {
  try {
    // 收集 Java 环境配置
    const javaEnvironments = [];
    let defaultJavaEnvironmentId = '';
    
    document.querySelectorAll('.java-environment-item').forEach((item, index) => {
        const name = item.querySelector('.java-env-name').value.trim();
        const path = item.querySelector('.java-env-path').value.trim();
        const defaultToggle = item.querySelector('.theme-toggle');
        const isDefault = defaultToggle.classList.contains('active');
        
        if (name && path) {
          javaEnvironments.push({
            id: item.dataset.id,
            name: name,
            path: path
          });
          
          // 检查是否为默认环境
          if (isDefault) {
            defaultJavaEnvironmentId = item.dataset.id;
          }
        }
      });

    const envConfig = {
      toolsRoot: document.getElementById('tools-root').value.trim(),
      python: document.getElementById('python-path').value.trim(),
      javaEnvironments: javaEnvironments,
      defaultJavaEnvironmentId: defaultJavaEnvironmentId,
      customPaths: []
    };

    // 更新主进程中的环境配置
    await window.api.saveEnvironment(envConfig);
    
    // 同步更新AppConfig中的环境配置
    AppConfig.environment = envConfig;
    if (typeof refreshEnvironmentHealth === 'function') refreshEnvironmentHealth();
    
    // 确保设置对象存在
    AppConfig.settings = AppConfig.settings || {};
    AppConfig.settings.themeColor = AppConfig.settings.themeColor || '#165DFF';
    
    // 保存窗口设置
    const selectedCloseBehavior = document.querySelector('input[name="close-behavior"]:checked').value;
    const autoMinimize = document.getElementById('auto-minimize').checked;
    const requestedHotkey = document.getElementById('show-window-hotkey').value.trim() || 'Ctrl+Shift+H';
    const registeredHotkey = await window.api.updateShowWindowHotkey(requestedHotkey);
    
    AppConfig.settings.closeBehavior = selectedCloseBehavior;
    AppConfig.settings.autoMinimizeAfterRun = autoMinimize;
    AppConfig.settings.initialSidebarView = document.getElementById('initial-sidebar-view').value === 'recent' ? 'recent' : 'all';
    AppConfig.settings.showWindowHotkey = registeredHotkey;
    AppConfig.settings.notificationLevel = document.getElementById('notification-level').value || 'all';
    AppConfig.settings.autoDiagnosticsOnStartup = document.getElementById('auto-diagnostics-startup').checked;
    
    // 保存完整配置
    await saveConfig();
    
    showNotification('成功', '设置已保存', 'success');
    closeSettingsModal();
  } catch (error) {
    console.error('保存设置失败:', error);
    const message = error?.message || String(error);
    showNotification('错误', '保存设置失败: ' + message, 'error');
  }
}

function hotkeyFromKeyboardEvent(event) {
  const modifiers = [];
  if (event.ctrlKey) modifiers.push('Ctrl');
  if (event.altKey) modifiers.push('Alt');
  if (event.shiftKey) modifiers.push('Shift');
  if (event.metaKey) modifiers.push('Win');

  let key = '';
  if (/^Key[A-Z]$/.test(event.code)) key = event.code.slice(3);
  else if (/^Digit[0-9]$/.test(event.code)) key = event.code.slice(5);
  else if (/^F(?:[1-9]|1[0-9]|2[0-4])$/.test(event.key.toUpperCase())) key = event.key.toUpperCase();

  if (!key) return { error: '仅支持 A-Z、0-9 和 F1-F24 作为主按键' };
  if (!modifiers.length) return { error: '请至少同时按下 Ctrl、Alt、Shift 或 Win' };
  return { value: [...modifiers, key].join('+') };
}

function setupShowWindowHotkeyInput() {
  const input = document.getElementById('show-window-hotkey');
  const resetButton = document.getElementById('reset-show-window-hotkey');
  const help = document.getElementById('show-window-hotkey-help');
  if (!input || !resetButton || !help) return;

  input.addEventListener('keydown', event => {
    event.preventDefault();
    event.stopPropagation();
    if (['Control', 'Alt', 'Shift', 'Meta'].includes(event.key)) {
      help.innerHTML = '<i class="fas fa-keyboard"></i> 继续按下一个字母、数字或功能键';
      help.classList.remove('error');
      return;
    }
    const result = hotkeyFromKeyboardEvent(event);
    if (result.error) {
      help.innerHTML = `<i class="fas fa-exclamation-circle"></i> ${result.error}`;
      help.classList.add('error');
      return;
    }
    input.value = result.value;
    help.innerHTML = '<i class="fas fa-check-circle"></i> 新快捷键将在保存设置后生效';
    help.classList.remove('error');
  });

  input.addEventListener('focus', () => {
    help.innerHTML = '<i class="fas fa-keyboard"></i> 请按下新的组合键';
    help.classList.remove('error');
  });
  resetButton.addEventListener('click', () => {
    input.value = 'Ctrl+Shift+H';
    help.innerHTML = '<i class="fas fa-undo"></i> 已恢复默认，保存设置后生效';
    help.classList.remove('error');
  });
}

// 浏览文件路径
async function browsePath(type) {
  try {
    const path = await window.api.browsePath(type);
    if (path) {
      const pythonPathInput = document.getElementById('python-path');
      const javaPathInput = document.getElementById('java-path');
      
      if (pythonPathInput && pythonPathInput === document.activeElement?.parentElement?.querySelector('input')) {
        pythonPathInput.value = path;
      } else if (javaPathInput && javaPathInput === document.activeElement?.parentElement?.querySelector('input')) {
        javaPathInput.value = path;
      } else if (pythonPathInput) {
        pythonPathInput.value = path;
      } else if (javaPathInput) {
        javaPathInput.value = path;
      }
    }
  } catch (error) {
    console.error('浏览路径失败:', error);
    showNotification('错误', '浏览路径失败: ' + error.message, 'error');
  }
}

// 浏览项目命令/路径
async function browseItemPath() {
  try {
    const itemTypeSelect = document.getElementById('item-type');
    const isFolder = itemTypeSelect && itemTypeSelect.value === 'folder';
    
    const path = await window.api.browsePath(isFolder ? 'folder' : 'file');
    if (path) {
      if (itemTypeSelect && itemTypeSelect.value === 'command') {
        const textarea = document.getElementById('item-command-textarea');
        if (textarea) textarea.value = path;
      } else {
        const input = document.getElementById('item-command-input');
        if (input) input.value = path;
        
        // 如果是应用程序类型且路径是可执行文件，自动获取图标
        if (itemTypeSelect && itemTypeSelect.value === 'application' && path.toLowerCase().endsWith('.exe')) {
          await autoGetExeIcon(path);
        }
      }
    }
  } catch (error) {
    console.error('浏览路径失败:', error);
    showNotification('错误', '浏览路径失败: ' + error.message, 'error');
  }
}

// 自动获取并设置 EXE 文件图标
async function autoGetExeIcon(exePath) {
  try {
    // 获取 EXE 图标
    const iconBase64 = await window.api.getExeIcon(exePath);
    
    if (iconBase64) {
      // 切换到图片图标类型
      switchIconType('image');
      
      // 设置图片预览和路径
      document.getElementById('icon-image-preview').src = iconBase64;
      document.getElementById('icon-image-preview-container').classList.remove('hidden');
      document.getElementById('icon-image-placeholder').classList.add('hidden');
      document.getElementById('item-image-path').value = iconBase64;
      
      // 显示成功提示
      showNotification('成功', '已自动获取应用程序图标', 'success');
    }
  } catch (error) {
    console.error('获取 EXE 图标失败:', error);
    // 不显示错误提示，避免干扰用户
  }
}

// 切换图标类型
function switchIconType(type) {
  const faSection = document.getElementById('fa-icon-section');
  const imageSection = document.getElementById('image-icon-section');
  const faBtn = document.getElementById('icon-type-fa');
  const imageBtn = document.getElementById('icon-type-image');
  const faHelp = document.getElementById('fa-icon-help');
  const imageHelp = document.getElementById('image-icon-help');
  
  const themeColor = getComputedStyle(document.documentElement).getPropertyValue('--theme-color').trim() || '#165DFF';
  
  if (type === 'fa') {
    faSection.classList.remove('hidden');
    imageSection.classList.add('hidden');
    
    faBtn.className = 'flex-1 px-3 py-1.5 text-sm rounded-lg transition-custom';
    faBtn.style.backgroundColor = themeColor;
    faBtn.style.borderColor = themeColor;
    faBtn.style.color = '#ffffff';
    
    imageBtn.className = 'flex-1 px-3 py-1.5 text-sm rounded-lg border transition-custom custom-hover';
    imageBtn.style.backgroundColor = '';
    imageBtn.style.borderColor = '';
    imageBtn.style.color = '';
    
    faHelp.classList.remove('hidden');
    imageHelp.classList.add('hidden');
  } else {
    faSection.classList.add('hidden');
    imageSection.classList.remove('hidden');
    
    imageBtn.className = 'flex-1 px-3 py-1.5 text-sm rounded-lg transition-custom';
    imageBtn.style.backgroundColor = themeColor;
    imageBtn.style.borderColor = themeColor;
    imageBtn.style.color = '#ffffff';
    
    faBtn.className = 'flex-1 px-3 py-1.5 text-sm rounded-lg border transition-custom custom-hover';
    faBtn.style.backgroundColor = '';
    faBtn.style.borderColor = '';
    faBtn.style.color = '';
    
    faHelp.classList.add('hidden');
    imageHelp.classList.remove('hidden');
  }
}

// 处理图标图片上传
function handleIconImageUpload(event) {
  const file = event.target.files[0];
  if (!file) return;
  
  // 验证文件类型
  const validTypes = ['image/png', 'image/jpeg', 'image/svg+xml', 'image/gif', 'image/x-icon'];
  if (!validTypes.includes(file.type)) {
    showNotification('错误', '仅支持 PNG、JPG、SVG、GIF、ICO 格式', 'error');
    return;
  }
  
  // 验证文件大小 (最大 1MB)
  if (file.size > 1024 * 1024) {
    showNotification('错误', '图片大小不能超过 1MB', 'error');
    return;
  }
  
  const reader = new FileReader();
  reader.onload = function(e) {
    const result = e.target.result;
    
    // 显示预览
    document.getElementById('icon-image-preview').src = result;
    document.getElementById('icon-image-preview-container').classList.remove('hidden');
    document.getElementById('icon-image-placeholder').classList.add('hidden');
    
    // 存储图片数据（Base64）
    document.getElementById('item-image-path').value = result;
  };
  reader.readAsDataURL(file);
}

// 移除图标图片
function removeIconImage() {
  document.getElementById('icon-image-preview').src = '';
  document.getElementById('icon-image-preview-container').classList.add('hidden');
  document.getElementById('icon-image-placeholder').classList.remove('hidden');
  document.getElementById('item-image-path').value = '';
  document.getElementById('icon-image-input').value = '';
}

// 初始化图片上传拖拽功能
function initImageDropzone() {
  const dropzone = document.getElementById('icon-image-dropzone');
  if (!dropzone) return;
  
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropzone.classList.add('dragover');
  });
  
  dropzone.addEventListener('dragleave', (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropzone.classList.remove('dragover');
  });
  
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    e.stopPropagation();
    dropzone.classList.remove('dragover');
    
    const files = e.dataTransfer.files;
    if (files.length > 0) {
      const input = document.getElementById('icon-image-input');
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(files[0]);
      input.files = dataTransfer.files;
      
      // 触发 change 事件
      const event = new Event('change', { bubbles: true });
      input.dispatchEvent(event);
    }
  });
}

// 页面加载完成后初始化拖拽功能和关闭确认事件
document.addEventListener('DOMContentLoaded', () => {
  setTimeout(initImageDropzone, 100);
  setupShowWindowHotkeyInput();
  document.getElementById('save-current-window-size')?.addEventListener('click', saveCurrentWindowSize);
  
  // 设置关闭确认弹窗事件监听
  window.api.onCloseConfirm(() => {
    const minimizeChoice = document.getElementById('close-minimize-choice');
    if (minimizeChoice) minimizeChoice.checked = false;
    syncCloseConfirmAction();
    document.getElementById('close-confirm-modal').classList.remove('hidden');
  });
  
  // 取消按钮点击事件
  document.getElementById('close-confirm-cancel').addEventListener('click', () => {
    document.getElementById('close-confirm-modal').classList.add('hidden');
  });

  // 勾选“最小化至悬浮球”时切换主按钮文案与样式，去掉独立的最小化按钮
  document.getElementById('close-minimize-choice')?.addEventListener('change', syncCloseConfirmAction);
  
  // 主按钮：默认退出程序，勾选后改为最小化至悬浮球
  document.getElementById('close-confirm-quit').addEventListener('click', () => {
    document.getElementById('close-confirm-modal').classList.add('hidden');
    const minimize = document.getElementById('close-minimize-choice')?.checked;
    if (minimize) {
      window.api.confirmMinimize();
    } else {
      window.api.confirmQuit();
    }
  });

  // 个性化：字体大小 / 图标大小 / 元素间距
  document.querySelectorAll('[data-personalize] button').forEach(button => {
    button.addEventListener('click', () => {
      const group = button.parentElement;
      if (!group) return;
      setPersonalization(group.dataset.personalize, button.dataset.value);
    });
  });
  
  // 自定义标题栏按钮事件处理
  setupTitleBarEvents();
});

// 关闭确认弹窗的主按钮随“最小化至悬浮球”勾选状态切换文案与样式
function syncCloseConfirmAction() {
  const minimize = !!document.getElementById('close-minimize-choice')?.checked;
  const button = document.getElementById('close-confirm-quit');
  if (!button) return;
  button.textContent = minimize ? '最小化至悬浮球' : '退出程序';
  button.className = minimize
    ? 'px-6 py-2 border border-light-2 rounded-lg hover:bg-light-1 transition-custom'
    : 'px-6 py-2 bg-danger text-white rounded-lg hover:bg-danger/90 transition-custom';
}

// 设置自定义标题栏事件
function setupTitleBarEvents() {
  // 最小化按钮
  const minimizeBtn = document.getElementById('minimize-btn');
  if (minimizeBtn) {
    minimizeBtn.addEventListener('click', () => {
      window.api.minimizeWindow();
    });
  }
  
  // 最大化/恢复按钮
  const maximizeBtn = document.getElementById('maximize-btn');
  if (maximizeBtn) {
    maximizeBtn.addEventListener('click', () => {
      window.api.toggleMaximizeWindow();
    });
  }
  
  // 关闭按钮
  const closeBtn = document.getElementById('close-btn');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      // 发送消息给渲染进程，显示自定义关闭确认弹窗
      window.api.showCloseConfirm();
    });
  }
  

}

// ===== MCP 服务开关 =====
function updateMcpUi(status) {
  const toggle = document.getElementById('mcp-enabled');
  const dot = document.getElementById('mcp-status-dot');
  const text = document.getElementById('mcp-status-text');
  const endpoint = document.getElementById('mcp-endpoint');
  if (!toggle || !text) return;

  toggle.checked = !!(status && status.enabled);
  if (endpoint && status && status.url) {
    endpoint.textContent = status.url;
  }
  const running = !!(status && status.running);
  if (dot) dot.classList.toggle('active', running);
  if (running) {
    text.textContent = `运行中 · 端口 ${status.port}`;
  } else if (status && status.enabled) {
    text.textContent = '已启用，服务未运行';
  } else {
    text.textContent = '未启动';
  }

  // 工作区顶部状态块：运行中黄灯，客户端连接成功后绿灯
  const health = document.getElementById('mcp-health');
  const healthText = document.getElementById('mcp-health-text');
  const connected = running && !!(status && status.connected);
  const pending = running && !connected;
  if (health) {
    health.classList.toggle('active', connected);
    health.classList.toggle('pending', pending);
  }
  if (healthText) {
    if (connected) healthText.textContent = `已连接 · ${status.port}`;
    else if (pending) healthText.textContent = `运行中 · ${status.port}`;
    else if (status && status.enabled) healthText.textContent = '已启用未运行';
    else healthText.textContent = '未开启';
  }
}

async function loadMcpStatus() {
  try {
    const status = await window.api.getMcpStatus();
    updateMcpUi(status);
  } catch (error) {
    console.warn('读取 MCP 状态失败', error);
  }
}

// 桌面悬浮球点击后回到“工具资产总览”
window.__hlShowToolsPanel = function () {
  currentCategoryId = null;
  showFavoritesOnly = false;
  if (typeof renderCategories === 'function') renderCategories();
  if (typeof renderItems === 'function') renderItems('');
  // 从悬浮球唤回时同步“桌面悬浮球”标签状态
  window.api.getConfig().then(config => {
    if (!config || !config.settings) return;
    AppConfig.settings = config.settings;
    updateDesktopBallUi(!!config.settings.desktopBall);
  }).catch(() => {});
};

function updateDesktopBallUi(enabled) {
  const box = document.getElementById('desktop-ball-health');
  const text = document.getElementById('desktop-ball-text');
  if (text) text.textContent = enabled ? '已开启' : '未开启';
  if (box) box.classList.toggle('active', !!enabled);
}

async function toggleDesktopBall() {
  const box = document.getElementById('desktop-ball-health');
  const next = !(AppConfig.settings && AppConfig.settings.desktopBall);
  if (box) box.style.pointerEvents = 'none';
  try {
    const enabled = await window.api.setDesktopBall(next);
    AppConfig.settings = AppConfig.settings || {};
    AppConfig.settings.desktopBall = !!enabled;
    updateDesktopBallUi(enabled);
    showNotification('成功', enabled ? '桌面悬浮球已开启，点击悬浮球可切换到武器面板' : '桌面悬浮球已关闭', 'success');
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    showNotification('错误', '桌面悬浮球操作失败：' + message, 'error');
  } finally {
    if (box) box.style.pointerEvents = '';
  }
}

async function toggleMcpService(enabled) {
  const toggle = document.getElementById('mcp-enabled');
  if (toggle) toggle.disabled = true;
  try {
    const status = await window.api.setMcpEnabled(enabled);
    updateMcpUi(status);
    AppConfig.settings.mcp = { enabled: !!status.enabled, port: status.port };
    showNotification('成功', enabled ? 'MCP 服务已启动，AI 客户端可以连接了' : 'MCP 服务已停止', 'success');
  } catch (error) {
    if (toggle) toggle.checked = !enabled;
    const message = error && error.message ? error.message : String(error);
    showNotification('错误', 'MCP 服务操作失败：' + message, 'error');
  } finally {
    if (toggle) toggle.disabled = false;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('desktop-ball-health')?.addEventListener('click', toggleDesktopBall);
  document.getElementById('mcp-enabled')?.addEventListener('change', event => {
    toggleMcpService(event.target.checked);
  });
  document.getElementById('mcp-copy-btn')?.addEventListener('click', async () => {
    const url = (document.getElementById('mcp-endpoint')?.textContent || '').trim();
    if (!url) return;
    try {
      await navigator.clipboard.writeText(url);
      showNotification('成功', 'MCP 地址已复制', 'success');
    } catch (error) {
      showNotification('提示', url, 'info');
    }
  });
  loadMcpStatus();
  // 已启用时轮询状态：AI 客户端连上后自动由黄灯变绿灯
  setInterval(() => {
    if (document.hidden) return;
    if (!AppConfig?.settings?.mcp?.enabled) return;
    loadMcpStatus();
  }, 4000);
});

// 后端（如 MCP 批量维护工具）改动配置后，重新拉取并刷新界面
window.__hlReloadConfig = async function () {
  try {
    await loadConfig();
    if (typeof renderCategories === 'function') renderCategories();
    if (typeof renderItems === 'function') {
      renderItems(typeof currentSearchTerm !== 'undefined' ? currentSearchTerm : '');
    }
    if (typeof refreshKnowledgeBase === 'function') refreshKnowledgeBase();
  } catch (error) {
    console.error('刷新配置失败:', error);
  }
};

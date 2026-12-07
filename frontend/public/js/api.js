(function () {
  const eventHandlers = Object.create(null);

  // Python 侧通过 window.__hlEmit 推送事件
  window.__hlEmit = function (channel, payload) {
    const handlers = eventHandlers[channel] || [];
    handlers.slice().forEach(callback => {
      try {
        callback(payload == null ? {} : payload);
      } catch (error) {
        console.error(`事件处理失败: ${channel}`, error);
      }
    });
  };

  const ready = () => new Promise((resolve, reject) => {
    if (window.pywebview && window.pywebview.api) {
      resolve();
      return;
    }
    let settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve();
    };
    window.addEventListener('pywebviewready', () => finish(), { once: true });
    setTimeout(() => {
      if (window.pywebview && window.pywebview.api) finish();
      else finish(new Error('Python 后端尚未就绪'));
    }, 15000);
  });

  const call = (name, args = []) => ready().then(() => {
    const backend = window.pywebview.api;
    const method = backend && backend[name];
    if (typeof method !== 'function') throw new Error(`后端缺少方法: ${name}`);
    return method.apply(backend, args);
  });

  const subscribe = (channel, callback) => {
    if (typeof callback !== 'function') return () => {};
    (eventHandlers[channel] = eventHandlers[channel] || []).push(callback);
    return () => {
      eventHandlers[channel] = (eventHandlers[channel] || []).filter(item => item !== callback);
    };
  };

  window.api = {
    getConfig: () => call('get_config'),
    saveConfig: (config) => call('save_config', [config]),
    executeCommand: (command, cwd = '') => call('execute_command', [command, cwd]),
    executeCommandInTerminal: (command, cwd = '', javaPath = '') => call('execute_command_in_terminal', [command, cwd, javaPath]),
    executeCommandAsAdmin: (command, cwd = '') => call('execute_command_as_admin', [command, cwd]),
    executeWithEnvironment: (item) => call('execute_with_environment', [item]),
    executePythonTool: (request) => call('execute_python_tool', [request]),
    executeJavaTool: (request) => call('execute_java_tool', [request]),
    listBuiltin: () => call('list_builtin'),
    nativeScanStart: (request) => call('native_scan_start', [request]),
    nativeScanGet: (jobId) => call('native_scan_get', [jobId]),
    nativeScanCancel: (jobId) => call('native_scan_cancel', [jobId]),
    startApplication: (executable, rawArguments = '', cwd = '') => call('start_application', [executable, rawArguments, cwd]),
    startApplicationTool: (request) => call('start_application_tool', [request]),
    startApplicationAsAdmin: (executable, rawArguments = '', cwd = '') => call('start_application_as_admin', [executable, rawArguments, cwd]),
    openUrl: (url) => call('open_url', [url]),
    openPath: (path) => call('open_path', [path]),
    openLogFile: () => call('open_log_file'),
    getLogs: (level = 'ALL', limit = 300) => call('get_logs', [level, limit]),
    clearLogs: () => call('clear_logs'),
    logFrontend: (level, message) => call('log_frontend', [level, message]),
    logRunEvent: (itemName, itemType, status, detail = '') => call('log_run_event', [itemName, itemType, status, detail]),
    saveEnvironment: (env) => call('save_environment', [env]),
    getEnvironment: () => call('get_environment'),
    getMcpStatus: () => call('get_mcp_status'),
    setMcpEnabled: (enabled) => call('set_mcp_enabled', [enabled]),
    getPortablePathInfo: () => call('get_portable_path_info'),
    getEnvironmentStatus: () => call('get_environment_status'),
    runStartupDiagnostics: () => call('run_startup_diagnostics'),
    diagnoseTools: () => call('diagnose_tools'),
    diagnoseToolsByIDs: (itemIDs) => call('diagnose_tools_by_ids', [itemIDs]),
    autoFixTools: () => call('auto_fix_tools'),
    getConfigBackups: () => call('get_config_backups'),
    createConfigBackup: () => call('create_config_backup'),
    restoreConfigBackup: (name) => call('restore_config_backup', [name]),
    browsePath: (type) => call('browse_path', [type]),
    checkPathExists: (path) => call('check_path_exists', [path]),
    getExeIcon: (path) => call('get_exe_icon', [path]),
    minimizeWindow: () => call('minimize_window'),
    toggleMaximizeWindow: () => call('toggle_maximize_window'),
    startWindowResize: (edge) => call('start_window_resize', [edge]),
    getCurrentWindowSize: () => call('get_current_window_size'),
    saveCurrentWindowSize: () => call('save_current_window_size'),
    updateShowWindowHotkey: (combination) => call('update_show_window_hotkey', [combination]),
    showCloseConfirm: () => call('show_close_confirm'),
    confirmQuit: () => call('confirm_quit'),
    confirmMinimize: () => call('confirm_minimize'),
    toggleMainWindow: () => call('toggle_main_window'),
    getSystemStats: () => call('get_system_stats'),
    setCloseBehavior: (behavior) => call('set_close_behavior', [behavior]),
    setDesktopBall: (enabled) => call('set_desktop_ball', [enabled]),
    onCloseConfirm: (callback) => subscribe('show-close-confirm', callback),
    receive: (channel, callback) => subscribe(channel, callback)
  };

  // 无边框窗口拖动区域
  document.addEventListener('DOMContentLoaded', function () {
    const titlebar = document.getElementById('custom-titlebar');
    if (titlebar) titlebar.classList.add('pywebview-drag-region');

    // WebView2 子窗口铺满客户区，父窗口收不到 WM_NCHITTEST，
    // 因此由前端覆盖一层边缘热区，按下时交给系统进入原生缩放。
    if (document.getElementById('resize-handles')) return;
    const edges = ['top', 'bottom', 'left', 'right', 'top-left', 'top-right', 'bottom-left', 'bottom-right'];
    const layer = document.createElement('div');
    layer.id = 'resize-handles';
    edges.forEach((edge) => {
      const handle = document.createElement('div');
      handle.className = `resize-handle resize-${edge}`;
      handle.dataset.edge = edge;
      handle.addEventListener('mousedown', (event) => {
        if (event.button !== 0) return;
        event.preventDefault();
        event.stopPropagation();
        window.api.startWindowResize(edge).catch((error) => {
          console.error('窗口缩放失败:', error);
        });
      });
      layer.appendChild(handle);
    });
    document.body.appendChild(layer);
  });
})();

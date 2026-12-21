document.addEventListener("DOMContentLoaded", async () => {
  const pill = document.getElementById("pill");
  const detail = document.getElementById("detail");
  document.getElementById("openOptions").addEventListener("click", () => {
    chrome.runtime.openOptionsPage();
  });

  const config = await chrome.storage.local.get({
    adapterUrl: "http://127.0.0.1:8788",
    taskId: "",
    token: ""
  });
  const base = (config.adapterUrl || "http://127.0.0.1:8788").replace(/\/$/, "");
  try {
    const res = await fetch(`${base}/healthz`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const health = await res.json();
    if (!/^[a-f0-9]{32}$/.test(config.taskId) || !config.token) {
      pill.textContent = "待配置";
      pill.className = "pill err";
      detail.textContent = "本机服务在线，请在设置中粘贴菜单栏导出的任务配置。";
      return;
    }
    const taskRes = await fetch(`${base}/v1/workspaces/${config.taskId}/status`, {
      headers: { "X-Veil-Adapter-Token": config.token }
    });
    if (!taskRes.ok) throw new Error("鉴权未通过");
    pill.textContent = "防护在线";
    pill.className = "pill ok";
    detail.textContent = `支持文本发送、选文件、粘贴截图与拖拽上传（${health.ner_enabled ? "INT8 NER + 规则" : "规则"}）。`;
  } catch (_) {
    pill.textContent = "未连接";
    pill.className = "pill err";
    detail.textContent = "本机适配器未启动。请在 Veil 菜单栏「接入」中开启网页 AI 保护（当前上传将安全阻断）。";
  }
});

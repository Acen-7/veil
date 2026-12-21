document.addEventListener("DOMContentLoaded", async () => {
  const fields = ["adapterUrl", "taskId", "token"];
  const statusEl = document.getElementById("status");
  const savedEl = document.getElementById("saved");
  const quickJson = document.getElementById("quickJson");

  function setStatus(text, ok) {
    statusEl.textContent = text;
    statusEl.className = ok ? "ok" : "err";
  }

  function readFields() {
    return Object.fromEntries(fields.map(key => [key, document.getElementById(key).value.trim()]));
  }

  const values = await chrome.storage.local.get({
    adapterUrl: "http://127.0.0.1:8788",
    taskId: "",
    token: ""
  });
  for (const key of fields) document.getElementById(key).value = values[key];

  quickJson.addEventListener("input", () => {
    const raw = quickJson.value.trim();
    if (!raw.startsWith("{")) return;
    try {
      const parsed = JSON.parse(raw);
      for (const key of fields) {
        if (typeof parsed[key] === "string" && parsed[key].trim()) {
          document.getElementById(key).value = parsed[key].trim();
        }
      }
      setStatus("已自动填充配置，请点击「保存」并「测试连接」。", true);
    } catch (_) {
      // Wait for complete JSON paste.
    }
  });

  document.getElementById("save").addEventListener("click", async () => {
    const next = readFields();
    await chrome.storage.local.set(next);
    savedEl.textContent = "已保存";
    setTimeout(() => { savedEl.textContent = ""; }, 2500);
  });

  document.getElementById("test").addEventListener("click", async () => {
    const { adapterUrl, taskId, token } = readFields();
    const base = (adapterUrl || "http://127.0.0.1:8788").replace(/\/$/, "");
    try {
      const healthRes = await fetch(`${base}/healthz`);
      if (!healthRes.ok) throw new Error(`healthz HTTP ${healthRes.status}`);
      const health = await healthRes.json();
      if (!/^[a-f0-9]{32}$/.test(taskId) || !token) {
        setStatus(`服务在线（NER: ${health.ner_enabled ? "INT8 已启用" : "仅规则"}），但尚未填写完整任务 ID 或 Token。`, false);
        return;
      }
      const taskRes = await fetch(`${base}/v1/workspaces/${taskId}/status`, {
        headers: { "X-Veil-Adapter-Token": token }
      });
      if (!taskRes.ok) throw new Error(`任务鉴权失败 (HTTP ${taskRes.status})`);
      const task = await taskRes.json();
      setStatus(`连接正常 · 状态 ${task.status} · 检测引擎：${health.ner_enabled ? "INT8 NER + 规则" : "规则"}`, true);
    } catch (error) {
      setStatus(`连接失败：${error.message || "请先在 Veil 菜单栏开启「网页 AI 保护」"}`, false);
    }
  });
});

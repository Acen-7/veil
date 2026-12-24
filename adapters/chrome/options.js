document.addEventListener("DOMContentLoaded", async () => {
  const values = await chrome.storage.local.get({adapterUrl: "http://127.0.0.1:8788", taskId: "", token: ""});
  for (const key of ["adapterUrl", "taskId", "token"]) document.getElementById(key).value = values[key];
  document.getElementById("save").addEventListener("click", async () => {
    const values = Object.fromEntries(["adapterUrl", "taskId", "token"].map(key => [key, document.getElementById(key).value.trim()]));
    await chrome.storage.local.set(values);
    document.getElementById("saved").textContent = " 已保存";
  });
});

(() => {
  "use strict";

  const MAX = 64 * 1024 * 1024;
  const MAX_TEXT = 1024 * 1024;
  const ADAPTER = "chrome-upload";
  const EDITABLE_SELECTOR = [
    "textarea",
    'input[type="text"]',
    "input:not([type])",
    '[contenteditable="true"]',
    '[role="textbox"]',
    ".ProseMirror",
    ".ql-editor"
  ].join(", ");

  const SITE_ADAPTERS = [
    {
      match: /(^|\.)chatgpt\.com$|(^|\.)chat\.openai\.com$/,
      editor: '#prompt-textarea, div.ProseMirror[contenteditable="true"]',
      send: 'button[data-testid="send-button"], button[aria-label*="Send"], button[aria-label*="发送"]',
      fileInput: 'input[type="file"]'
    },
    {
      match: /(^|\.)claude\.ai$/,
      editor: 'div.ProseMirror[contenteditable="true"], [contenteditable="true"][role="textbox"]',
      send: 'button[aria-label*="Send"], button[aria-label*="发送"], button[type="submit"]',
      fileInput: 'input[type="file"]'
    },
    {
      match: /(^|\.)gemini\.google\.com$|(^|\.)aistudio\.google\.com$/,
      editor: 'rich-textarea [contenteditable="true"], .ql-editor[contenteditable="true"], textarea',
      send: 'button.send-button, button[aria-label*="Send"], button[aria-label*="发送"], button[mattooltip*="Send"]',
      fileInput: 'input[type="file"]'
    },
    {
      match: /(^|\.)deepseek\.com$|(^|\.)kimi\.(moonshot\.cn|com)$|(^|\.)doubao\.com$|(^|\.)yuanbao\.tencent\.com$|(^|\.)(tongyi\.aliyun\.com|qwen\.ai)$/,
      editor: 'textarea, [contenteditable="true"], [role="textbox"]',
      send: 'button[type="submit"], button[aria-label*="Send"], button[aria-label*="发送"], [role="button"][aria-label*="发送"]',
      fileInput: 'input[type="file"]'
    }
  ];

  const activeSite = SITE_ADAPTERS.find(site => site.match.test(location.hostname)) || null;
  let banner;
  let handlingSend = false;
  let handlingFiles = false;
  let bypassPaste = false;
  let bypassDrop = false;

  function show(message, blocked = true) {
    if (!banner || !banner.isConnected) {
      banner = document.createElement("div");
      banner.style.cssText = [
        "position:fixed", "z-index:2147483647", "top:12px", "right:12px",
        "max-width:420px", "padding:11px 15px", "border-radius:10px",
        "font:13px/1.4 -apple-system,BlinkMacSystemFont,sans-serif",
        "box-shadow:0 4px 18px rgba(0,0,0,0.28)", "pointer-events:none"
      ].join(";");
      document.documentElement.appendChild(banner);
    }
    banner.textContent = message;
    banner.style.background = blocked ? "#7f1d1d" : "#14532d";
    banner.style.color = "#ffffff";
    clearTimeout(banner._timer);
    banner._timer = setTimeout(() => banner?.remove(), 6500);
  }

  async function settings() {
    return await chrome.storage.local.get({
      adapterUrl: "http://127.0.0.1:8788",
      taskId: "",
      token: "",
      enabled: true
    });
  }

  function mimeForFilename(name, fallback) {
    const lower = (name || "").toLowerCase();
    if (lower.endsWith(".md")) return "text/markdown";
    if (lower.endsWith(".txt")) return "text/plain";
    if (lower.endsWith(".csv")) return "text/csv";
    return fallback || "application/octet-stream";
  }

  async function redactFile(file) {
    if (file.size > MAX) throw new Error("文件超过 Veil 上传限制");
    const config = await settings();
    if (!config.enabled) throw new Error("Veil 浏览器保护已暂停");
    if (!/^[a-f0-9]{32}$/.test(config.taskId) || !config.token) throw new Error("未配置 Veil 受保护任务");
    const base = config.adapterUrl.replace(/\/$/, "");
    const upload = await fetch(`${base}/v1/workspaces/${config.taskId}/upload`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Veil-Adapter-Token": config.token,
        "X-Veil-Adapter": ADAPTER,
        "X-Veil-Filename": file.name || "pasted-file.png"
      },
      body: await file.arrayBuffer()
    });
    if (!upload.ok) throw new Error("Veil 拒绝了该文件（不支持或脱敏失败）");
    const result = await upload.json();
    if (typeof result.mirror !== "string") throw new Error("Veil 返回了无效镜像");
    const download = await fetch(`${base}/v1/workspaces/${config.taskId}/mirror/${encodeURIComponent(result.mirror)}`, {
      headers: { "X-Veil-Adapter-Token": config.token }
    });
    if (!download.ok) throw new Error("无法读取 Veil 脱敏镜像");
    const blob = await download.blob();
    const outName = typeof result.filename === "string" && result.filename ? result.filename : file.name;
    const outType = mimeForFilename(outName, file.type);
    return new File([blob], outName, { type: outType, lastModified: file.lastModified });
  }

  async function redactText(text) {
    if (typeof text !== "string" || !text.trim()) return text;
    if (text.length > MAX_TEXT) throw new Error("输入超过 Veil 文本限制");
    const config = await settings();
    if (!config.enabled) return text;
    if (!/^[a-f0-9]{32}$/.test(config.taskId) || !config.token) throw new Error("未配置 Veil 受保护任务");
    const base = config.adapterUrl.replace(/\/$/, "");
    const response = await fetch(`${base}/v1/workspaces/${config.taskId}/text`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Veil-Adapter-Token": config.token,
        "X-Veil-Adapter": ADAPTER
      },
      body: JSON.stringify({ text })
    });
    if (!response.ok) throw new Error("Veil 拒绝了文本发送");
    const result = await response.json();
    if (result.status !== "PROTECTED" || typeof result.text !== "string") {
      throw new Error("Veil 返回了无效保护结果");
    }
    return result.text;
  }

  function editable(target) {
    if (!(target instanceof Element)) return null;
    const selector = activeSite ? `${activeSite.editor}, ${EDITABLE_SELECTOR}` : EDITABLE_SELECTOR;
    const item = target.closest(selector);
    return item && !item.disabled && !item.readOnly ? item : null;
  }

  function primaryEditor() {
    if (activeSite) {
      const candidate = document.querySelector(activeSite.editor);
      if (candidate && !candidate.disabled && !candidate.readOnly) return candidate;
    }
    return editable(document.activeElement);
  }

  function valueOf(item) {
    return item.isContentEditable ? (item.innerText ?? item.textContent ?? "") : item.value;
  }

  function setValue(item, value) {
    item.dataset.veilWriting = "1";
    try {
      if (item.isContentEditable) {
        item.focus();
        const selection = window.getSelection();
        if (selection) {
          const range = document.createRange();
          range.selectNodeContents(item);
          selection.removeAllRanges();
          selection.addRange(range);
        }
        const replaced = typeof document.execCommand === "function"
          && document.execCommand("insertText", false, value);
        if (!replaced || valueOf(item).trim() !== value.trim()) {
          item.textContent = value;
          item.dispatchEvent(new InputEvent("input", {
            bubbles: true,
            composed: true,
            inputType: "insertReplacementText",
            data: value
          }));
        }
      } else {
        const setter = Object.getOwnPropertyDescriptor(item.constructor.prototype, "value")?.set
          || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set
          || Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set;
        if (!setter) throw new Error("无法安全更新输入框");
        setter.call(item, value);
        item.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      }
    } finally {
      delete item.dataset.veilWriting;
    }
  }

  function formEditables(form) {
    return Array.from((form || document).querySelectorAll(EDITABLE_SELECTOR))
      .filter(item => !item.disabled && !item.readOnly && (valueOf(item) || "").length);
  }

  function likelySendControl(target) {
    const root = target.closest("form") || document;
    if (activeSite) {
      const siteControl = root.querySelector(activeSite.send) || document.querySelector(activeSite.send);
      if (siteControl && !siteControl.disabled && siteControl.dataset.veilSendBypass !== "1") {
        return siteControl;
      }
    }
    const controls = root.querySelectorAll('button, [role="button"], input[type="submit"]');
    for (const control of controls) {
      if (control.disabled || control.dataset.veilSendBypass === "1") continue;
      const label = [control.getAttribute("aria-label"), control.getAttribute("data-testid"), control.textContent]
        .filter(Boolean).join(" ").toLowerCase();
      if (/send|submit|发送|提交|送信|enviar|envoyer/.test(label)) return control;
    }
    return null;
  }

  function clearTextMarker(item) {
    if (item.dataset.veilWriting !== "1") delete item.dataset.veilProtectedText;
  }

  async function protectEditable(item) {
    const raw = valueOf(item);
    const safe = await redactText(raw);
    if (safe !== raw) setValue(item, safe);
    item.dataset.veilProtectedText = "1";
    return safe;
  }

  async function protectAndContinue(event, item, continuation) {
    if (handlingSend) return;
    handlingSend = true;
    event.preventDefault();
    event.stopImmediatePropagation();
    try {
      const form = item.closest("form");
      const inputs = form ? formEditables(form) : [item];
      if (!inputs.includes(item)) inputs.push(item);
      for (const current of inputs) await protectEditable(current);
      show("Veil 已保护文本，正在发送", false);
      await continuation();
    } catch (error) {
      show(`Veil 已阻断文本发送：${error.message || "保护服务不可用"}`);
    } finally {
      handlingSend = false;
    }
  }

  function continueForm(form, submitter) {
    if (!form || typeof form.requestSubmit !== "function") throw new Error("页面不支持安全提交");
    form.dataset.veilSubmitBypass = "1";
    form.requestSubmit(submitter || undefined);
  }

  function continueControl(control) {
    if (!control) throw new Error("找不到发送按钮");
    control.dataset.veilSendBypass = "1";
    control.click();
    setTimeout(() => delete control.dataset.veilSendBypass, 0);
  }

  async function replaceFileInput(input) {
    if (input.dataset.veilProtected === "1") {
      delete input.dataset.veilProtected;
      return;
    }
    const files = Array.from(input.files || []);
    if (!files.length) return;
    input.disabled = true;
    try {
      const safe = [];
      for (const file of files) safe.push(await redactFile(file));
      const transfer = new DataTransfer();
      safe.forEach(file => transfer.items.add(file));
      input.dataset.veilProtected = "1";
      input.files = transfer.files;
      show(`Veil 已替换 ${safe.length} 份脱敏文件`, false);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } catch (error) {
      input.value = "";
      show(`Veil 已阻断文件上传：${error.message || "保护服务不可用"}`);
    } finally {
      input.disabled = false;
    }
  }

  async function handleFileTransfer(event, files, mode) {
    if (handlingFiles) return;
    handlingFiles = true;
    event.preventDefault();
    event.stopImmediatePropagation();
    try {
      const safe = [];
      for (const file of files) safe.push(await redactFile(file));
      const transfer = new DataTransfer();
      safe.forEach(file => transfer.items.add(file));
      const fileInput = document.querySelector(activeSite ? activeSite.fileInput : 'input[type="file"]');
      if (fileInput instanceof HTMLInputElement) {
        fileInput.dataset.veilProtected = "1";
        fileInput.files = transfer.files;
        fileInput.dispatchEvent(new Event("change", { bubbles: true }));
      } else if (mode === "paste") {
        bypassPaste = true;
        try {
          event.target?.dispatchEvent(new ClipboardEvent("paste", {
            bubbles: true,
            cancelable: true,
            clipboardData: transfer
          }));
        } finally {
          bypassPaste = false;
        }
      } else {
        bypassDrop = true;
        try {
          event.target?.dispatchEvent(new DragEvent("drop", {
            bubbles: true,
            cancelable: true,
            dataTransfer: transfer
          }));
        } finally {
          bypassDrop = false;
        }
      }
      show(`Veil 已脱敏${mode === "paste" ? "粘贴" : "拖拽"}文件 (${safe.length})`, false);
    } catch (error) {
      show(`Veil 已阻断${mode === "paste" ? "粘贴" : "拖拽"}文件：${error.message || "保护服务不可用"}`);
    } finally {
      handlingFiles = false;
    }
  }

  document.addEventListener("change", event => {
    const input = event.target;
    if (input instanceof HTMLInputElement && input.type === "file") replaceFileInput(input);
  }, true);

  document.addEventListener("paste", event => {
    if (bypassPaste) return;
    const files = Array.from(event.clipboardData?.files || []);
    if (files.length) handleFileTransfer(event, files, "paste");
  }, true);

  document.addEventListener("drop", event => {
    if (bypassDrop) return;
    const files = Array.from(event.dataTransfer?.files || []);
    if (files.length) handleFileTransfer(event, files, "drop");
  }, true);

  document.addEventListener("input", event => {
    const item = editable(event.target);
    if (item) clearTextMarker(item);
  }, true);

  document.addEventListener("submit", event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.dataset.veilSubmitBypass === "1") {
      delete form.dataset.veilSubmitBypass;
      return;
    }
    const item = editable(document.activeElement) || formEditables(form)[0] || primaryEditor();
    if (item) protectAndContinue(event, item, () => continueForm(form, event.submitter));
  }, true);

  document.addEventListener("click", event => {
    const control = event.target instanceof Element
      ? event.target.closest('button, [role="button"], input[type="submit"]') : null;
    if (!control || control.dataset.veilSendBypass === "1") return;
    const item = editable(document.activeElement)
      || editable(control.closest("form")?.querySelector(EDITABLE_SELECTOR))
      || primaryEditor();
    if (!item || control !== likelySendControl(item)) return;
    protectAndContinue(event, item, () => continueControl(control));
  }, true);

  document.addEventListener("keydown", event => {
    if (event.isComposing || event.key !== "Enter" || event.shiftKey || event.altKey || event.ctrlKey || event.metaKey) return;
    const item = editable(event.target);
    if (!item) return;
    const control = likelySendControl(item);
    const form = item.closest("form");
    if (!control && !form) return;
    protectAndContinue(event, item, () => control ? continueControl(control) : continueForm(form));
  }, true);
})();

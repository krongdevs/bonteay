import { decryptSharePayload, parseShareUrl } from './crypto.js';

const form = document.getElementById('fill-form');
const apiUrlInput = document.getElementById('api-url');
const shareUrlInput = document.getElementById('share-url');
const passcodeInput = document.getElementById('passcode');
const statusEl = document.getElementById('status');
const submitBtn = document.getElementById('submit-btn');

const STORAGE_KEY = 'angkorvault_ext_api_url';

function setStatus(message, kind) {
  statusEl.textContent = message;
  statusEl.className = `status ${kind}`;
}

chrome.storage?.local?.get([STORAGE_KEY], (res) => {
  if (res && res[STORAGE_KEY]) {
    apiUrlInput.value = res[STORAGE_KEY];
  }
});

// Runs inside the target login tab only — never logs or displays the password.
function fillLoginForm(username, password) {
  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    return style.display !== 'none' && style.visibility !== 'hidden' && el.offsetParent !== null;
  };

  const setNativeValue = (el, val) => {
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
    if (proto && proto.set) {
      proto.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
  const userInputs = Array.from(
    document.querySelectorAll(
      'input[type="email"], input[name*="user" i], input[name*="email" i], input[autocomplete="username"], input[type="text"]'
    )
  ).filter(isVisible);

  let filledUser = false;
  let filledPw = false;

  if (username && userInputs.length > 0) {
    setNativeValue(userInputs[0], username);
    filledUser = true;
  }
  if (password && pwInputs.length > 0) {
    setNativeValue(pwInputs[0], password);
    filledPw = true;
  }

  return { filledUser, filledPw };
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  submitBtn.disabled = true;
  statusEl.className = 'status hidden';

  let secret = null;
  try {
    const apiBase = apiUrlInput.value.trim().replace(/\/+$/, '');
    const { shareId, fragmentKey } = parseShareUrl(shareUrlInput.value);
    chrome.storage?.local?.set({ [STORAGE_KEY]: apiBase });

    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!activeTab?.id || !activeTab.url) {
      throw new Error('Open the target website login tab first.');
    }

    const activeOrigin = new URL(activeTab.url).origin;
    if (!/^https?:$/.test(new URL(activeTab.url).protocol)) {
      throw new Error('Switch to the website login tab (http/https) before autofilling.');
    }

    const res = await fetch(`${apiBase}/api/v1/share/${encodeURIComponent(shareId)}`, {
      cache: 'no-store',
    });
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      throw new Error(errBody.message || `Share unavailable (${res.status}).`);
    }

    const payload = await res.json();
    secret = await decryptSharePayload(
      fragmentKey,
      payload.encryptedData,
      payload.iv,
      passcodeInput.value
    );

    // Anti-phishing strict origin match check
    if (secret.url) {
      const expectedOrigin = new URL(secret.url).origin;
      if (activeOrigin !== expectedOrigin) {
        throw new Error(
          `Blocked by phishing guard: active tab (${activeOrigin}) does not match credential site (${expectedOrigin}).`
        );
      }
    }

    const [injection] = await chrome.scripting.executeScript({
      target: { tabId: activeTab.id },
      func: fillLoginForm,
      args: [secret.username || '', secret.password || ''],
    });

    const result = injection?.result || { filledUser: false, filledPw: false };
    if (!result.filledUser && !result.filledPw) {
      throw new Error('No visible login fields found on this page.');
    }

    // Clear inputs and drop secret reference immediately (zero clipboard touch)
    shareUrlInput.value = '';
    passcodeInput.value = '';
    const filledParts = [
      result.filledUser ? 'username' : null,
      result.filledPw ? 'password' : null,
    ].filter(Boolean);
    setStatus(
      `Filled ${filledParts.join(' & ')} directly without touching your clipboard. Submit the login form to continue.`,
      'ok'
    );
  } catch (err) {
    setStatus(err instanceof Error ? err.message : 'Autofill failed.', 'error');
  } finally {
    secret = null;
    submitBtn.disabled = false;
  }
});

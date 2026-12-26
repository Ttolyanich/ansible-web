/**
 * AnsibleWeb Modern UI Engine
 * - Two-state color-scheme toggle synced with <meta name="color-scheme">
 * - Native <dialog> modal manager with closedby="any" & exit-animation fallbacks
 * - Unified confirm dialog & toast notifications
 */
(function () {
  'use strict';

  const STORAGE_KEY = 'color-scheme';
  const metaScheme = () => document.querySelector('meta[name="color-scheme"]');

  function getSystemScheme() {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function getRenderedScheme() {
    const content = metaScheme()?.getAttribute('content') || 'light dark';
    if (content === 'light' || content === 'dark') return content;
    return getSystemScheme();
  }

  function applyScheme(value) {
    const meta = metaScheme();
    if (meta) meta.setAttribute('content', value);
    // Keep legacy Tailwind .dark class in sync for any dark: utilities
    const resolved = value === 'light dark' ? getSystemScheme() : value;
    document.documentElement.classList.toggle('dark', resolved === 'dark');
  }

  function toggleColorScheme() {
    const currentRendered = getRenderedScheme();
    const target = currentRendered === 'dark' ? 'light' : 'dark';
    const system = getSystemScheme();

    try {
      if (target === system) {
        localStorage.removeItem(STORAGE_KEY);
        applyScheme('light dark');
      } else {
        localStorage.setItem(STORAGE_KEY, target);
        applyScheme(target);
      }
    } catch (_) {
      applyScheme(target);
    }
  }

  // Sync across tabs & OS changes
  window.addEventListener('storage', (e) => {
    if (e.key === STORAGE_KEY) {
      applyScheme(e.newValue || 'light dark');
    }
  });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    const current = metaScheme()?.getAttribute('content') || 'light dark';
    if (current === 'light dark') {
      applyScheme('light dark');
    }
  });

  // =========================================================================
  // Native <dialog> Support & Progressive Fallbacks
  // =========================================================================
  let cachedSupportsDisplayTransition;
  function canTransitionDisplay() {
    if (cachedSupportsDisplayTransition !== undefined) return cachedSupportsDisplayTransition;
    if (!window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
      return false;
    }
    const probe = document.createElement('div');
    probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = 'none';
    cachedSupportsDisplayTransition = getComputedStyle(probe).display === 'block';
    probe.remove();
    return cachedSupportsDisplayTransition;
  }

  function supportsTopLayerExit() {
    return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
  }

  async function closeDialogElement(dialog) {
    if (!dialog || !dialog.open) return;
    if (!supportsTopLayerExit()) {
      dialog.setAttribute('data-closing', '');
      const animations = dialog.getAnimations ? dialog.getAnimations({ subtree: true }) : [];
      if (animations.length > 0) {
        await Promise.race([
          Promise.allSettled(animations.map((a) => a.finished)),
          new Promise((r) => setTimeout(r, 350)),
        ]);
      }
      if (!dialog.hasAttribute('data-closing')) return;
      dialog.removeAttribute('data-closing');
    }
    dialog.close();
  }

  function enhanceDialog(dialog) {
    if (!dialog || dialog.dataset.enhanced === '1') return;
    dialog.dataset.enhanced = '1';

    // Route Esc / cancel through animated close helper
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      closeDialogElement(dialog);
    });

    // Safari / older browser fallback for closedby="any"
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      dialog.addEventListener('click', (event) => {
        if (event.target !== dialog) return;
        const rect = dialog.getBoundingClientRect();
        const isInside =
          rect.top <= event.clientY &&
          event.clientY <= rect.top + rect.height &&
          rect.left <= event.clientX &&
          event.clientX <= rect.left + rect.width;
        if (!isInside) {
          closeDialogElement(dialog);
        }
      });
    }
  }

  function openDialog(idOrEl) {
    const el = typeof idOrEl === 'string' ? document.getElementById(idOrEl) : idOrEl;
    if (!el) return;
    if (el.tagName === 'DIALOG') {
      enhanceDialog(el);
      el.removeAttribute('data-closing');
      if (!el.open) el.showModal();
    } else {
      el.classList.remove('hidden');
    }
  }

  function closeDialog(idOrEl) {
    const el = typeof idOrEl === 'string' ? document.getElementById(idOrEl) : idOrEl;
    if (!el) return;
    if (el.tagName === 'DIALOG') {
      closeDialogElement(el);
    } else {
      el.classList.add('hidden');
    }
  }

  // =========================================================================
  // Toast Notifications (Client-side + Flash)
  // =========================================================================
  function dismissToast(el) {
    if (!el) return;
    el.style.opacity = '0';
    el.style.transform = 'translateX(16px)';
    setTimeout(() => {
      if (el.parentElement) el.remove();
    }, 220);
  }

  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const styles = {
      error: {
        cls: 'status-pill-err',
        icon: 'fa-circle-xmark',
      },
      danger: {
        cls: 'status-pill-err',
        icon: 'fa-circle-xmark',
      },
      success: {
        cls: 'status-pill-ok',
        icon: 'fa-circle-check',
      },
      warning: {
        cls: 'status-pill-warn',
        icon: 'fa-triangle-exclamation',
      },
      info: {
        cls: 'status-pill-info',
        icon: 'fa-circle-info',
      },
    };
    const cfg = styles[type] || styles.info;

    const toast = document.createElement('div');
    toast.className = `toast-item pointer-events-auto flex items-start gap-3 p-3.5 rounded-xl border shadow-lg ${cfg.cls}`;
    toast.style.transition = 'opacity 200ms ease-out, transform 200ms ease-out';
    toast.setAttribute('role', 'status');

    const iconWrap = document.createElement('div');
    iconWrap.className = 'shrink-0 mt-0.5';
    iconWrap.innerHTML = `<i class="fa-solid ${cfg.icon} text-sm"></i>`;

    const body = document.createElement('div');
    body.className = 'flex-1 text-xs font-medium leading-relaxed pr-1';
    body.textContent = message;

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'shrink-0 opacity-70 hover:opacity-100 p-0.5 rounded transition cursor-pointer';
    closeBtn.setAttribute('aria-label', 'Закрыть уведомление');
    closeBtn.innerHTML = '<i class="fa-solid fa-xmark text-xs"></i>';
    closeBtn.addEventListener('click', () => dismissToast(toast));

    toast.append(iconWrap, body, closeBtn);
    container.appendChild(toast);

    setTimeout(() => dismissToast(toast), 4500);
  }

  // =========================================================================
  // Native Confirm Dialog (replaces window.confirm)
  // =========================================================================
  function confirmAction({
    title = 'Подтвердите действие',
    message = '',
    confirmText = 'Подтвердить',
    cancelText = 'Отмена',
    danger = false,
  }) {
    return new Promise((resolve) => {
      const dialog = document.getElementById('app-confirm-dialog');
      if (!dialog) {
        resolve(window.confirm(message || title));
        return;
      }

      enhanceDialog(dialog);
      const titleEl = document.getElementById('confirm-dialog-title');
      const msgEl = document.getElementById('confirm-dialog-message');
      const okBtn = document.getElementById('confirm-dialog-ok');
      const cancelBtn = document.getElementById('confirm-dialog-cancel');
      const iconEl = document.getElementById('confirm-dialog-icon');

      if (titleEl) titleEl.textContent = title;
      if (msgEl) msgEl.textContent = message;
      if (okBtn) {
        okBtn.textContent = confirmText;
        okBtn.className = danger
          ? 'px-4 py-2 rounded-lg text-xs font-semibold app-btn-primary cursor-pointer'
          : 'px-4 py-2 rounded-lg text-xs font-semibold app-btn-primary cursor-pointer';
      }
      if (cancelBtn) cancelBtn.textContent = cancelText;
      if (iconEl) {
        iconEl.className = danger
          ? 'w-9 h-9 rounded-lg flex items-center justify-center shrink-0 status-pill-err'
          : 'w-9 h-9 rounded-lg flex items-center justify-center shrink-0 status-pill-info';
      }

      let settled = false;
      const cleanup = (result) => {
        if (settled) return;
        settled = true;
        okBtn?.removeEventListener('click', onConfirm);
        cancelBtn?.removeEventListener('click', onCancel);
        dialog.removeEventListener('close', onClose);
        resolve(result);
      };

      const onConfirm = () => {
        closeDialogElement(dialog);
        cleanup(true);
      };
      const onCancel = () => {
        closeDialogElement(dialog);
        cleanup(false);
      };
      const onClose = () => cleanup(false);

      okBtn?.addEventListener('click', onConfirm);
      cancelBtn?.addEventListener('click', onCancel);
      dialog.addEventListener('close', onClose);

      dialog.removeAttribute('data-closing');
      dialog.showModal();
    });
  }

  // Declarative data-confirm handler for forms
  document.addEventListener('submit', (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const message = form.dataset.confirm;
    if (!message || form.dataset.confirmed === '1') return;

    e.preventDefault();
    confirmAction({
      title: form.dataset.confirmTitle || 'Подтвердите действие',
      message,
      confirmText: form.dataset.confirmBtn || 'Выполнить',
      danger: form.dataset.confirmDanger === '1',
    }).then((ok) => {
      if (ok) {
        form.dataset.confirmed = '1';
        form.submit();
      }
    });
  });

  document.addEventListener('DOMContentLoaded', () => {
    // Enhance all native dialogs on the page
    document.querySelectorAll('dialog.app-dialog').forEach(enhanceDialog);

    // Sync initial .dark class with stored scheme
    const stored = (() => {
      try { return localStorage.getItem(STORAGE_KEY); } catch (_) { return null; }
    })();
    applyScheme(stored || 'light dark');
  });

  window.AppUI = {
    toggleColorScheme,
    openDialog,
    closeDialog,
    confirmAction,
    showToast,
    dismissToast,
  };
  window.dismissToast = dismissToast;
})();

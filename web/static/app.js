// Small glue for HTMX events. Kept as a static file so the CSP needs no 'unsafe-inline'.
(function () {
  var root = document.documentElement;
  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }
  var saved = store('theme');
  if (saved === 'desk' || saved === 'desk-dark') root.setAttribute('data-theme', saved);

  document.addEventListener('click', function (e) {
    if (e.target.closest('[data-theme-toggle]')) {
      var next = root.getAttribute('data-theme') === 'desk-dark' ? 'desk' : 'desk-dark';
      root.setAttribute('data-theme', next);
      store('theme', next);
    }
    if (e.target.closest('[data-close-modal]')) closeModal();
  });

  function closeModal() { var m = document.getElementById('app-modal'); if (m && m.open) m.close(); }
  function setDrawer(open) { var d = document.getElementById('task-drawer'); if (d) d.checked = open; }

  function toast(msg) {
    var box = document.getElementById('toasts');
    if (!box || !msg) return;
    var el = document.createElement('div');
    el.className = 'alert alert-info';
    el.textContent = msg; // textContent: never interpret server text as HTML
    box.appendChild(el);
    setTimeout(function () { el.remove(); }, 4000);
  }

  document.addEventListener('htmx:afterSwap', function (e) {
    var id = e.detail.target && e.detail.target.id;
    if (id === 'modal-body') { var m = document.getElementById('app-modal'); if (m && !m.open) m.showModal(); }
    if (id === 'task-panel') setDrawer(true);
  });
  document.addEventListener('closeModal', closeModal);
  document.addEventListener('closeDrawer', function () { setDrawer(false); });
  document.addEventListener('showMessage', function (e) { toast(e.detail && e.detail.value); });

  // Board drag and drop: only cards the server marked editable carry data-task-id.
  // The drop posts to the same endpoint as the status select; the server re-checks permission
  // and its taskChanged trigger re-renders the board (snapping back on failure).
  var dragId = null;
  function clearTargets() { document.querySelectorAll('.drop-target').forEach(function (c) { c.classList.remove('drop-target'); }); }
  document.addEventListener('dragstart', function (e) {
    var card = e.target.closest && e.target.closest('[data-task-id]');
    if (!card) return;
    dragId = card.getAttribute('data-task-id');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', dragId); // Firefox only starts a drag when data is set
  });
  document.addEventListener('dragover', function (e) {
    var col = dragId && e.target.closest('[data-status]');
    if (!col) return;
    e.preventDefault();
    if (!col.classList.contains('drop-target')) { clearTargets(); col.classList.add('drop-target'); }
  });
  document.addEventListener('drop', function (e) {
    var col = dragId && e.target.closest('[data-status]');
    if (!col) return;
    e.preventDefault();
    var card = document.querySelector('[data-task-id="' + dragId + '"]');
    if (card && card.closest('[data-status]') !== col) {
      col.querySelector('[data-cards]').appendChild(card); // move now; the re-render confirms it
      htmx.ajax('POST', '/tasks/' + dragId + '/status', { source: card, values: { status: col.getAttribute('data-status') }, swap: 'none' });
    }
  });
  document.addEventListener('dragend', function () { dragId = null; clearTargets(); });

  // @mention suggestions in the comment box, fetched from /mentions?q= as you type.
  var mention = null; // { ta, menu, start, items, active }
  var mentionTimer = null, mentionSeq = 0;
  function mentionQuery(ta) {
    var before = ta.value.slice(0, ta.selectionStart);
    var m = /(?:^|[^a-z0-9_.@])@([a-z0-9._-]*)$/i.exec(before);
    return m ? { q: m[1].toLowerCase(), start: before.length - m[1].length - 1 } : null;
  }
  function closeMention() {
    if (!mention) return;
    mention.menu.hidden = true;
    mention.ta.removeAttribute('aria-activedescendant');
    mention = null;
  }
  function renderMention() {
    var menu = mention.menu;
    menu.replaceChildren();
    mention.items.forEach(function (u, i) {
      var li = document.createElement('li');
      li.id = 'mention-opt-' + i;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', i === mention.active ? 'true' : 'false');
      li.className = 'flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm' + (i === mention.active ? ' bg-base-200' : '');
      var avatar = document.createElement('span'); avatar.className = 'avatar-initials';
      avatar.textContent = u.name.split(/\s+/).slice(0, 2).map(function (w) { return w.charAt(0); }).join('').toUpperCase();
      var name = document.createElement('span'); name.className = 'truncate font-medium'; name.textContent = u.name;
      var user = document.createElement('span'); user.className = 'ml-auto shrink-0 text-xs opacity-60'; user.textContent = '@' + u.username;
      li.append(avatar, name, user);
      li.addEventListener('mousedown', function (e) { e.preventDefault(); pickMention(i); }); // mousedown: before the textarea blurs
      menu.appendChild(li);
    });
    if (mention.more) {
      var hint = document.createElement('li');
      hint.setAttribute('role', 'presentation');
      hint.className = 'px-2 pb-1 pt-1.5 text-xs opacity-60';
      hint.textContent = 'More people match. Keep typing to narrow it down.';
      menu.appendChild(hint);
    }
    menu.hidden = false;
    mention.ta.setAttribute('aria-activedescendant', 'mention-opt-' + mention.active);
  }
  function pickMention(i) {
    var ta = mention.ta, u = mention.items[i], end = ta.selectionStart;
    var insert = '@' + u.username + ' ';
    ta.value = ta.value.slice(0, mention.start) + insert + ta.value.slice(end);
    ta.selectionStart = ta.selectionEnd = mention.start + insert.length;
    closeMention();
    ta.focus();
  }
  document.addEventListener('input', function (e) {
    var ta = e.target;
    if (!ta.matches || !ta.matches('textarea[data-mention]')) return;
    var found = mentionQuery(ta);
    clearTimeout(mentionTimer);
    if (!found || !found.q) { mentionSeq++; closeMention(); return; } // search starts at the first letter after @
    var seq = ++mentionSeq;
    mentionTimer = setTimeout(function () { // wait for a typing pause before asking the server
      fetch('/mentions?q=' + encodeURIComponent(found.q), { headers: { Accept: 'application/json' } })
        .then(function (r) { return r.ok ? r.json() : { users: [] }; })
        .catch(function () { return { users: [] }; })
        .then(function (res) {
          if (seq !== mentionSeq || document.activeElement !== ta) return; // a newer keystroke won
          if (!res.users.length) { closeMention(); return; }
          mention = { ta: ta, menu: ta.parentElement.querySelector('[role=listbox]'), start: found.start, items: res.users, more: res.more, active: 0 };
          renderMention();
        });
    }, 150);
  });
  document.addEventListener('keydown', function (e) {
    if (!mention || e.target !== mention.ta) return;
    var n = mention.items.length;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      mention.active = (mention.active + (e.key === 'ArrowDown' ? 1 : n - 1)) % n;
      renderMention();
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault();
      pickMention(mention.active);
    } else if (e.key === 'Escape') {
      e.preventDefault(); // keep the drawer open
      closeMention();
    }
  });
  document.addEventListener('focusout', function (e) {
    if (e.target.matches && e.target.matches('textarea[data-mention]')) { mentionSeq++; closeMention(); }
  });
})();

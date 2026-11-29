// public/app.js
// Main frontend application logic.
// Handles login state, token management, silent refresh, and note CRUD.

// In-memory access token (lost on refresh, but safe from XSS theft)
let accessToken = null;
let tokenExpiryTimer = null;

// Demo-only bridge so the inspector tab can show the token. Not for production.
const STORAGE_KEY = 'secure_notes_access_token';

// DOM elements
const loggedOutView = document.getElementById('logged-out-view');
const loggedInView = document.getElementById('logged-in-view');
const userNameEl = document.getElementById('user-name');
const userAvatarEl = document.getElementById('user-avatar');
const tokenStatusEl = document.getElementById('token-status');
const logoutBtn = document.getElementById('logout-btn');
const noteForm = document.getElementById('note-form');
const notesList = document.getElementById('notes-list');
const toast = document.getElementById('toast');
const demoNoteEl = document.getElementById('demo-note');

// --- Utility functions ---

function showToast(message, type = 'info') {
  toast.textContent = message;
  toast.className = `toast ${type}`;
  toast.classList.remove('hidden');
  setTimeout(() => toast.classList.add('hidden'), 3000);
}

function setView(loggedIn) {
  if (loggedIn) {
    loggedOutView.classList.add('hidden');
    loggedInView.classList.remove('hidden');
  } else {
    loggedInView.classList.add('hidden');
    loggedOutView.classList.remove('hidden');
  }
}

function updateTokenStatus(exp) {
  // exp is a Unix timestamp (seconds)
  const update = () => {
    const now = Math.floor(Date.now() / 1000);
    const remaining = exp - now;
    if (remaining <= 0) {
      tokenStatusEl.textContent = 'Token: EXPIRED';
      tokenStatusEl.classList.add('expiring');
      clearInterval(tokenExpiryTimer);
      return;
    }
    const mins = Math.floor(remaining / 60);
    const secs = remaining % 60;
    tokenStatusEl.textContent = `Token expires in ${mins}m ${secs}s`;
    if (remaining < 60) {
      tokenStatusEl.classList.add('expiring');
    } else {
      tokenStatusEl.classList.remove('expiring');
    }
  };
  update();
  if (tokenExpiryTimer) clearInterval(tokenExpiryTimer);
  tokenExpiryTimer = setInterval(update, 1000);
}

// --- API wrapper with silent refresh ---

async function api(path, options = {}) {
  // Add Authorization header
  const headers = {
    'Content-Type': 'application/json',
    ...options.headers,
  };
  if (accessToken) {
    headers.Authorization = `Bearer ${accessToken}`;
  }

  const response = await fetch(path, { ...options, headers });

  // Handle 401 with token_expired -> silent refresh once
  if (response.status === 401) {
    const data = await response.json().catch(() => ({}));
    if (data.error === 'token_expired') {
      const refreshed = await silentRefresh();
      if (refreshed) {
        // Retry the original request once with new token
        headers.Authorization = `Bearer ${accessToken}`;
        return fetch(path, { ...options, headers });
      }
    }
    // If refresh failed or other 401, force logout
    forceLogout();
    throw new Error(data.error || 'unauthorized');
  }

  return response;
}

async function silentRefresh() {
  try {
    const response = await fetch('/auth/refresh', {
      method: 'POST',
      credentials: 'include', // Important: sends the refresh cookie
    });
    if (!response.ok) return false;
    const data = await response.json();
    accessToken = data.accessToken;
    // Demo-only: share the token with the inspector tab
    sessionStorage.setItem(STORAGE_KEY, accessToken);
    // Decode to get expiry for countdown
    const payload = JSON.parse(atob(accessToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    updateTokenStatus(payload.exp);
    return true;
  } catch {
    return false;
  }
}

function forceLogout() {
  accessToken = null;
  sessionStorage.removeItem(STORAGE_KEY);
  if (tokenExpiryTimer) clearInterval(tokenExpiryTimer);
  setView(false);
}

// --- Auth flow ---

// On startup, try to get an access token via silent refresh
async function init() {
  // Show the demo banner only when the debug routes are enabled
  try {
    const debugRes = await fetch('/debug/oauth-log', { credentials: 'include' });
    if (debugRes.ok) demoNoteEl.classList.remove('hidden');
  } catch {}

  const refreshed = await silentRefresh();
  if (refreshed) {
    // Fetch user info to display
    try {
      const response = await api('/api/me');
      const data = await response.json();
      userNameEl.textContent = data.user.name;
      userAvatarEl.src = data.user.avatarUrl || '';
      userAvatarEl.alt = data.user.name + ' avatar';
      setView(true);
      loadNotes();
    } catch {
      forceLogout();
    }
  } else {
    setView(false);
  }
}

// Logout
logoutBtn.addEventListener('click', async () => {
  try {
    await fetch('/auth/logout', { method: 'POST', credentials: 'include' });
  } catch {}
  forceLogout();
  showToast('Logged out', 'success');
});

// --- Notes CRUD ---

async function loadNotes() {
  try {
    const response = await api('/api/notes');
    const data = await response.json();
    renderNotes(data.notes);
  } catch (err) {
    showToast('Failed to load notes: ' + err.message, 'error');
  }
}

function renderNotes(notes) {
  // Clear with DOM, never innerHTML, so note text can never become markup.
  notesList.textContent = '';

  if (notes.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'empty-state';
    empty.textContent = 'No notes yet. Add one above!';
    notesList.appendChild(empty);
    return;
  }

  for (const note of notes) {
    const card = document.createElement('div');
    card.className = 'note-card';

    const content = document.createElement('div');
    content.className = 'note-content';

    const title = document.createElement('div');
    title.className = 'note-title';
    title.textContent = note.title; // textContent prevents XSS

    const body = document.createElement('div');
    body.className = 'note-body';
    body.textContent = note.content; // textContent prevents XSS

    content.appendChild(title);
    content.appendChild(body);

    const actions = document.createElement('div');
    actions.className = 'note-actions';

    const editBtn = document.createElement('button');
    editBtn.className = 'btn btn-secondary btn-small';
    editBtn.textContent = 'Edit';
    editBtn.addEventListener('click', () => editNote(note.id));

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn btn-danger btn-small';
    deleteBtn.textContent = 'Delete';
    deleteBtn.addEventListener('click', () => deleteNote(note.id));

    actions.appendChild(editBtn);
    actions.appendChild(deleteBtn);
    card.appendChild(content);
    card.appendChild(actions);
    notesList.appendChild(card);
  }
}

async function deleteNote(id) {
  if (!confirm('Delete this note?')) return;
  try {
    const response = await api(`/api/notes/${id}`, { method: 'DELETE' });
    if (response.ok) {
      showToast('Note deleted', 'success');
      loadNotes();
    }
  } catch (err) {
    showToast('Failed to delete: ' + err.message, 'error');
  }
}

let editingNoteId = null;

async function editNote(id) {
  // Find the note in the DOM and populate the form
  try {
    const response = await api('/api/notes');
    const data = await response.json();
    const note = data.notes.find(n => n.id === id);
    if (!note) return;

    document.getElementById('note-title').value = note.title;
    document.getElementById('note-content').value = note.content;
    editingNoteId = id;
    noteForm.querySelector('button[type="submit"]').textContent = 'Update Note';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } catch (err) {
    showToast('Failed to load note: ' + err.message, 'error');
  }
}

noteForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const title = document.getElementById('note-title').value.trim();
  const content = document.getElementById('note-content').value.trim();

  if (!title || !content) return;

  try {
    let response;
    if (editingNoteId) {
      response = await api(`/api/notes/${editingNoteId}`, {
        method: 'PUT',
        body: JSON.stringify({ title, content }),
      });
    } else {
      response = await api('/api/notes', {
        method: 'POST',
        body: JSON.stringify({ title, content }),
      });
    }

    if (response.ok) {
      showToast(editingNoteId ? 'Note updated' : 'Note added', 'success');
      noteForm.reset();
      editingNoteId = null;
      noteForm.querySelector('button[type="submit"]').textContent = 'Add Note';
      loadNotes();
    }
  } catch (err) {
    showToast('Failed to save: ' + err.message, 'error');
  }
});

// Start the app
init();
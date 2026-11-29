// src/notes.js
// Protected Notes API - all routes require authentication via requireAuth middleware.

const express = require('express');
const { requireAuth } = require('./middleware');
const db = require('./db');
const { meHandler } = require('./tokens');

const router = express.Router();

// All routes in this file are protected
router.use(requireAuth);

// Validation constants
const MAX_TITLE_LENGTH = 200;
const MAX_CONTENT_LENGTH = 5000;

// GET /api/me - Returns current user info and token claims
router.get('/me', meHandler);

// GET /api/notes - List all notes for the authenticated user
router.get('/notes', (req, res) => {
  const userNotes = db.listNotes(req.user.id);
  res.json({ notes: userNotes });
});

// POST /api/notes - Create a new note
router.post('/notes', (req, res) => {
  const { title, content } = req.body;

  // Input validation
  if (!title || !content) {
    return res.status(400).json({ error: 'title_and_content_required' });
  }
  if (typeof title !== 'string' || typeof content !== 'string') {
    return res.status(400).json({ error: 'title_and_content_must_be_strings' });
  }
  if (title.trim().length === 0 || content.trim().length === 0) {
    return res.status(400).json({ error: 'title_and_content_cannot_be_empty' });
  }
  if (title.length > MAX_TITLE_LENGTH) {
    return res.status(400).json({ error: 'title_too_long', max: MAX_TITLE_LENGTH });
  }
  if (content.length > MAX_CONTENT_LENGTH) {
    return res.status(400).json({ error: 'content_too_long', max: MAX_CONTENT_LENGTH });
  }

  const note = db.createNote(req.user.id, title.trim(), content.trim());
  res.status(201).json({ note });
});

// PUT /api/notes/:id - Update a note (must own it)
router.put('/notes/:id', (req, res) => {
  const { title, content } = req.body;
  const noteId = req.params.id;

  // Input validation
  if (!title || !content) {
    return res.status(400).json({ error: 'title_and_content_required' });
  }
  if (typeof title !== 'string' || typeof content !== 'string') {
    return res.status(400).json({ error: 'title_and_content_must_be_strings' });
  }
  if (title.trim().length === 0 || content.trim().length === 0) {
    return res.status(400).json({ error: 'title_and_content_cannot_be_empty' });
  }
  if (title.length > MAX_TITLE_LENGTH) {
    return res.status(400).json({ error: 'title_too_long', max: MAX_TITLE_LENGTH });
  }
  if (content.length > MAX_CONTENT_LENGTH) {
    return res.status(400).json({ error: 'content_too_long', max: MAX_CONTENT_LENGTH });
  }

  const note = db.updateNote(noteId, req.user.id, title.trim(), content.trim());
  if (!note) {
    // Return 404 whether note doesn't exist or user doesn't own it (don't leak existence)
    return res.status(404).json({ error: 'note_not_found' });
  }

  res.json({ note });
});

// DELETE /api/notes/:id - Delete a note (must own it)
router.delete('/notes/:id', (req, res) => {
  const noteId = req.params.id;
  const deleted = db.deleteNote(noteId, req.user.id);
  if (!deleted) {
    // Return 404 whether note doesn't exist or user doesn't own it
    return res.status(404).json({ error: 'note_not_found' });
  }
  res.json({ ok: true });
});

module.exports = router;
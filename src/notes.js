// DEMO CHANGE for merge #2. Copy this file to src/notes.js on a new branch.
// It adds a feature that renders user-written markdown with `marked`.
// marked 4.0.9 is installed but unused today (NOT AFFECTED). After this
// change the pipeline should flag it as AFFECTED on the pull request.
const { marked } = require('marked');

function renderNotes(markdownFromUser) {
  return marked.parse(markdownFromUser);
}

module.exports = { renderNotes };

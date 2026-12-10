// Fixture: a later merge starts rendering user-written markdown with marked.
const { marked } = require('marked');
module.exports = (markdownFromUser) => marked.parse(markdownFromUser);

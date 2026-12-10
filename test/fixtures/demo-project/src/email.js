// Email rendering. Uses lodash 4.17.15 (vulnerable: GHSA-35jh-r3h4-6jhm and others).
const _ = require('lodash');

// The template source comes from the API request body, so user input
// reaches lodash's template compiler.
function renderEmail(templateSource, data) {
  const compiled = _.template(templateSource);
  return compiled(data);
}

// Safe lodash usage: `get` is not part of any advisory.
function greetingName(user) {
  return _.get(user, 'profile.displayName', 'there');
}

module.exports = { renderEmail, greetingName };

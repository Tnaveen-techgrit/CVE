// Fixture: lodash is imported but only a safe function is called.
const _ = require('lodash');

module.exports = (user) => _.get(user, 'profile.displayName', 'there');

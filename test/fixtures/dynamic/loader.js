// Fixture: module name is computed at runtime, so static analysis cannot rule anything out.
const name = process.env.DATE_LIB || 'moment';
module.exports = require(name);

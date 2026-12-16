// Minimal Express application for observation that answers at "/". The
// X-Powered-By header is switched off, so GET / returns only what the
// application wrote. It shows the answer Express itself gives to an
// OPTIONS request for a path that has a route: the route defines GET
// only, and Express answers OPTIONS on its own with the methods allowed.
const express = require('express');
const port = 3000;
const app = express();
app.disable('x-powered-by');
app.get('/', (req, res) => res.send('ok'));
app.listen(port, '0.0.0.0');

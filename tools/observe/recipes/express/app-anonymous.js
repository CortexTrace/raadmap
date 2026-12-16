// Minimal Express application for observation, configured the way a
// hardened application is: it switches off the X-Powered-By header, so
// nothing in a header names Express. It defines one route, as every real
// application does; GET / matches no route and gets Express's default
// "Cannot GET" 404 answer, which is then the only thing that names it.
const express = require('express');
const port = 3000;
const app = express();
app.disable('x-powered-by');
app.get('/health', (req, res) => res.send('ok'));
app.listen(port, '0.0.0.0');

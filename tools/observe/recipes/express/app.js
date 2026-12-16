// Minimal Express application for observation. It defines one route, as
// every real application does, so Express builds its router and adds its
// usual headers; GET / matches no route and gets Express's default
// "Cannot GET" 404 answer.
const express = require('express');
const port = 3000;
const app = express();
app.get('/health', (req, res) => res.send('ok'));
app.listen(port, '0.0.0.0');

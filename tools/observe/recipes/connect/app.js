// Minimal Connect application for observation. Connect is the middleware
// layer Express grew out of, and both hand a request nothing handled to
// the same final handler. GET / matches no middleware here, so the answer
// shows whether Connect's default "Cannot GET" 404 page can be told from
// Express's (it cannot: see db/express.yaml).
const connect = require('connect');
const http = require('http');
const port = 3000;
const app = connect();
app.use('/health', (req, res) => res.end('ok'));
http.createServer(app).listen(port, '0.0.0.0');

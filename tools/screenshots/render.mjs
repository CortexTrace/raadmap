// Draws the pictures of a terminal that the documentation shows.
//
//   node render.mjs WORK IMAGES
//
// WORK holds the transcripts (WORK/transcripts/NAME.ansi), each what one
// run of RaadMap printed on a terminal, colours included, and the two
// packages this script needs (WORK/node_modules). IMAGES is where the
// pictures go: NAME-dark.png and NAME-light.png for each transcript.
//
// A transcript is written into a terminal emulator (xterm.js) on a page of
// a browser with no window, and the page is photographed. Nothing is
// fetched: the page loads the emulator from WORK and every other request
// is refused. make.sh, beside this file, prepares WORK and runs this.

import { createRequire } from 'node:module';
import { readFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const [work, images] = process.argv.slice(2).map((path) => resolve(path));
if (!work || !images) {
  console.error('usage: node render.mjs WORK IMAGES');
  process.exit(2);
}
const require = createRequire(join(work, 'package.json'));
const { chromium } = require('playwright-core');
const emulator = require.resolve('@xterm/xterm');
const emulatorStyle = require.resolve('@xterm/xterm/css/xterm.css');

// The width of the terminal in the pictures: a terminal window left at its
// usual size, which is also the width the report wraps at.
const columns = 80;

// A picture is drawn at twice its size on the page, so it stays sharp on a
// dense screen, and may be no wider than this many pixels.
const scale = 2;
const widestPicture = 1600;

// The look of the terminal. The font is the first of these the machine
// has; each is a fixed-width font a terminal commonly uses.
const fontFamily = 'Menlo, "DejaVu Sans Mono", "Liberation Mono", Consolas, monospace';
const fontSize = 14;
const padding = 16;

// The two themes: the sixteen colours of a common dark palette and of a
// common light one. RaadMap asks the terminal for a colour by its number,
// so these values decide every shade in a picture, as a reader's own theme
// decides them on their screen.
const themes = {
  dark: {
    background: '#1e1e1e', foreground: '#cccccc',
    black: '#000000', red: '#cd3131', green: '#0dbc79', yellow: '#e5e510',
    blue: '#2472c8', magenta: '#bc3fbc', cyan: '#11a8cd', white: '#e5e5e5',
    brightBlack: '#666666', brightRed: '#f14c4c', brightGreen: '#23d18b', brightYellow: '#f5f543',
    brightBlue: '#3b8eea', brightMagenta: '#d670d6', brightCyan: '#29b8db', brightWhite: '#e5e5e5',
  },
  light: {
    background: '#ffffff', foreground: '#333333',
    black: '#000000', red: '#cd3131', green: '#107c10', yellow: '#949800',
    blue: '#0451a5', magenta: '#bc05bc', cyan: '#0598bc', white: '#555555',
    brightBlack: '#666666', brightRed: '#cd3131', brightGreen: '#14ce14', brightYellow: '#b5ba00',
    brightBlue: '#0451a5', brightMagenta: '#bc05bc', brightCyan: '#0598bc', brightWhite: '#a5a5a5',
  },
};

// The pictures. A picture shows a whole run, from the prompt to the last
// line, unless it names a section: then it shows the lines of the run from
// the first that begins with those words to the last before an empty line.
const pictures = [
  { name: 'scan' },
  { name: 'udp' },
  { name: 'vulnerabilities', section: 'Vulnerabilities (' },
];

// Every escape sequence RaadMap writes sets how text is shown. They are
// taken out to read the words of a line.
const sequence = /\x1b\[[0-9;]*m/g;

// linesOf returns the lines of a transcript that a picture shows.
function linesOf(picture) {
  const text = readFileSync(join(work, 'transcripts', picture.name + '.ansi'), 'utf8');
  let lines = text.replace(/\n$/, '').split('\n');
  if (picture.section) {
    const words = (line) => line.replace(sequence, '').trimStart();
    const first = lines.findIndex((line) => words(line).startsWith(picture.section));
    if (first < 0) throw new Error(`${picture.name}: no line begins with "${picture.section}"`);
    const length = lines.slice(first).findIndex((line) => line === '');
    lines = lines.slice(first, length < 0 ? undefined : first + length);
  }
  for (const line of lines) {
    if ([...line.replace(sequence, '')].length > columns) {
      throw new Error(`${picture.name}: a line is wider than ${columns} columns: ${line}`);
    }
  }
  return lines;
}

// pngWidth reads the width of a PNG from its header.
function pngWidth(file) {
  return readFileSync(file).readUInt32BE(16);
}

const page = `<!doctype html>
<meta charset="utf-8">
<style>${readFileSync(emulatorStyle, 'utf8')}</style>
<style>
  html, body { margin: 0; }
  #frame { display: inline-block; padding: ${padding}px; }
</style>
<div id="frame"><div id="terminal"></div></div>`;

// RAADMAP_BROWSER names the browser to use. Without it the browser that
// "npx playwright-core install chromium-headless-shell" downloads is used.
const browser = await chromium.launch(process.env.RAADMAP_BROWSER ? { executablePath: process.env.RAADMAP_BROWSER } : {});
try {
  mkdirSync(images, { recursive: true });
  for (const picture of pictures) {
    const lines = linesOf(picture);
    for (const [themeName, theme] of Object.entries(themes)) {
      const context = await browser.newContext({ deviceScaleFactor: scale, viewport: { width: 1200, height: 800 } });
      const tab = await context.newPage();
      await tab.route('**/*', (route) => route.abort());
      await tab.setContent(page);
      await tab.addScriptTag({ content: readFileSync(emulator, 'utf8') });
      await tab.evaluate(async ({ lines, theme, columns, fontFamily, fontSize }) => {
        document.body.style.background = theme.background;
        document.getElementById('frame').style.background = theme.background;
        await document.fonts.ready;
        const terminal = new Terminal({
          cols: columns, rows: lines.length, theme, fontFamily, fontSize,
          scrollback: 0, cursorInactiveStyle: 'none', drawBoldTextInBrightColors: false, disableStdin: true,
        });
        terminal.open(document.getElementById('terminal'));
        await new Promise((written) => terminal.write(lines.join('\r\n'), written));
        await new Promise((drawn) => requestAnimationFrame(() => requestAnimationFrame(drawn)));
      }, { lines, theme, columns, fontFamily, fontSize });
      const file = join(images, `${picture.name}-${themeName}.png`);
      await tab.locator('#frame').screenshot({ path: file });
      await context.close();
      const width = pngWidth(file);
      if (width > widestPicture) throw new Error(`${file} is ${width} pixels wide; the most is ${widestPicture}`);
      console.log(`${file}: ${lines.length} lines, ${width} pixels wide`);
    }
  }
} finally {
  await browser.close();
}

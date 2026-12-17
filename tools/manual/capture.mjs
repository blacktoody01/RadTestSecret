import puppeteer from 'puppeteer-core';
import { mkdirSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

const root = dirname(fileURLToPath(import.meta.url));
const outDir = join(root, 'shots');
mkdirSync(outDir, { recursive: true });

const chrome = process.env.CHROME_PATH
  || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';

const browser = await puppeteer.launch({
  executablePath: chrome,
  headless: true,
  defaultViewport: { width: 1440, height: 900 },
  args: ['--no-sandbox', '--disable-gpu', '--hide-scrollbars'],
});

const page = await browser.newPage();
page.setDefaultTimeout(20000);

await page.goto('http://localhost:5173/', { waitUntil: 'networkidle0' });
await page.waitForSelector('#edtSenha');
await page.screenshot({ path: join(outDir, '01-login.png'), fullPage: false });

await page.click('#edtSenha');
await page.keyboard.type(process.env.RADTEST_SENHA ?? '');
await page.click('#btnLogin');
await page.waitForSelector('#lkpAlvo', { timeout: 15000 });
await new Promise((r) => setTimeout(r, 1200));

await page.click('#lkpAlvo');
await new Promise((r) => setTimeout(r, 500));
const options = await page.$$('[role="option"]');
const alvo = options.find(async () => true) && options[options.length > 1 ? 1 : 0];
if (alvo) await alvo.click();
await new Promise((r) => setTimeout(r, 800));

const shots = [
  ['02-dashboard.png', '/'],
  ['03-alvos.png', '/alvos'],
  ['04-checkagem.png', '/checkagem'],
  ['05-dast.png', '/dast'],
  ['06-carga.png', '/carga'],
  ['07-historico.png', '/historico'],
  ['08-playbooks.png', '/playbooks'],
  ['09-config.png', '/config'],
];

for (const [file, path] of shots) {
  await page.goto(`http://localhost:5173${path}`, { waitUntil: 'networkidle0' });
  await new Promise((r) => setTimeout(r, 900));
  await page.screenshot({ path: join(outDir, file), fullPage: false });
  console.log('ok', file);
}

await browser.close();
console.log('Capturas salvas em', outDir);

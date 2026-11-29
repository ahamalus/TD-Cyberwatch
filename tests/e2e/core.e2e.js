const { chromium } = require('playwright');
(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 } })).newPage();
  const problems = [];
  page.on('response', r => { if (r.url().includes('/api/') && r.status() >= 400 && !r.url().endsWith('/auth/me')) problems.push(`${r.status()} ${r.url().replace('' + (process.env.BASE || 'http://localhost:5173') + '','')}`); });
  page.on('pageerror', e => problems.push('pageerror: ' + e.message.slice(0, 200)));
  const step = async (name, fn) => { try { await fn(); console.log('OK  ', name); } catch (e) { console.log('FAIL', name, '-', e.message.split('\n')[0]); await page.screenshot({ path: `/tmp/e2e/fail2-${name.replace(/\W+/g,'_')}.png` }); } };
  await step('register', async () => {
    await page.goto('' + (process.env.BASE || 'http://localhost:5173') + '/register');
    await page.getByLabel(/name/i).first().fill('E2E Two');
    await page.getByLabel(/email/i).fill(`e2e${Date.now()}@example.com`);
    const pw = page.locator('input[type=password]'); await pw.nth(0).fill('correct-horse-123'); await pw.nth(1).fill('correct-horse-123');
    await page.getByRole('button', { name: /create|sign up|register/i }).click();
    await page.waitForURL(/dashboard/, { timeout: 15000 });
  });
  await step('metadata viewer: author + GPS map', async () => {
    await page.goto('' + (process.env.BASE || 'http://localhost:5173') + '/tools/metadata-viewer');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.jpg');
    await page.getByRole('button', { name: /read metadata/i }).click();
    await page.getByText('Tester', { exact: true }).first().waitFor({ timeout: 60000 });
    await page.locator('.leaflet-container').first().waitFor({ timeout: 15000 });
    await page.screenshot({ path: '/tmp/e2e/metadata.png' });
  });
  await step('remove-metadata via UI', async () => {
    await page.goto('' + (process.env.BASE || 'http://localhost:5173') + '/tools/metadata-remover');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.jpg');
    await page.locator('main button.w-full, main button:has-text("Remove")').first().click();
    await page.getByRole('button', { name: /download/i }).first().waitFor({ timeout: 60000 });
  });
  await step('history table row', async () => {
    await page.goto('' + (process.env.BASE || 'http://localhost:5173') + '/history');
    await page.locator('table >> text=Metadata Viewer').first().waitFor({ timeout: 10000 });
  });
  await step('mobile 360px landing no overflow', async () => {
    await page.setViewportSize({ width: 360, height: 800 });
    await page.goto('' + (process.env.BASE || 'http://localhost:5173') + '/'); await page.waitForTimeout(1500);
    const w = await page.evaluate(() => document.documentElement.scrollWidth);
    if (w > 362) throw new Error('scrollWidth ' + w);
  });
  console.log('Problems:', [...new Set(problems)]);
  await browser.close();
})();

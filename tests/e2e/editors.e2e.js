const { chromium } = require('playwright');
const fs = require('fs');
const { execSync } = require('child_process');
const B = process.env.BASE || 'http://localhost:5173';
(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1366, height: 900 }, acceptDownloads: true });
  const page = await ctx.newPage();
  const problems = [];
  page.on('response', r => { if (r.url().includes('/api/') && r.status() >= 400 && !r.url().endsWith('/auth/me')) problems.push(`${r.status()} ${r.request().method()} ${r.url().replace(B,'')}`); });
  page.on('pageerror', e => problems.push('pageerror: ' + e.message.slice(0, 200)));
  const step = async (name, fn) => { try { await fn(); console.log('OK  ', name); } catch (e) { console.log('FAIL', name, '-', e.message.split('\n')[0].slice(0, 220)); await page.screenshot({ path: `/tmp/e2e/f3-${name.replace(/\W+/g,'_')}.png` }); } };
  const download = async () => { const [d] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), page.getByRole('button', { name: /download/i }).first().click()]); return fs.readFileSync(await d.path()); };
  const pdfText = (buf) => { fs.writeFileSync('/tmp/e2e/out.pdf', buf); return execSync(`python3 -c "import pymupdf;d=pymupdf.open('/tmp/e2e/out.pdf');print(d.page_count);print(''.join(p.get_text() for p in d))"`).toString(); };

  await step('login pro', async () => {
    await page.goto(B + '/login');
    await page.getByLabel(/email/i).fill((process.env.E2E_EMAIL || 'pro@metastudio.test'));
    await page.locator('input[type=password]').fill('correct-horse-123');
    await page.getByRole('button', { name: /sign in|log in/i }).click();
    await page.waitForURL(/dashboard/, { timeout: 15000 });
  });

  await step('organiser: reorder + delete via keyboard buttons -> real PDF', async () => {
    await page.goto(B + '/tools/organize-pdf');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.pdf');
    await page.getByLabel('Thumbnail of page 3').first().waitFor({ timeout: 30000 });
    // move page 3 earlier twice -> order 3,1,2 ; delete page 2
    for (let i = 0; i < 2; i++) await page.getByRole('button', { name: 'Move earlier' }).nth(2 - i).click();
    await page.getByRole('button', { name: 'Delete' }).nth(2).click();
    await page.getByRole('button', { name: /save new page order/i }).click();
    const txt = pdfText(await download());
    const lines = txt.split('\n');
    if (lines[0] !== '2') throw new Error('pages=' + lines[0]);
    if (txt.indexOf('page 3') > txt.indexOf('page 1')) throw new Error('order wrong: ' + txt.slice(0, 200));
  });

  await step('pdf editor: add textbox -> applied', async () => {
    await page.goto(B + '/tools/pdf-editor');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.pdf');
    await page.getByRole('toolbar', { name: 'Annotation tools' }).waitFor({ timeout: 30000 });
    await page.screenshot({ path: '/tmp/e2e/editor.png' });
    const tb = page.getByRole('toolbar', { name: 'Annotation tools' });
    await tb.getByRole('button', { name: /text ?box|text/i }).first().click();
    await page.getByRole('button', { name: /add at page centre/i }).click();
    await page.locator('textarea').last().fill('Reviewed by QA');
    await page.getByRole('button', { name: /apply to pdf/i }).click();
    const txt = pdfText(await download());
    const annots = execSync(`python3 -c "import pymupdf;d=pymupdf.open('/tmp/e2e/out.pdf');print([(a.type[1],a.info.get('content')) for p in d for a in p.annots()])"`).toString();
    if (!annots.includes('FreeText') || !annots.includes('Reviewed by QA')) throw new Error('annotation missing: ' + annots);
  });

  await step('redact: email pattern -> unrecoverable', async () => {
    await page.goto(B + '/tools/redact-pdf');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.pdf');
    await page.getByText(/what to redact/i).first().waitFor({ timeout: 30000 });
    await page.getByLabel(/email/i).first().check();
    await page.getByRole('button', { name: /redact permanently/i }).click();
    const txt = pdfText(await download());
    if (txt.includes('john@example.com')) throw new Error('email still present');
    if (!txt.includes('Browser test page 2')) throw new Error('content lost');
  });

  await step('sign pdf (typed) -> signer text present', async () => {
    await page.goto(B + '/tools/sign-pdf');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.pdf');
    await page.getByLabel(/full name/i).first().fill('Pro Tester');
    await page.getByRole('tab', { name: 'Type' }).click();
    const tt = page.getByRole('tabpanel').getByRole('textbox').first(); if (await tt.count()) await tt.fill('Pro Tester');
    await page.getByRole('button', { name: /sign document/i }).click();
    const txt = pdfText(await download());
    if (!txt.includes('Electronically signed by Pro Tester')) throw new Error('signature text missing');
  });

  await step('metadata editor: edit title+author, verified', async () => {
    await page.goto(B + '/tools/metadata-editor');
    await page.locator('input[type=file]').first().setInputFiles('/tmp/e2e.jpg');
    await page.getByRole('textbox', { name: /^title$/i }).waitFor({ timeout: 60000 });
    await page.getByRole('textbox', { name: /^title$/i }).fill('Lagos skyline');
    await page.getByRole('button', { name: /^apply/i }).click();
    await page.getByText(/all changes verified/i).waitFor({ timeout: 60000 });
  });

  await step('batch: compress 3 PDFs, zip download', async () => {
    await page.goto(B + '/batch');
    await page.getByLabel('Tool', { exact: true }).selectOption('compress-pdf');
    for (const n of [1, 2, 3]) fs.copyFileSync('/tmp/e2e.pdf', `/tmp/e2e/b${n}.pdf`);
    await page.locator('input[type=file]').first().setInputFiles(['/tmp/e2e/b1.pdf', '/tmp/e2e/b2.pdf', '/tmp/e2e/b3.pdf']);
    await page.getByRole('button', { name: /create batch/i }).first().click();
    await page.getByText(/3 of 3|3\/3|completed/i).first().waitFor({ timeout: 90000 });
    const buf = await download();
    if (buf.slice(0, 2).toString() !== 'PK') throw new Error('not a zip');
  });

  let signUrl;
  await step('signature request created via UI', async () => {
    await page.goto(B + '/signatures');
    await page.getByRole('button', { name: /new|create|request/i }).first().click();
    await page.getByLabel('Title').fill('Service agreement');
    await page.locator('input[type=file]').last().setInputFiles('/tmp/e2e.pdf');
    await page.getByLabel('Signer 1 name').fill('Ada Signer');
    await page.getByLabel('Signer 1 email').fill('ada@example.com');
    await page.getByRole('button', { name: /send|create request/i }).last().click();
    await page.waitForTimeout(3000);
    const log = fs.readFileSync('' + (process.env.LARAVEL_LOG || 'backend/storage/logs/laravel.log') + '', 'utf8');
    const m = [...log.matchAll(/\/sign\/([A-Za-z0-9]{48})/g)]; signUrl = m.length ? B + '/sign/' + m[m.length - 1][1] : null;
    if (!signUrl) throw new Error('no sign link in mail log');
  });
  await step('public signer signs (fresh browser, typed)', async () => {
    const p2 = await (await browser.newContext()).newPage();
    p2.on('response', r => { if (r.url().includes('/api/') && r.status() >= 400) problems.push(`signer ${r.status()} ${r.url().replace(B,'')}`); });
    await p2.goto(signUrl);
    await p2.getByText('Service agreement').first().waitFor({ timeout: 20000 });
    await p2.getByRole('checkbox').first().check();
    const typed = p2.getByLabel(/type|name/i).first(); if (await typed.count()) await typed.fill('Ada Signer').catch(() => {});
    await p2.getByRole('button', { name: /^sign/i }).last().click();
    await p2.getByText(/thank you|signed/i).first().waitFor({ timeout: 30000 });
  });
  await step('owner sees request completed', async () => {
    await page.goto(B + '/signatures'); await page.getByText('Service agreement').first().click();
    await page.getByText(/completed/i).first().waitFor({ timeout: 15000 });
    await page.getByText(/signature signed/i).first().waitFor({ timeout: 10000 });
    await page.screenshot({ path: '/tmp/e2e/sigdetail.png' });
  });

  console.log('Problems:', [...new Set(problems)]);
  await browser.close();
})();

// Actual browser acceptance against a disposable HTTPS DEV Gateway.
// The driver supplies only synthetic credentials on stdin, never live secrets.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright');

async function main() {
  const fixture = JSON.parse(fs.readFileSync(0, 'utf8'));
  const { origin, username, password, scriptSha, executablePath } = fixture;
  assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch({ executablePath, headless: true, args: ['--no-sandbox'] });
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 },
      permissions: ['clipboard-read', 'clipboard-write'] });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(origin + '/login');
    assert.equal(await page.evaluate(() => window.isSecureContext), true);
    await page.getByLabel('Username', { exact: true }).fill(username);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.waitForURL(origin + '/account');
    const install = origin + '/account/workers?tab=install';
    await page.goto(install);
    const rust = page.locator('[data-rust-quick-install]');
    if (fixture.disabled) {
      await page.getByRole('tab', { name: 'Install Worker', exact: true }).waitFor();
      assert.equal(await rust.count(), 0);
      console.log('PASS Chromium policy-disabled Rust installer hidden');
      return;
    }
    await rust.waitFor();
    assert.match(await rust.innerText(), /Rust v3\.0\.5/);
    assert.match(await rust.innerText(), /Updater 0\.1\.3/);
    const command = await rust.locator('pre').innerText();
    assert.ok(command.includes(origin + '/worker/owner-managed/install-linux-amd64.sh'));
    assert.ok(command.includes(scriptSha) && command.includes('sha256sum -c -'));
    const prompt = command.indexOf('IFS= read -r installer_pin </dev/tty');
    const pinCheck = command.indexOf('test "$installer_pin" = ' + scriptSha);
    const download = command.indexOf('curl -q');
    const hashCheck = command.indexOf('"$installer_pin" "$worker_tmp/install.sh" | sha256sum -c -');
    const execute = command.indexOf('sh "$worker_tmp/install.sh"');
    assert.ok(prompt >= 0 && prompt < pinCheck && pinCheck < download && download < hashCheck && hashCheck < execute);
    assert.match(await rust.innerText(), /Obtain the installer SHA-256 independently/);
    assert.ok(!command.includes('br_enroll_') && !command.includes('curl -k'));
    await rust.getByRole('button', { name: 'Copy Rust Quick Install' }).click();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), command);
    await rust.getByText('Release pins', { exact: true }).click();
    assert.ok((await rust.innerText()).includes(fixture.manifest));
    await page.getByText('Connect existing Worker / Signed installer', { exact: true }).click();
    await page.getByText('New machine only — install from this server', { exact: true }).click();
    await page.getByText('Quick Install — unavailable', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Copy Quick Install', exact: true }).isDisabled(), true);
    for (const platform of ['Windows', 'macOS']) {
      await page.getByRole('tab', { name: platform, exact: true }).first().click();
      assert.equal(await rust.count(), 0);
    }
    await page.getByRole('tab', { name: 'Linux', exact: true }).first().click();
    await rust.waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
    console.log('PASS Chromium actual Rust capability, copy, pins, signed gate, platform tabs and mobile layout');

    // dev-serve has no legacy mount. Exercise coexistence using synthetic legacy
    // metadata on the real page; the legacy API itself has separate route tests.
    const body = await page.evaluate(async () => {
      const response = await fetch('/api/ui/state?view=' + encodeURIComponent('/account/workers?tab=install'));
      if (!response.ok) throw new Error('Worker state unavailable');
      return response.json();
    });
    assert.ok(body.data?.rustDistribution);
    body.data.personalDistribution = { available: true, origin, version: '2.4.3',
      commit: '1'.repeat(40), manifestSha256: '2'.repeat(64), platforms: ['linux', 'macos', 'windows'] };
    await page.route('**/api/ui/state?**', async route => {
      const view = new URL(route.request().url()).searchParams.get('view');
      if (view?.split('?')[0] === '/account/workers') {
        await route.fulfill({ status: 200, json: body });
      } else {
        await route.continue();
      }
    });
    await page.goto(install);
    await rust.waitFor();
    await page.getByRole('heading', { name: 'Personal Linux Quick Install (Go legacy)' }).waitFor();
    await page.getByRole('button', { name: 'Copy personal Linux systemd install' }).waitFor();
    for (const platform of ['Windows', 'macOS']) {
      await page.getByRole('tab', { name: platform, exact: true }).first().click();
      await page.getByRole('heading', { name: 'Personal ' + platform + ' Quick Install (Go legacy)' }).waitFor();
      assert.equal(await rust.count(), 0);
    }
    assert.deepEqual(errors, []);
    console.log('PASS Chromium synthetic Go legacy coexistence on all platform tabs');
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });

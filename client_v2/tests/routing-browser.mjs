// Exercise actual production CSS and browser file handling against the CI container.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { chromium } from 'playwright';

const base = process.argv[2];
assert(base, 'usage: node tests/routing-browser.mjs BASE_URL');
const browser = await chromium.launch({ headless: true });
try {
    const context = await browser.newContext({ viewport: { width: 1120, height: 640 } });
    const page = await context.newPage();
    const login = await context.request.post(base + '/control/login', {
        data: { name: 'ci-admin', password: 'ci-only-password-123' },
    });
    assert(login.ok(), 'browser login failed');
    await page.goto(base + '/#/dns-routing');
    await page.locator('#routing-export').waitFor();

    for (const viewport of [{ width: 1120, height: 640 }, { width: 390, height: 640 }]) {
        await page.setViewportSize(viewport);
        for (const [name, bottom] of [
            ['foreign', '#routing-fallbacks'],
            ['test', null],
            ['smart', null],
        ]) {
            // The list has no modals open at this point.
            await page.getByText(name, { exact: true }).first().click();
            const scroll = page.getByTestId('config-dialog-scroll');
            const submit = page.getByTestId('config-dialog-save');
            await scroll.waitFor();
            await submit.waitFor();
            await page.waitForFunction(() => {
                const node = document.querySelector('[data-testid="config-dialog-scroll"]');
                return node && node.scrollHeight > node.clientHeight + 10;
            });
            const before = await scroll.evaluate((el) => el.scrollTop);
            await scroll.hover();
            await page.mouse.wheel(0, 1200);
            await page.waitForFunction((start) => {
                const node = document.querySelector('[data-testid="config-dialog-scroll"]');
                return node && node.scrollTop > start;
            }, before);
            await scroll.evaluate((el) => { el.scrollTop = el.scrollHeight; });
            const bounds = await page.evaluate(() => {
                const scroll = document.querySelector('[data-testid="config-dialog-scroll"]');
                const button = document.querySelector('[data-testid="config-dialog-save"]');
                const shell = button.closest('.dialog-content');
                return {
                    scrollBottom: scroll.getBoundingClientRect().bottom,
                    buttonTop: button.getBoundingClientRect().top,
                    buttonBottom: button.getBoundingClientRect().bottom,
                    shellBottom: shell.getBoundingClientRect().bottom,
                    radius: parseFloat(getComputedStyle(shell).borderTopRightRadius),
                };
            });
            assert(bounds.scrollBottom <= bounds.buttonTop + 1, 'footer overlaps scroll area');
            assert(bounds.buttonBottom <= bounds.shellBottom + 1, 'footer is clipped');
            assert(bounds.shellBottom <= viewport.height + 1, 'modal exceeds viewport');
            assert(bounds.radius > 0, 'rounded shell lost');
            if (bottom) {
                const field = await page.locator(bottom).boundingBox();
                assert(field && field.y + field.height <= bounds.scrollBottom + 1, 'last field clipped');
            }
            await page.keyboard.press('Escape');
            await scroll.waitFor({ state: 'hidden' });
        }
    }

    const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.locator('#routing-export').click(),
    ]);
    const config = JSON.parse(await readFile(await download.path(), 'utf8'));
    assert.equal(config.groups.domestic.source, 'inherit');
    assert(config.groups.foreign.proxy.startsWith('http://'));
    assert.equal(config.providers.test.format, 'auto');
    assert.deepEqual(config.policies.smart, ['RULE-SET,test,foreign', 'MATCH,domestic']);

    const imported = { ...config, groups: { ...config.groups, imported: { source: 'inherit' } } };
    await page.locator('#routing-import-file').setInputFiles({
        name: 'routing.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(imported)),
    });
    await page.getByText('imported', { exact: true }).waitFor();
    const persisted = await (await context.request.get(base + '/control/dns_routing')).json();
    assert(!persisted.groups.imported, 'import must not save automatically');
    await page.locator('#routing-import-file').setInputFiles({
        name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
    });
    await page.getByRole('alert').filter({ hasText: 'Invalid DNS routing configuration JSON' }).waitFor();
    assert(await page.getByText('imported', { exact: true }).isVisible());
    console.log('Routing browser regression passed: desktop/mobile scroll, footer, corners, JSON export/import.');
} finally {
    await browser.close();
}

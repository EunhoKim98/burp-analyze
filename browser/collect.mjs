// Every HTTP(S) request is fulfilled/aborted by the Python broker.
// No page.evaluate tool, arbitrary script argument, click or submit interface.
import {chromium} from 'playwright-core';
import readline from 'node:readline';

const lines = readline.createInterface({input: process.stdin});
const waiting = new Map();
let initialResolve;
const initial = new Promise(resolve => { initialResolve = resolve; });
lines.on('line', line => {
  try {
    const message = JSON.parse(line);
    if (message.type === 'init') initialResolve(message);
    else if (waiting.has(message.id)) {
      waiting.get(message.id)(message);
      waiting.delete(message.id);
    }
  } catch { process.exitCode = 1; }
});
let nextId = 1;
async function broker(request) {
  const id = nextId++;
  const result = new Promise(resolve => waiting.set(id, resolve));
  process.stdout.write(JSON.stringify({type:'request',id,method:request.method(),url:request.url(),body:request.postData() || ''})+'\n');
  return result;
}

let browser;
try {
  const config = await initial;
  browser = await chromium.connectOverCDP(config.endpoint);
  const context = await browser.newContext({serviceWorkers:'block'});
  const page = await context.newPage();
  const requests = [];
  const failedRequests = [];
  page.on('requestfailed', request => failedRequests.push({url:request.url(),failure:request.failure()?.errorText || 'failed'}));
  let compatibility = false;
  await page.route('**/*', async route => {
    const request = route.request();
    const url = request.url();
    if (url.startsWith('https://burp-adapter-selftest.invalid/')) {
      compatibility = true;
      await route.fulfill({status:200,contentType:'text/html',body:'<title>broker-selftest</title><p>ok</p>'});
      return;
    }
    const answer = await broker(request);
    requests.push({url,method:request.method(),allowed:answer.allowed,run_id:answer.run_id || null});
    if (!answer.allowed) { await route.abort(); return; }
    const headers = {};
    for (const [key,value] of answer.response.headers) {
      if (!['content-length','transfer-encoding','connection','content-encoding'].includes(key.toLowerCase())) headers[key] = value;
    }
    await route.fulfill({status:answer.response.status,headers,body:Buffer.from(answer.response.body_base64,'base64')});
  });
  // A small no-network route compatibility check before a target navigation.
  await page.goto('https://burp-adapter-selftest.invalid/', {waitUntil:'load',timeout:5000});
  if (!compatibility || await page.title() !== 'broker-selftest') throw new Error('Fetch fulfillment compatibility check failed');
  await page.goto(config.url, {waitUntil:'load',timeout:config.timeout_ms});
  await page.waitForTimeout(Math.min(config.settle_ms,2000));
  const links = await page.locator('a[href], area[href]').evaluateAll(nodes => nodes.slice(0,500).map(n => ({url:n.href,text:(n.textContent || '').trim().slice(0,160)})));
  const forms = await page.locator('form[action]').evaluateAll(nodes => nodes.slice(0,100).map(n => ({url:n.action,method:(n.method || 'GET').toUpperCase()})));
  const fullHtml = await page.content();
  const fullText = await page.locator('body').innerText();
  const result = {
    links, forms,
    links_truncated:await page.locator('a[href], area[href]').count() > 500,
    forms_truncated:await page.locator('form[action]').count() > 100,
    html_truncated:fullHtml.length > 200000,
    text_truncated:fullText.length > 20000,
    url:page.url(),title:await page.title(),
    html:fullHtml.slice(0,200000),
    text:fullText.slice(0,20000),
    requests, failed_requests:failedRequests, network_mode:'brokered_saved_plans_only',
    limitation:'Unplanned requests are aborted. Rendering in this engine is not Chromium reproduction.'
  };
  await context.close();
  await browser.close();
  browser = null;
  process.stdout.write(JSON.stringify({type:'result',result})+'\n');
} catch (error) {
  process.stdout.write(JSON.stringify({type:'error',error:String(error.message).slice(0,600)})+'\n');
  process.exitCode = 1;
} finally {
  if (browser) await browser.close().catch(()=>{});
  lines.close();
}

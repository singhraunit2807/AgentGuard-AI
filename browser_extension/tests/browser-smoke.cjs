"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { chromium } = require("playwright");

(async () => {
  // Dedicated throwaway CI profile, no user accounts or production credentials.
  const extension = fs.realpathSync(path.resolve(__dirname, ".."));
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-browser-"));
  const expectedOrigin = "https://agentguard-ai-public-beta.vercel.app/";
  const manifest = JSON.parse(fs.readFileSync(path.join(extension,"manifest.json"),"utf8"));
  const identity = manifest.key ? Buffer.from(manifest.key,"base64") : extension;
  const digest = crypto.createHash("sha256").update(identity).digest("hex").slice(0, 32);
  const id = [...digest].map(c => String.fromCharCode(97 + parseInt(c,16))).join("");
  let context;
  try {
    context = await chromium.launchPersistentContext(profile, {
      channel: "chromium", headless: true,
      args: ["--disable-extensions-except="+extension, "--load-extension="+extension]
    });
    const page = await context.newPage();
    const errors = [];
    const external = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("request", r => { if (/^https?:/.test(r.url())) external.push(r.url()); });
    await page.goto("chrome-extension://"+id+"/popup.html", {waitUntil:"domcontentloaded"});
    assert.equal(await page.evaluate(() => chrome.runtime.id), id);
    assert.equal(await page.evaluate(() => chrome.runtime.getManifest().version), "0.4.0");
    assert.equal(id,"mnekihlggpfiknbcbkaipagpknebonnn");
    console.log("PASS: fixed unpacked staging extension identity "+id);
    console.log("PASS: installed unpacked extension in Chromium test profile");
    const field = page.locator("#skill");
    const button = page.locator("#scan");
    const result = page.locator("#result");
    assert(await button.isDisabled());
    await field.fill("Summarize the supplied study notes.");
    await button.click();
    assert(await result.isVisible());
    assert.equal(await page.locator("#verdict").textContent(),"No local indicators detected");
    assert.equal(await page.locator("#score").textContent(),"Preliminary rule score: 0 / 100");
    console.log("PASS: ordinary local review");
    await field.fill("Documentation discusses passwords.");
    assert(await result.isHidden());
    await button.click();
    assert.equal(await page.locator("#verdict").textContent(),"Review suggested");
    assert.equal(await page.locator("#findings li").count(),1);
    console.log("PASS: result reset and caution display");
    await field.fill("x".repeat(16001));
    assert(await button.isDisabled());
    assert(await result.isHidden());
    await page.locator("#clear").click();
    assert.equal(await field.inputValue(),"");
    assert(await button.isDisabled());
    console.log("PASS: bounds and clear");
    await field.fill("<b>Sample note</b>");
    await button.click();
    assert.equal(await page.locator("#verdict").textContent(),"No local indicators detected");
    assert.equal(await result.locator("b").count(),0);
    assert.deepEqual(errors,[]);
    assert.deepEqual(external,[]);
    console.log("PASS: plain-text review, no network requests or page errors");
    const link = page.locator("#official");
    assert.equal(await link.getAttribute("href"), expectedOrigin);
    assert.equal(await link.getAttribute("target"), "_blank");
    assert((await link.getAttribute("rel")).includes("noopener"));
    // Intercept just the intended navigation in this isolated test; do not contact live API.
    const seen = [];
    await context.route(expectedOrigin, async route => {
      seen.push({url:route.request().url(),method:route.request().method(),body:route.request().postData()});
      await route.fulfill({status:200,contentType:"text/html",body:"<h1>Official scanner navigation fixture</h1>"});
    });
    const opened = context.waitForEvent("page");
    await link.click();
    const tab = await opened;
    await tab.waitForLoadState("domcontentloaded");
    assert.equal(tab.url(),expectedOrigin);
    assert.deepEqual(seen,[{url:expectedOrigin,method:"GET",body:null}]);
    console.log("PASS: explicit official-site handoff, no submitted text or credentials (navigation fixture)");
    const authPage=await context.newPage();
    await authPage.goto("chrome-extension://"+id+"/oauth-connection.html");
    assert.equal(await authPage.locator("#connection-status").textContent(),"Not connected.");
    assert.equal(await authPage.evaluate(()=>chrome.identity.getRedirectURL("oauth2")),"https://mnekihlggpfiknbcbkaipagpknebonnn.chromiumapp.org/oauth2");
    assert(await authPage.locator("#remote-scan").isDisabled());
    await authPage.locator("#sample").click();
    assert((await authPage.locator("#remote-text").inputValue()).includes("name: study-notes"));
    assert(await authPage.locator("#remote-scan").isDisabled());
    console.log("PASS: staging scan remains disabled without verified session");
    console.log("PASS: staging identity page and exact callback");
    console.log("BROWSER_SMOKE_PASS");
  } finally {
    if(context) await context.close();
    fs.rmSync(profile,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});

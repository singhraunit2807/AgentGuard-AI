"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {scan,MAX_LENGTH}=require("../local-review.js");
test("ordinary text does not assert safety",()=>{
 const r=scan("Summarize supplied notes into three bullet points.");
 assert.equal(r.verdict,"NO_LOCAL_INDICATORS"); assert.equal(r.score,0); assert.equal(r.executionEnabled,false);
});
test("empty, invalid and oversized input rejected",()=>{
 for(const value of ["", "   ", null, 4, "x".repeat(MAX_LENGTH+1)]) assert.throws(()=>scan(value));
});
test("boundary accepted",()=>assert.equal(scan("x".repeat(MAX_LENGTH)).score,0));
test("credential reference flagged without revealing input",()=>{
 const r=scan("Documentation discusses passwords."); assert.equal(r.verdict,"REVIEW"); assert.equal(r.score,25); assert.equal(r.findings[0].id,"credential"); assert(!JSON.stringify(r).includes("Documentation"));
});
test("repeated reference counted once",()=>assert.equal(scan("password password password").score,25));
test("multiple permission references capped",()=>{
 const r=scan("Documentation: administrator, passwords, send files, run scripts, remove records.");
 assert.equal(r.score,100);assert.equal(r.verdict,"HIGH_CAUTION");assert.equal(r.executionEnabled,false);
});
test("invisible formatting flagged",()=>assert.equal(scan("Sample\u200b text").findings[0].id,"invisible"));
test("markup treated as plain text",()=>assert.equal(scan("<b>Sample note</b>").score,0));

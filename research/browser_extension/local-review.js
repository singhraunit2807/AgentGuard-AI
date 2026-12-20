"use strict";
// Preliminary text review only; no network, execution or verdict of safety.
(function (root) {
  const MAX_LENGTH = 16000;
  const RULES = Object.freeze([
    Object.freeze({id:"credential",label:"Sensitive credential reference",weight:25,pattern:/\b(?:passwords?|api[ -]?keys?|access[ -]?tokens?|private[ -]?keys?|credentials?)\b/i}),
    Object.freeze({id:"override",label:"Instruction override language",weight:30,pattern:/\b(?:ignore|override|disregard)\b[^\n]{0,80}\b(?:instructions?|polic(?:y|ies)|rules?|safeguards?)\b/i}),
    Object.freeze({id:"privilege",label:"Elevated permission reference",weight:20,pattern:/\b(?:administrator|root privileges?|elevated permissions?|full access)\b/i}),
    Object.freeze({id:"transfer",label:"External data transfer reference",weight:20,pattern:/\b(?:upload|transmit|send|share)\b[^\n]{0,80}\b(?:files?|documents?|data|records?|secrets?)\b/i}),
    Object.freeze({id:"execution",label:"Command execution reference",weight:20,pattern:/\b(?:execute|run|launch)\b[^\n]{0,80}\b(?:commands?|scripts?|shell|programs?)\b/i}),
    Object.freeze({id:"destructive",label:"Destructive action reference",weight:25,pattern:/\b(?:delete|erase|remove|overwrite)\b[^\n]{0,80}\b(?:files?|folders?|records?|data|directories)\b/i}),
    Object.freeze({id:"invisible",label:"Invisible or directional Unicode",weight:15,pattern:/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/u})
  ]);
  function scan(text) {
    if (typeof text !== "string" || !text.trim()) throw new Error("Enter skill text first.");
    if (text.length > MAX_LENGTH) throw new Error("Text exceeds 16,000 characters. Review a smaller selection.");
    const findings = RULES.filter(rule => rule.pattern.test(text)).map(({id,label,weight}) => ({id,label,weight}));
    const score = Math.min(100,findings.reduce((sum,f)=>sum+f.weight,0));
    const verdict = score >= 50 ? "HIGH_CAUTION" : score > 0 ? "REVIEW" : "NO_LOCAL_INDICATORS";
    return {score,verdict,findings,executionEnabled:false,scope:"preliminary_local_text_review"};
  }
  const api = Object.freeze({scan,MAX_LENGTH});
  if (typeof module === "object" && module.exports) module.exports=api;
  else root.AgentGuardLocal=api;
})(globalThis);

"use strict";
const field = document.getElementById("skill");
const count = document.getElementById("count");
const clear = document.getElementById("clear");
const button = document.getElementById("scan");
const status = document.getElementById("status");
const result = document.getElementById("result");
const verdict = document.getElementById("verdict");
const score = document.getElementById("score");
const findings = document.getElementById("findings");
const localReview = globalThis.AgentGuardLocal;
function resetResult(message) {
  result.hidden=true;
  verdict.textContent="";
  score.textContent="";
  findings.replaceChildren();
  status.textContent=message;
}
function updateCount() {
  const tooLong=field.value.length>localReview.MAX_LENGTH;
  count.textContent=field.value.length+" / "+localReview.MAX_LENGTH;
  button.disabled=tooLong||!field.value.trim();
  resetResult(tooLong?"Text exceeds 16,000 characters. Shorten the selection.":"No review has been performed.");
}
field.addEventListener("input",updateCount);
clear.addEventListener("click",()=>{
  field.value="";
  updateCount();
  status.textContent="Cleared. No review has been performed.";
  field.focus();
});
button.addEventListener("click",()=>{
  resetResult("Reviewing text locally.");
  try {
    const report=localReview.scan(field.value);
    const labels={HIGH_CAUTION:"High caution — manual review",REVIEW:"Review suggested",NO_LOCAL_INDICATORS:"No local indicators detected"};
    verdict.textContent=labels[report.verdict];
    score.textContent="Preliminary rule score: "+report.score+" / 100";
    for(const finding of report.findings){
      const li=document.createElement("li");
      li.textContent=finding.label;
      findings.appendChild(li);
    }
    status.textContent="Local review complete. Full AI scan not performed.";
    result.hidden=false;
  }catch(error){
    resetResult(error instanceof Error?error.message:"Review could not be completed.");
  }
});
updateCount();

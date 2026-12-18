"use strict";
const field = document.getElementById("skill");
const count = document.getElementById("count");
const clear = document.getElementById("clear");
const status = document.getElementById("status");
function updateCount() {
  count.textContent = field.value.length + " / 16000";
}
field.addEventListener("input", updateCount);
clear.addEventListener("click", () => {
  field.value = "";
  updateCount();
  status.textContent = "Cleared. No scan has been performed.";
  field.focus();
});
updateCount();

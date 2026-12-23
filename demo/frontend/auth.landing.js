// Navigation only: the existing account client reveals #account after server verification.
(() => {
  const account = document.getElementById('account');
  const recovery = document.getElementById('recovery');
  if (!account || !recovery || new URLSearchParams(location.search).get('manage') === '1') return;
  let navigating = false;
  const openWorkspace = () => {
    if (!navigating && account.hidden === false && recovery.hidden === true) {
      navigating = true;
      location.replace('/');
    }
  };
  const observer = new MutationObserver(openWorkspace);
  observer.observe(account, {attributes: true, attributeFilter: ['hidden']});
  observer.observe(recovery, {attributes: true, attributeFilter: ['hidden']});
  openWorkspace();
})();

;(function themeSetup(win,doc){
 const key="agentguard:appearance:v1";
 const valid=v=>v==="light"||v==="dark"||v==="system"?v:"system";
 const read=()=>{try{return valid(win.localStorage.getItem(key));}catch{return "system";}};
 let pref=read();
 const media=typeof win.matchMedia==="function"?win.matchMedia("(prefers-color-scheme: dark)"):null;
 const picker=doc.getElementById("agentguardTheme");
 const apply=()=>{const effective=pref==="system"?(media?.matches?"dark":"light"):pref;doc.documentElement.dataset.agTheme=effective;const meta=doc.querySelector('meta[name="theme-color"]');if(meta)meta.setAttribute("content",effective==="dark"?"#0b1120":"#f1f5f9");if(picker)picker.value=pref;};
 if(picker)picker.addEventListener("change",()=>{pref=valid(picker.value);try{win.localStorage.setItem(key,pref);}catch{}apply();});
 if(media?.addEventListener)media.addEventListener("change",apply);else if(media?.addListener)media.addListener(apply);
 win.addEventListener("storage",e=>{if(e.key===key||e.key===null){pref=read();apply();}});
 win.addEventListener("pageshow",e=>{if(e.persisted){pref=read();apply();}});
 apply();
})(window,document);

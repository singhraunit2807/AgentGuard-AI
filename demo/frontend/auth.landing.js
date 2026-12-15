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

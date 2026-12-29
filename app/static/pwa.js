(function(){
  window.addEventListener('beforeinstallprompt', function(event){
    event.preventDefault();
    window.cpInstallPrompt = event;
  });
  window.addEventListener('appinstalled', function(){ window.cpInstallPrompt = null; });
  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', function(){
      navigator.serviceWorker.register('/sw.js', {scope:'/'}).catch(function(err){
        console.warn('CentralPay PWA service worker was not registered:', err);
      });
    });
  }
})();

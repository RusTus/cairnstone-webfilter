// Wall screen: a theme in the link (#theme=light) wins, so a kiosk can be set up without touching its storage.
(function () {
  var m = /(?:^#|&)theme=(dark|light|auto)(?:&|$)/.exec(location.hash);
  if (m) document.documentElement.setAttribute('data-theme', m[1]);
})();

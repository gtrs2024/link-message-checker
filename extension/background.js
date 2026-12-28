// Adds "Check this link" to the right-click menu of links.
//
// It asks for one permission (the menu itself). It can't read pages, tabs or
// history. Nothing is sent until you choose the menu item, and then only that
// one link goes to the checker. The link travels after "#", a part of the
// address that browsers don't send to servers or write to server logs. The
// checker's own page then submits it like any pasted link.
importScripts("config.js");

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "check-link",
    title: "Check this link",
    contexts: ["link"],
    targetUrlPatterns: ["http://*/*", "https://*/*"],
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === "check-link" && info.linkUrl) {
    chrome.tabs.create({ url: CHECKER + "/link#" + encodeURIComponent(info.linkUrl.slice(0, 2048)) });
  }
});

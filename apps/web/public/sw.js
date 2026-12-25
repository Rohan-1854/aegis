/* Aegis service worker: shows security alerts sent with Web Push. Nothing is cached. */
self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  const url = typeof data.url === "string" && /^\/[a-z0-9/_-]*$/i.test(data.url) ? data.url : "/alerts";
  event.waitUntil(
    self.registration.showNotification(String(data.title || "Aegis security alert").slice(0, 120), {
      body: String(data.body || "Open Aegis to see the details.").slice(0, 300),
      tag: String(data.tag || "aegis"),
      data: { url },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = new URL(event.notification.data?.url || "/alerts", self.location.origin).href;
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((wins) => {
      const same = wins.find((w) => w.url.startsWith(self.location.origin));
      // A tab opened before notifications were turned on can't be steered from here: open a new one.
      if (same) return same.navigate(url).then((w) => (w || same).focus()).catch(() => self.clients.openWindow(url));
      return self.clients.openWindow(url);
    }),
  );
});

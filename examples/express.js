// Add this to an Express app after JARVIS-IDS is watching on port 8787.
// Keep the POST on the server. Do not send events from browser JavaScript.

function watchWithJarvis(req, res, next) {
  res.on("finish", () => {
    fetch("http://127.0.0.1:8787/event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        src_ip: req.ip,
        path: req.path,
        method: req.method,
        status: res.statusCode,
        bytes: Number(res.getHeader("content-length") || 0),
      }),
    }).catch(() => {});
  });
  next();
}

module.exports = { watchWithJarvis };

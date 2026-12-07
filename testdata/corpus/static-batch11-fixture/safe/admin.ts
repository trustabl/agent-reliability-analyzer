import express from "express";

export const safeApp = express();

safeApp.use((req, res, next) => {
  if (req.path.startsWith("/admin")) {
    const peer = req.socket.remoteAddress;
    if (req.hostname !== "localhost" || (peer !== "127.0.0.1" && peer !== "::1")) {
      return res.status(403).send("local only");
    }
  }
  next();
});

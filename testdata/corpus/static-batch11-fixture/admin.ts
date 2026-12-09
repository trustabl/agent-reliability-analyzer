import express from "express";

export const app = express();

app.use((req, res, next) => {
  if (req.path.startsWith("/admin")) {
    if (req.hostname !== "localhost" && req.hostname !== "127.0.0.1") {
      return res.status(403).send("local only");
    }
  }
  next();
});

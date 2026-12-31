const express = require("express");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const _ = require("lodash");
const app = express();

app.get("/search", requireAuth, (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM items WHERE name = '" + q + "'", (err, rows) => {
    res.json(rows);
  });
});

app.get("/hello", requireAuth, (req, res) => {
  const name = req.query.name;
  res.send("<h1>Hello " + name + "</h1>");
});

app.get("/ping", requireAuth, (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err, out) => res.send(out));
});

app.get("/go", requireAuth, (req, res) => {
  res.redirect(req.query.next);
});

app.get("/proxy", requireAuth, async (req, res) => {
  const url = req.query.url;
  const response = await fetch(url);
  res.json({ length: (await response.text()).length });
});

app.post("/profile", requireAuth, (req, res) => {
  const user = new User(req.body);
  res.json(user);
});

app.post("/settings", requireAuth, (req, res) => {
  const target = {};
  deepMerge(target, req.query.settings);
  res.json(target);
});

function verify(token) {
  return jwt.verify(token, "secret", { algorithms: ["none"] });
}

module.exports = app;

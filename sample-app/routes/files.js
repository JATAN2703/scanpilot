const express = require("express");
const fs = require("fs");
const path = require("path");
const db = require("../db");

const router = express.Router();

router.get("/:name", (req, res) => {
  const file = path.join(__dirname, "uploads", req.params.name);
  fs.readFile(file, (err, data) => (err ? res.sendStatus(404) : res.send(data)));
});

router.get("/", (req, res) => {
  res.json({ description: "Uploaded files for each user" });
});

function retryDelay(attempt) {
  return 100 * 2 ** attempt + Math.random() * 100;
}

module.exports = { router, retryDelay };
